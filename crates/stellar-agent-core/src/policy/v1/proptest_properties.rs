//! Property tests for `PolicyEngineV1`.
//!
//! # Properties under test
//!
//! ## Property 1: Determinism
//!
//! For any `(rule, tool, args, profile)` tuple, calling `evaluate` twice on
//! the same `PolicyEngineV1` instance with identical inputs produces identical
//! `Decision` results.
//!
//! Rationale: repeated evaluation with identical inputs must not mutate hidden
//! state or vary across calls. This property guards against regressions that
//! introduce non-determinism between calls.
//!
//! Scope: four state-independent criteria (`per_tx_cap`, `approval_above`,
//! `counterparty_allowlist`, `minimum_reserve`).
//! `per_period_cap` and `rate_limit` are excluded because they depend on
//! persisted rolling-window state in `PolicyStateStore` (read at `ctx.now_ms`)
//! rather than evaluating solely from the rule and call arguments.
//!
//! ## Property 2: Monotonicity
//!
//! Adding a matching deny rule before a base rule that would `Allow` cannot
//! preserve `Allow`.  That is, if `engine_base.evaluate(tool, args, profile)`
//! returns `Ok(Decision::Allow)`, then
//! `engine_with_deny.evaluate(tool, args, profile)` must NOT return
//! `Ok(Decision::Allow)` when the strict-deny rule matches the tool.
//!
//! Rationale: the policy engine enforces a safety monotone: more restrictive
//! rules can only reduce the allow set, never expand it.  A regression that
//! allows a call despite a matching deny rule is a security bug.
//!
//! ## Property 3: Wire-code stability (DenyReason)
//!
//! Every distinct `DenyReason` code group maps to a unique, non-empty wire code
//! via `DenyReason::code()` (the four `*Overflow` variants intentionally share
//! codes with their corresponding `*Exceeded` variants). The codes are
//! structurally stable (ASCII lowercase letters, digits, underscores, and dots
//! for namespaced codes such as `sep10.session_missing`).
//!
//! Rationale: `DenyReason::code()` is emitted at the MCP wire layer
//! (`policy.deny:<code>`).  Client code parses these codes for display and
//! automation; accidental code collisions or character-set drift would break
//! existing integrations.  The uniqueness check is a plain `#[test]` rather
//! than a proptest because it is exhaustive over a finite variant set and
//! relies on a compile-fail-on-new-variant pattern (see
//! [`enumerate_deny_reason_for_test`]).  A separate proptest block validates
//! payload-independence of the wire code over random struct-field inputs.
//!
//! # Runtime budget
//!
//! Each `proptest!` block is configured for **10 000 cases per property** via
//! `#![proptest_config(ProptestConfig::with_cases(10_000))]`.  The aggregate
//! `cargo test` runtime for this file is dominated by these properties; on
//! Apple Silicon the full file completes in well under 30s.  The case count
//! can be lowered for local iteration via `PROPTEST_CASES=<n>`.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test-only; panics acceptable in property tests"
)]

use std::collections::HashSet;

use proptest::prelude::*;

use crate::policy::v1::PolicyEngineV1;
use crate::policy::v1::proptest_strategies::{
    arb_approval_above_rule, arb_counterparty_allowlist_rule, arb_minimum_reserve_rule,
    arb_native_payment_args, arb_payment_args, arb_per_tx_cap_rule, arb_profile,
    arb_strict_deny_per_tx_rule, arb_tool_descriptor, arb_tool_descriptor_for_payment_tools,
    single_rule_document, two_rule_document,
};
use crate::policy::{Decision, DenyReason, PolicyEngine};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    #[serial_test::serial]
    fn address_check_lists_selected_kind_with_exact_or_base_entry(
        bytes in any::<[u8; 32]>(),
        form in 0u8..3,
        kinds in 0u8..4,
        entries in 0u8..32,
        id in any::<u64>(),
    ) {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::policy::v1::criteria::counterparty_allowlist::{
            CounterpartyAllowlistCriterion, CounterpartyKind, RecipientClass,
        };
        let g = format!("{}", stellar_strkey::ed25519::PublicKey(bytes));
        let c = format!("{}", stellar_strkey::Contract(bytes));
        let m = format!("{}", stellar_strkey::ed25519::MuxedAccount { ed25519: bytes, id });
        let other_m = format!("{}", stellar_strkey::ed25519::MuxedAccount { ed25519: bytes, id: id.wrapping_add(1) });
        let destination = [&g, &m, &c][usize::from(form)];
        let mut selected = Vec::new();
        if kinds & 1 != 0 { selected.push(CounterpartyKind::GAccount); }
        if kinds & 2 != 0 { selected.push(CounterpartyKind::CAccount); }
        let list: Vec<_> = [g.clone(), m.clone(), c.clone(), other_m, format!(" {g}")].into_iter()
            .enumerate().filter(|(index, _)| entries & (1 << index) != 0).map(|(_, entry)| entry).collect();
        let expected = (if form == 2 { kinds & 2 != 0 } else { kinds & 1 != 0 })
            && (list.contains(destination) || (form == 1 && list.contains(&g)));
        let criterion = CounterpartyAllowlistCriterion::new(selected, list);
        let tool = crate::policy::ToolDescriptor::from_registration(&crate::policy::McpToolRegistration {
            name: "registry_read", destructive_hint: false, read_only_hint: true,
            chain_id_required: false, value_kind: crate::policy::ToolValueKind::ReadOnly,
        });
        let profile = crate::profile::schema::Profile::builder_testnet("svc", "acct", "nonce", "acct").build();
        let store = crate::policy::v1::PolicyStateStore::new();
        let args = serde_json::Value::Null;
        let ctx = crate::policy::v1::EvalContext::new(&tool, &args, "operator", &profile, &store, 1_700_000_000_000);
        let class = criterion.address_class_for_test(&ctx, destination).unwrap();
        prop_assert_eq!(class == RecipientClass::Listed, expected);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Decision equivalence helper
// ─────────────────────────────────────────────────────────────────────────────

/// Returns `true` when two `Result<Decision, PolicyError>` values are
/// semantically equivalent for proptest purposes.
///
/// - `Ok(Decision::Allow) == Ok(Decision::Allow)`.
/// - `Ok(Decision::Deny(a)) == Ok(Decision::Deny(b))` iff
///   `a.code() == b.code()` AND `format!("{a:?}") == format!("{b:?}")`.
/// - `Ok(Decision::RequireApproval(_)) == Ok(Decision::RequireApproval(_))`
///   if the full approval requests match, including their reasons.
/// - Error variants compare by their `Debug` representation (no secret
///   material in `detail` strings).
///
/// Comparing `Debug` strings is intentional for proptest equivalence: the
/// criteria construct typed payloads from deterministic inputs, so the Debug
/// representation is stable across two evaluations with the same seed.
fn decisions_equiv(
    a: &Result<Decision, crate::policy::PolicyError>,
    b: &Result<Decision, crate::policy::PolicyError>,
) -> bool {
    match (a, b) {
        (Ok(Decision::Allow), Ok(Decision::Allow)) => true,
        (Ok(Decision::Deny(da)), Ok(Decision::Deny(db))) => {
            da.code() == db.code() && format!("{da:?}") == format!("{db:?}")
        }
        (Ok(Decision::RequireApproval(ra)), Ok(Decision::RequireApproval(rb))) => ra == rb,
        (Err(ea), Err(eb)) => format!("{ea:?}") == format!("{eb:?}"),
        _ => false,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Property 1: Determinism
// ─────────────────────────────────────────────────────────────────────────────

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    #[serial_test::serial]
    fn prop_approval_above_bounds_and_determinism(
        (rule, threshold, cap) in arb_approval_above_rule(),
        amount in 1_i128..=300_000_000_000,
        tool in arb_tool_descriptor_for_payment_tools(),
        (profile, profile_name) in arb_profile(),
    ) {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = PolicyEngineV1::new(single_rule_document(rule), profile_name);
        for amount in [amount, threshold / 2, threshold, threshold + 1,
            cap.unwrap_or(threshold), cap.unwrap_or(threshold) + 1] {
            let args = serde_json::json!({
                "amount_stroops": amount.to_string(),
                "starting_balance_stroops": amount.to_string(),
                "asset": "native",
            });
            let first = engine.evaluate(&tool, &args, &profile, None, None, None, None, None, 1_700_000_000_000);
            let second = engine.evaluate(&tool, &args, &profile, None, None, None, None, None, 1_700_000_000_000);
            prop_assert!(decisions_equiv(&first, &second));
            let expected = if let Some(cap) = cap.filter(|cap| amount > *cap) {
                Decision::Deny(DenyReason::PerTxCapExceeded {
                    asset: "native".into(), max_stroops: cap, attempted_stroops: amount,
                })
            } else if amount > threshold {
                Decision::RequireApproval(crate::policy::ApprovalRequest::new(
                    String::new(), crate::policy::v1::loader::DEFAULT_APPROVAL_TTL_SECONDS,
                ).with_reason(format!(
                    "{} XLM is above your approval limit of {} XLM",
                    crate::amount::format_amount(amount),
                    crate::amount::format_amount(threshold),
                )))
            } else {
                Decision::Allow
            };
            prop_assert_eq!(first.unwrap(), expected);
        }
    }

    /// Property 1a: Determinism for `per_tx_cap`.
    ///
    /// Evaluating the same `PolicyEngineV1` instance twice with identical inputs
    /// must produce identical decisions.
    ///
    /// Note: `PolicyRule` cannot be cloned (it holds `Box<dyn Criterion>`), so
    /// this property evaluates one engine twice to confirm that repeated
    /// evaluation introduces no hidden mutation between calls.
    #[test]
    #[serial_test::serial]
    fn prop_per_tx_cap_evaluate_is_deterministic(
        rule in arb_per_tx_cap_rule(),
        tool in arb_tool_descriptor(),
        args in arb_payment_args(),
        (profile, profile_name) in arb_profile(),
    ) {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let doc = single_rule_document(rule);
        let engine = PolicyEngineV1::new(doc, profile_name);
        let r1 = engine.evaluate(&tool, &args, &profile, None, None, None, None, None, 1_700_000_000_000);
        let r2 = engine.evaluate(&tool, &args, &profile, None, None, None, None, None, 1_700_000_000_000);
        prop_assert!(
            decisions_equiv(&r1, &r2),
            "per_tx_cap determinism failed: first={r1:?} repeat={r2:?}"
        );
    }

    /// Property 1b: Determinism for `counterparty_allowlist`.
    ///
    /// Same-engine re-evaluation must return the same `Decision`.
    #[test]
    #[serial_test::serial]
    fn prop_counterparty_allowlist_evaluate_is_deterministic(
        rule in arb_counterparty_allowlist_rule(),
        tool in arb_tool_descriptor(),
        args in arb_payment_args(),
        (profile, profile_name) in arb_profile(),
    ) {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let doc = single_rule_document(rule);
        let engine = PolicyEngineV1::new(doc, profile_name);
        let r1 = engine.evaluate(&tool, &args, &profile, None, None, None, None, None, 1_700_000_000_000);
        let r2 = engine.evaluate(&tool, &args, &profile, None, None, None, None, None, 1_700_000_000_000);
        prop_assert!(
            decisions_equiv(&r1, &r2),
            "counterparty_allowlist determinism failed: first={r1:?} second={r2:?}"
        );
    }

    /// Property 1c: Determinism for `minimum_reserve`.
    ///
    /// Same-engine re-evaluation without an `account_view` must return the same
    /// fail-closed result on both calls.
    ///
    /// Note: the `minimum_reserve` criterion fails closed when `account_view`
    /// is `None`. This property test passes `None` on both calls and asserts
    /// both evaluations return identical errors.
    #[test]
    #[serial_test::serial]
    fn prop_minimum_reserve_evaluate_is_deterministic(
        rule in arb_minimum_reserve_rule(),
        tool in arb_tool_descriptor(),
        args in arb_payment_args(),
        (profile, profile_name) in arb_profile(),
    ) {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let doc = single_rule_document(rule);
        let engine = PolicyEngineV1::new(doc, profile_name);
        // Evaluate without account_view (fail-closed path).
        let r1 = engine.evaluate(&tool, &args, &profile, None, None, None, None, None, 1_700_000_000_000);
        let r2 = engine.evaluate(&tool, &args, &profile, None, None, None, None, None, 1_700_000_000_000);
        prop_assert!(
            decisions_equiv(&r1, &r2),
            "minimum_reserve determinism failed: first={r1:?} second={r2:?}"
        );
    }

}

// ─────────────────────────────────────────────────────────────────────────────
// Property 2: Monotonicity
// ─────────────────────────────────────────────────────────────────────────────

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    /// Property 2: adding a matching deny rule before a permissive base rule
    /// cannot preserve `Allow` when the criterion applies.
    ///
    /// Setup:
    /// 1. Draw the tool from `stellar_pay` and `stellar_create_account`
    ///    (`arb_tool_descriptor_for_payment_tools`). With the native payment
    ///    arguments of `arb_native_payment_args`, `per_tx_cap` evaluates a
    ///    debit for both tools, so the strict deny rule applies to every
    ///    generated case.
    /// 2. Evaluate with `base_rule` only.
    /// 3. If the base returns `Ok(Decision::Allow)`, prepend the strict deny
    ///    rule and assert the result is NOT `Ok(Decision::Allow)`.
    ///
    /// The args generator always produces amounts in `2..=90_000_000_000`
    /// stroops (at minimum 2 stroops), so the strict deny rule (cap = 1 stroop)
    /// always fires for `stellar_pay` and `stellar_create_account`.
    #[test]
    #[serial_test::serial]
    fn prop_adding_deny_rule_cannot_turn_allow_into_allow(
        base_rule in prop_oneof![arb_per_tx_cap_rule(), arb_approval_above_rule().prop_map(|(rule, _, _)| rule)],
        strict_deny_rule in arb_strict_deny_per_tx_rule(),
        tool in arb_tool_descriptor_for_payment_tools(),
        args in arb_native_payment_args(),
        (profile, profile_name) in arb_profile(),
    ) {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // Step 1: evaluate with base rule only.
        let doc_base = single_rule_document(base_rule);
        let mut engine_base = PolicyEngineV1::new(doc_base, profile_name.clone());
        let r_base = engine_base.evaluate(&tool, &args, &profile, None, None, None, None, None, 1_700_000_000_000);

        // Step 2: if base allowed, prepend a strict deny rule.
        if matches!(r_base, Ok(Decision::Allow)) {
            let base_rule = engine_base.document.rules.remove(0);
            let doc_with_deny = two_rule_document(strict_deny_rule, base_rule);
            let engine_with_deny = PolicyEngineV1::new(doc_with_deny, profile_name.clone());
            let r_with_deny = engine_with_deny.evaluate(&tool, &args, &profile, None, None, None, None, None, 1_700_000_000_000);

            prop_assert!(
                !matches!(r_with_deny, Ok(Decision::Allow)),
                "monotonicity violated: base allowed but strict deny + base also allowed. \
                 tool={:?} args={:?} r_base={r_base:?} r_with_deny={r_with_deny:?}",
                tool.name, args
            );
        }
        // If the base already denied, adding a deny rule cannot make it worse;
        // the property is vacuously satisfied.
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Property 3: Wire-code stability (uniqueness check)
// ─────────────────────────────────────────────────────────────────────────────

/// Returns the wire code expected for a given `DenyReason` variant via an
/// exhaustive `match` with no `_` arm.
///
/// This helper exists so that adding a new variant to [`DenyReason`] causes a
/// **compile-time failure here**: the missing match arm forces the test
/// author to register the new code in this exhaustive enumeration before the
/// suite will build.  Without this gating helper, the uniqueness test below
/// would silently skip the new variant (the `code()` method itself does have
/// an exhaustive `match`, but the test list does not).
///
/// The string returned MUST match `v.code()`; the uniqueness test asserts
/// this.  This is the binding source of truth for "what code does each
/// variant produce" from a test-author perspective.
fn enumerate_deny_reason_for_test(v: &DenyReason) -> &'static str {
    // Exhaustive match with no `_` arm: the compiler will reject any new
    // `DenyReason` variant added to the enum until this helper is updated.
    match v {
        DenyReason::PerTxCapExceeded { .. } | DenyReason::PerTxCapOverflow { .. } => {
            "per_tx_cap_exceeded"
        }
        DenyReason::ApprovalAboveExceeded { .. } | DenyReason::ApprovalAboveOverflow { .. } => {
            "approval_above_exceeded"
        }
        DenyReason::PerPeriodCapExceeded { .. } | DenyReason::PerPeriodCapOverflow { .. } => {
            "per_period_cap_exceeded"
        }
        DenyReason::RateLimitExceeded { .. } => "rate_limit_exceeded",
        DenyReason::CounterpartyDenied { .. } => "counterparty_denied",
        DenyReason::MinimumReserveBreached { .. } => "minimum_reserve_breached",
        DenyReason::OwnerSignatureStale { .. } => "owner_signature_stale",
        DenyReason::AssetNotAllowlisted => "asset_not_allowlisted",
        DenyReason::NoMatchingRule => "no_matching_rule",
        DenyReason::ExplicitRuleDeny => "explicit_rule_deny",
        DenyReason::CounterpartyKindUnsupported { .. } => "counterparty_kind_unsupported",
        DenyReason::EvaluationError { .. } => "evaluation_error",
        DenyReason::UnsizableValueEffect { .. } => "unsizable_value_effect",
        DenyReason::InnerInvocationCountCapExceeded { .. } => "inner_invocation_count_cap_exceeded",
        DenyReason::BundleAggregateCapExceeded { .. } => "bundle_aggregate_cap_exceeded",
        DenyReason::BundleContainsGenericKind { .. } => "bundle_contains_generic_kind",
        DenyReason::BundleDenied { .. } => "bundle_denied",
        DenyReason::QuorumNotSatisfied { .. } => "quorum_not_satisfied",
        DenyReason::HomeDomainNotResolved { .. } => "home_domain_not_resolved",
        DenyReason::Sep10SessionMissing { .. } => "sep10.session_missing",
        DenyReason::Sep45SessionMissing { .. } => "sep45.session_missing",
        DenyReason::TotalBudgetExhausted { .. } => "total_budget_exhausted",
        DenyReason::UnlistedBudgetExceeded { .. } | DenyReason::UnlistedBudgetOverflow { .. } => {
            "unlisted_budget_exceeded"
        }
        DenyReason::MemoBindingMismatch { .. } => "memo_binding_mismatch",
        DenyReason::AccountFloorRefused { .. } => "account.floor_refused",
        DenyReason::AccountUnread | DenyReason::AccountCoveragePending { .. } => "account.unread",
        DenyReason::AccountStale { .. } => "account.stale",
    }
}

/// Asserts that each of the 27 distinct `DenyReason` wire-code groups has a
/// unique, non-empty `code()` string (lowercase ASCII letters, digits, `_`, or
/// `.`), and that `code()` agrees with the test-side enumeration in
/// [`enumerate_deny_reason_for_test`]. The four `*Overflow` variants
/// intentionally share wire codes with their corresponding `*Exceeded` variants
/// and are covered in the exhaustive `match` above.
///
/// This test is a structural check over the 27 representative variants, NOT a
/// proptest. Using `proptest!` here would be incorrect: the property we want
/// is that the finite set of representative codes is pairwise disjoint, which
/// is checked by enumerating them once. Randomising the struct fields within
/// each variant is irrelevant because `code()` is defined on the variant
/// discriminant alone, not on the payload.
///
/// The payload-stability proptests (such as `PerTxCapExceeded` always
/// returning `"per_tx_cap_exceeded"`) live in
/// `prop_deny_reason_*_code_is_payload_independent` below.
///
/// Adding a new `DenyReason` variant in `policy/mod.rs` will:
/// 1. Force [`DenyReason::code`] to gain a new arm (its `match` is exhaustive).
/// 2. Force [`enumerate_deny_reason_for_test`] above to gain a new arm (also
///    exhaustive).
/// 3. Require adding a representative instance to `variants` when the new
///    variant introduces a new wire code.
///
/// Steps 1 and 2 are compiler-enforced. Step 3 is documented here and in
/// `enumerate_deny_reason_for_test`, which a contributor encounters before the
/// test compiles.
#[test]
fn deny_reason_wire_codes_are_unique() {
    // One representative instance for each of the 27 distinct wire codes (the
    // four `*Overflow` variants intentionally alias their `*Exceeded` codes).
    // Payload values are arbitrary (they do not affect `code()`). Order matches
    // `enumerate_deny_reason_for_test`.
    let variants: Vec<DenyReason> = vec![
        DenyReason::ApprovalAboveExceeded {
            asset: "native".into(),
            max_stroops: 1,
            attempted_stroops: 2,
        },
        DenyReason::PerTxCapExceeded {
            asset: "native".into(),
            max_stroops: 0,
            attempted_stroops: 1,
        },
        DenyReason::PerPeriodCapExceeded {
            asset: "native".into(),
            window: "rolling_24h".into(),
            max_stroops: 0,
            attempted_stroops: 1,
            period_used_stroops: 0,
        },
        DenyReason::RateLimitExceeded {
            window: "rolling_1h".into(),
            max_calls: 10,
            calls_in_window: 11,
        },
        DenyReason::CounterpartyDenied {
            kind: "G_ACCOUNT".into(),
            value: "GABC".into(),
        },
        DenyReason::MinimumReserveBreached {
            reserve_required_stroops: 1,
            balance_stroops: 0,
        },
        DenyReason::OwnerSignatureStale {
            rotated_at: "2026-01-01T00:00:00Z".into(),
        },
        DenyReason::AssetNotAllowlisted,
        DenyReason::NoMatchingRule,
        DenyReason::ExplicitRuleDeny,
        DenyReason::CounterpartyKindUnsupported {
            kind: "SEP10_IDENTITY".into(),
        },
        DenyReason::EvaluationError {
            detail: "test".into(),
        },
        DenyReason::UnsizableValueEffect {
            detail: "test".into(),
        },
        DenyReason::InnerInvocationCountCapExceeded {
            max: 50,
            attempted: 51,
        },
        DenyReason::BundleAggregateCapExceeded {
            asset: None,
            max: 100_000_000_000,
            sum: 120_000_000_000,
        },
        DenyReason::BundleContainsGenericKind { inner_index: 0 },
        DenyReason::BundleDenied {
            inner_index: 0,
            deny_reason: Box::new(DenyReason::NoMatchingRule),
        },
        DenyReason::QuorumNotSatisfied {
            groups_short_by: vec!["main-signers".into()],
            combinator: "and".into(),
        },
        DenyReason::HomeDomainNotResolved {
            home_domain: "circle.com".into(),
        },
        DenyReason::Sep10SessionMissing {
            account_id: "GABC1".into(),
        },
        DenyReason::Sep45SessionMissing {
            contract_id: "CABC1".into(),
        },
        DenyReason::TotalBudgetExhausted {
            asset: "native".into(),
            max_stroops: 10,
            remaining_stroops: 0,
        },
        DenyReason::UnlistedBudgetExceeded {
            asset: "native".into(),
            bound: crate::policy::UnlistedBound::PerTx,
            max_stroops: 10,
            attempted_stroops: 11,
        },
        DenyReason::MemoBindingMismatch { kind: "id".into() },
        DenyReason::AccountFloorRefused {
            min_stroops: 10,
            balance_after_stroops: 9,
        },
        DenyReason::AccountUnread,
        DenyReason::AccountStale { age_ms: 120_001 },
    ];

    let mut codes: HashSet<&'static str> = HashSet::new();
    for v in &variants {
        let c = v.code();
        let expected = enumerate_deny_reason_for_test(v);
        assert_eq!(
            c, expected,
            "variant {v:?} returns code '{c}' but the test-side enumeration expects '{expected}'.  \
             If you renamed a wire code, update enumerate_deny_reason_for_test to match."
        );
        assert!(!c.is_empty(), "variant {v:?} has empty code()");
        // Codes are lowercase ASCII + digits + underscore + dot.
        // Dot is permitted for namespaced codes e.g. `sep10.session_missing`.
        assert!(
            c.chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' || ch == '.'),
            "variant {v:?} code '{c}' contains disallowed characters \
             (allowed: lowercase ASCII letters, digits, '_', '.')"
        );
        assert!(
            codes.insert(c),
            "wire code '{c}' is shared by two DenyReason variants (collision)"
        );
    }

    // Assert the representative list retains all 27 distinct wire-code entries.
    // Adding a new distinct wire code requires updating
    // `enumerate_deny_reason_for_test`, the `variants` vec, and this count.
    assert_eq!(
        variants.len(),
        27,
        "variants list count drifted from the expected representative wire-code count. \
         Update enumerate_deny_reason_for_test, the variants vec, and this assertion."
    );

    // Additional fixed-example payload checks for selected DenyReason variants.
    assert_eq!(
        DenyReason::PerTxCapExceeded {
            asset: "XLM".into(),
            max_stroops: 100,
            attempted_stroops: 200,
        }
        .code(),
        "per_tx_cap_exceeded"
    );
    assert_eq!(
        DenyReason::PerPeriodCapExceeded {
            asset: "XLM".into(),
            window: "rolling_24h".into(),
            max_stroops: 100,
            attempted_stroops: 200,
            period_used_stroops: 50,
        }
        .code(),
        "per_period_cap_exceeded"
    );
    assert_eq!(
        DenyReason::CounterpartyDenied {
            kind: "ADDRESS".into(),
            value: "GABC123".into(),
        }
        .code(),
        "counterparty_denied"
    );
    assert_eq!(
        DenyReason::MinimumReserveBreached {
            reserve_required_stroops: 5_000_000,
            balance_stroops: 4_000_000,
        }
        .code(),
        "minimum_reserve_breached"
    );
    assert_eq!(
        DenyReason::OwnerSignatureStale {
            rotated_at: "2026-04-29T00:00:00Z".into(),
        }
        .code(),
        "owner_signature_stale"
    );
    assert_eq!(
        DenyReason::EvaluationError {
            detail: "internal".into(),
        }
        .code(),
        "evaluation_error"
    );
    assert_eq!(
        DenyReason::BundleAggregateCapExceeded {
            asset: Some("USDC:GISSUER".into()),
            max: 100_000_000_000,
            sum: 120_000_000_000,
        }
        .code(),
        "bundle_aggregate_cap_exceeded"
    );
    assert_eq!(
        DenyReason::BundleContainsGenericKind { inner_index: 2 }.code(),
        "bundle_contains_generic_kind"
    );
    assert_eq!(
        DenyReason::QuorumNotSatisfied {
            groups_short_by: vec![],
            combinator: "And".to_owned(),
        }
        .code(),
        "quorum_not_satisfied"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Property 3b: Wire-code stability (payload-independence proptests)
// ─────────────────────────────────────────────────────────────────────────────
//
// Coverage scope: these 11 proptests check that the codes of 11
// payload-bearing `DenyReason` variants do not depend on their payloads.
// `deny_reason_wire_codes_are_unique` above builds one instance per wire
// code (27 in all); the four `*Overflow` variants share their codes with
// the matching `*Exceeded` variants and are not built there.

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    /// Property 3b: The `PerTxCapExceeded` wire code is payload-independent.
    ///
    /// For any combination of `asset`, `max_stroops`, and `attempted_stroops`,
    /// `DenyReason::PerTxCapExceeded.code()` is always `"per_tx_cap_exceeded"`.
    ///
    /// This property extends the uniqueness check above to confirm that the
    /// code string cannot change based on payload values, which would break
    /// client code parsing the wire response.
    #[test]
    fn prop_deny_reason_per_tx_cap_code_is_payload_independent(
        asset in "[a-z]{3,8}",
        max_stroops in 0_i128..=(i128::from(i64::MAX) * 2),
        attempted_stroops in 0_i128..=(i128::from(i64::MAX) * 4),
    ) {
        let reason = DenyReason::PerTxCapExceeded {
            asset,
            max_stroops,
            attempted_stroops,
        };
        prop_assert_eq!(reason.code(), "per_tx_cap_exceeded");
    }

    /// Property 3c: The `PerPeriodCapExceeded` wire code is payload-independent.
    #[test]
    fn prop_deny_reason_per_period_cap_code_is_payload_independent(
        asset in "[a-z]{3,8}",
        window in "[a-z0-9_]{3,16}",
        max_stroops in 0_i128..=(i128::from(i64::MAX) * 2),
        attempted_stroops in 0_i128..=(i128::from(i64::MAX) * 4),
        period_used_stroops in 0_i128..=(i128::from(i64::MAX) * 4),
    ) {
        let reason = DenyReason::PerPeriodCapExceeded {
            asset,
            window,
            max_stroops,
            attempted_stroops,
            period_used_stroops,
        };
        prop_assert_eq!(reason.code(), "per_period_cap_exceeded");
    }

    /// Property 3d: The `RateLimitExceeded` wire code is payload-independent.
    #[test]
    fn prop_deny_reason_rate_limit_code_is_payload_independent(
        window in "[a-z0-9_]{3,16}",
        max_calls in 0_u32..=10_000_u32,
        calls_in_window in 0_u32..=10_000_u32,
    ) {
        let reason = DenyReason::RateLimitExceeded {
            window,
            max_calls,
            calls_in_window,
        };
        prop_assert_eq!(reason.code(), "rate_limit_exceeded");
    }

    /// Property 3e: The `CounterpartyDenied` wire code is payload-independent.
    ///
    /// The `kind` and `value` payload fields must not affect the stable wire
    /// code `"counterparty_denied"`.
    #[test]
    fn prop_deny_reason_counterparty_denied_code_is_payload_independent(
        kind in "[A-Z_]{3,20}",
        value in "[A-Za-z0-9]{3,30}",
    ) {
        let reason = DenyReason::CounterpartyDenied { kind, value };
        prop_assert_eq!(reason.code(), "counterparty_denied");
    }

    /// Property 3f: The `MinimumReserveBreached` wire code is payload-independent.
    #[test]
    fn prop_deny_reason_minimum_reserve_code_is_payload_independent(
        reserve_required_stroops in 0_i128..=(i128::from(i64::MAX) * 2),
        balance_stroops in 0_i128..=(i128::from(i64::MAX) * 2),
    ) {
        let reason = DenyReason::MinimumReserveBreached {
            reserve_required_stroops,
            balance_stroops,
        };
        prop_assert_eq!(reason.code(), "minimum_reserve_breached");
    }

    /// Property 3g: The `OwnerSignatureStale` wire code is payload-independent.
    #[test]
    fn prop_deny_reason_owner_signature_stale_code_is_payload_independent(
        rotated_at in "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
    ) {
        let reason = DenyReason::OwnerSignatureStale { rotated_at };
        prop_assert_eq!(reason.code(), "owner_signature_stale");
    }

    /// Property 3h: The `CounterpartyKindUnsupported` wire code is payload-independent.
    #[test]
    fn prop_deny_reason_counterparty_kind_unsupported_code_is_payload_independent(
        kind in "[A-Z_]{3,20}",
    ) {
        let reason = DenyReason::CounterpartyKindUnsupported { kind };
        prop_assert_eq!(reason.code(), "counterparty_kind_unsupported");
    }

    /// Property 3i: The `EvaluationError` wire code is payload-independent.
    #[test]
    fn prop_deny_reason_evaluation_error_code_is_payload_independent(
        detail in "[a-zA-Z0-9 _.,:-]{0,128}",
    ) {
        let reason = DenyReason::EvaluationError { detail };
        prop_assert_eq!(reason.code(), "evaluation_error");
    }

    /// Property 3j: The `QuorumNotSatisfied` wire code is payload-independent.
    #[test]
    fn prop_deny_reason_quorum_not_satisfied_code_is_payload_independent(
        combinator in "[a-z]{2,8}",
    ) {
        let reason = DenyReason::QuorumNotSatisfied {
            groups_short_by: vec!["g1".into()],
            combinator,
        };
        prop_assert_eq!(reason.code(), "quorum_not_satisfied");
    }

    /// Property 3k: The `Sep10SessionMissing` wire code is payload-independent.
    ///
    /// For any `account_id` value, `DenyReason::Sep10SessionMissing.code()`
    /// always returns `"sep10.session_missing"`.
    #[test]
    fn prop_deny_reason_sep10_session_missing_code_is_payload_independent(
        account_id in "[A-Z2-7]{56}",
    ) {
        let reason = DenyReason::Sep10SessionMissing { account_id };
        prop_assert_eq!(reason.code(), "sep10.session_missing");
    }

    /// Property 3l: The `Sep45SessionMissing` wire code is payload-independent.
    ///
    /// For any `contract_id` value, `DenyReason::Sep45SessionMissing.code()`
    /// always returns `"sep45.session_missing"`.
    #[test]
    fn prop_deny_reason_sep45_session_missing_code_is_payload_independent(
        contract_id in "[A-Z2-7]{56}",
    ) {
        let reason = DenyReason::Sep45SessionMissing { contract_id };
        prop_assert_eq!(reason.code(), "sep45.session_missing");
    }
}
