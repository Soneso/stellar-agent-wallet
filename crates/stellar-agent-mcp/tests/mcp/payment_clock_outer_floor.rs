//! Payment clock boundaries and the strict outer toolset rule on the public
//! testnet payment routes, in both builds.
//!
//! Each harness signs a version 2 policy. The outer-only fixtures give only
//! `stellar_toolset_invoke` a criterion, isolating its strict evaluation.
//! The selection matrix also covers routed and shadowed floors.

use super::*;
use stellar_agent_core::wallet::WalletLifecycleError;

/// The source balance the harness endpoint reports.
const BALANCE: i128 = 500_000_000_000;
/// The fee of one single-operation payment at the harness fee statistics.
const FEE: i128 = 100;
/// The native balance one [`AMOUNT`] payment and its fee leave.
const NET: i128 = BALANCE - AMOUNT - FEE;
/// The protocol reserve of the source account, which has no subentries.
const RESERVES: i128 = 10_000_000;
const TOOLSET: &str = "payment-toolset";
const USDC: &str = "USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";

/// Rules whose outer `stellar_toolset_invoke` rule carries `outer` and
/// decides `outer_decision`, beside routed rules deciding `routed`.
fn outer_rules(outer: &str, outer_decision: &str, routed: &str) -> String {
    format!(
        r#"[[rules]]
match = {{ tool = "stellar_transaction_status", chain = "*" }}
criteria = []
decision = "allow"
[[rules]]
match = {{ tool = "stellar_toolset_invoke", chain = "stellar:testnet" }}
criteria = [{outer}]
decision = "{outer_decision}"
[[rules]]
match = {{ tool = "*", chain = "*" }}
criteria = []
decision = "{routed}"
"#
    )
}

fn floor(min: i128) -> String {
    format!("{{ kind = \"balance_floor\", min_stroops = \"{min}\" }}")
}

fn reserve(margin: i128) -> String {
    format!("{{ kind = \"minimum_reserve\", margin_stroops = {margin} }}")
}

/// A harness under `rules` with the payment toolset and its native grant,
/// plus a grant for [`USDC`] payments to [`DEST`].
async fn toolset_harness(name: &str, rules: &str) -> Harness {
    let mut h = Harness::with_versioned_rules(name, Outcome::Success, 2, rules).await;
    h.install_payment_toolset();
    let now = now_unix_ms().unwrap();
    let grant = build_attested_grant(
        TOOLSET.to_owned(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        "1.0.0".to_owned(),
        "0".repeat(64),
        "sign-payment".to_owned(),
        DEST.to_owned(),
        USDC.to_owned(),
        1,
        100_000_000,
        process_uid_for_attestation().unwrap(),
        now,
        TOOLSET_GRANT_DEFAULT_TTL_MS,
        &ATTESTATION_KEY,
        &stellar_agent_core::approval::AttestationBinding::new(&h.name, "stellar:testnet"),
    )
    .unwrap();
    ToolsetGrantStore::open(
        h.policy_dir.path().join("toolsets").join("grants.toml"),
        now,
    )
    .unwrap()
    .insert(grant)
    .unwrap();
    h
}

/// Records a covered native history for `h`'s profile, old enough that an
/// observation now is covered.
fn cover_native_history(h: &Harness) {
    let now = now_unix_ms().unwrap();
    let _clock = stellar_agent_network::clock::set_now_ms_for_test(now - 360_000);
    PersistedWindowStore::for_profile(&h.name)
        .record_and_persist(&h.profile, &[])
        .unwrap();
}

/// Ages every observation made from now on past the floor's limit.
struct StaleObservations {
    _observed: stellar_agent_network::clock::TestClockGuard,
    _queried: stellar_agent_core::policy::v1::criteria::state_store::QueryTimeGuard,
}

fn stale_observations() -> StaleObservations {
    let now = now_unix_ms().unwrap();
    StaleObservations {
        _observed: stellar_agent_network::clock::set_now_ms_for_test(now),
        _queried: stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(
            now + stellar_agent_core::policy::v1::criteria::balance_floor::MAX_OBSERVATION_AGE_MS
                + 1,
        ),
    }
}

/// The number of entries in `h`'s approval inbox.
fn pending(h: &Harness) -> usize {
    let path = h.store_path();
    if !path.exists() {
        return 0;
    }
    PendingApprovalStore::open(path).unwrap().len()
}

fn prepare_args(h: &Harness, asset: &str) -> Value {
    json!({"chain_id": "stellar:testnet", "source": h.source, "destination": DEST,
        "asset": asset, "amount_in_stroops": AMOUNT.to_string()})
}

/// The answer of `result`, which must be a tool result rather than a
/// protocol error.
fn answer(label: &str, result: Result<CallToolResult, rmcp::ErrorData>) -> Value {
    match result {
        Ok(result) => result_json(&result),
        Err(error) => panic!("{label}: a protocol error instead of a tool result: {error:?}"),
    }
}

fn toolset_commit(args: &StellarPayCommitArgs) -> StellarToolsetInvokeArgs {
    StellarToolsetInvokeArgs {
        toolset: TOOLSET.to_owned(),
        action: "stellar_pay_commit".to_owned(),
        chain_id: Some("stellar:testnet".to_owned()),
        args: pay_json(args),
    }
}

/// The effects a refused stage must leave as they were.
#[derive(Debug, PartialEq, Eq)]
struct Effects {
    /// A digest of the approval inbox's bytes.
    inbox: Option<u64>,
    nonce_reads: i64,
    signer_reads: i64,
    sends: usize,
}

fn effects(h: &Harness) -> Effects {
    Effects {
        inbox: std::fs::read(h.store_path()).ok().map(|bytes| {
            use std::hash::{Hash as _, Hasher as _};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            bytes.hash(&mut hasher);
            hasher.finish()
        }),
        nonce_reads: h.nonce_reads.load(Ordering::SeqCst),
        signer_reads: h.signer_reads.load(Ordering::SeqCst),
        sends: h.sends.lock().unwrap().len(),
    }
}

#[derive(Clone, Copy, Debug)]
enum Expect {
    /// The stage refuses with the code and leaves every effect unchanged.
    Refused(&'static str),
    /// The stage succeeds; a preparation queues an approval when set.
    Admitted { approval: bool },
}

struct Case {
    label: &'static str,
    outer: String,
    outer_decision: &'static str,
    routed: &'static str,
    asset: &'static str,
    cover: bool,
    stale: bool,
    expect: Expect,
}

impl Case {
    fn new(label: &'static str, outer: String, expect: Expect) -> Self {
        Self {
            label,
            outer,
            outer_decision: "allow",
            routed: "allow",
            asset: "native",
            cover: true,
            stale: false,
            expect,
        }
    }

    fn rules(&self) -> String {
        outer_rules(&self.outer, self.outer_decision, self.routed)
    }
}

/// The outer-only cases both public stages share. The routed and paired
/// rules allow every call, so only the strict outer evaluation can refuse.
fn outer_cases() -> Vec<Case> {
    vec![
        // A native debit plus its fee leaves one stroop less than the floor.
        Case::new(
            "floor-short",
            floor(NET + 1),
            Expect::Refused("account.floor_refused"),
        ),
        // Equality admits.
        Case::new(
            "floor-equal",
            floor(NET),
            Expect::Admitted { approval: false },
        ),
        // A credit payment debits only its native fee.
        Case {
            asset: USDC,
            ..Case::new(
                "floor-credit-short",
                floor(BALANCE - FEE + 1),
                Expect::Refused("account.floor_refused"),
            )
        },
        Case {
            asset: USDC,
            ..Case::new(
                "floor-credit-equal",
                floor(BALANCE - FEE),
                Expect::Admitted { approval: false },
            )
        },
        // The provisional outer gate defers the reserve; the strict one
        // applies it.
        Case::new(
            "reserve-short",
            reserve(NET - RESERVES + 1),
            Expect::Refused("policy.deny.minimum_reserve_breached"),
        ),
        Case::new(
            "reserve-funded",
            reserve(NET - RESERVES),
            Expect::Admitted { approval: false },
        ),
        // A strict outer approval requirement governs a routed Allow.
        Case {
            outer_decision: "require_approval",
            ..Case::new(
                "outer-approval",
                floor(NET),
                Expect::Admitted { approval: true },
            )
        },
        // An outer floor refusal precedes the routed approval.
        Case {
            routed: "require_approval",
            ..Case::new(
                "floor-short-routed-approval",
                floor(NET + 1),
                Expect::Refused("account.floor_refused"),
            )
        },
        // Read refusals of the outer floor's observation.
        Case {
            cover: false,
            ..Case::new("floor-unread", floor(1), Expect::Refused("account.unread"))
        },
        Case {
            stale: true,
            ..Case::new("floor-stale", floor(1), Expect::Refused("account.stale"))
        },
    ]
}

/// The failed expectations of one stage's `answer`, as messages.
fn check(
    label: &str,
    stage: &str,
    h: &Harness,
    before: &Effects,
    answer: &Value,
    expect: Expect,
) -> Vec<String> {
    let mut failures = Vec::new();
    let mut require = |holds: bool, what: &str| {
        if !holds {
            failures.push(format!("{stage} {label}: {what}: {answer}"));
        }
    };
    match expect {
        Expect::Refused(code) => {
            require(answer["error"]["code"] == code, &format!("refuses {code}"));
            let after = effects(h);
            require(
                &after == before,
                &format!("no later effect, {before:?} then {after:?}"),
            );
        }
        Expect::Admitted { approval } => {
            require(answer["ok"] == true, "admitted");
            if stage == "prepare" {
                require(answer["data"]["nonce"].is_string(), "a nonce");
                require(
                    answer["data"]["approval"].is_object() == approval,
                    &format!("approval queued: {approval}"),
                );
                require(pending(h) == usize::from(approval), "the inbox count");
            } else {
                require(
                    h.sends.lock().unwrap().len() == before.sends + 1,
                    "one send",
                );
            }
        }
    }
    failures
}

/// Testnet toolset preparation strictly evaluates the outer rule in the
/// routed stage after the early provisional gate admitted it. An outer-only
/// floor or reserve that the observed account cannot meet refuses with its
/// own code before any policy approval or nonce, an exactly sufficient floor
/// reaches the nonce, and a direct preparation under the same policy is not
/// governed by the outer rule.
#[tokio::test]
#[serial_test::serial(mainnet_clock)]
#[serial]
async fn testnet_toolset_prepare_strictly_checks_outer_floor() {
    let mut failures = Vec::new();
    for case in outer_cases() {
        let h = toolset_harness(&format!("outer-prepare-{}", case.label), &case.rules()).await;
        if case.cover {
            cover_native_history(&h);
        }
        let stale = case.stale.then(stale_observations);
        let before = effects(&h);
        let result = answer(
            case.label,
            h.prepare_pay_route(prepare_args(&h, case.asset), true)
                .await,
        );
        failures.extend(check(
            case.label,
            "prepare",
            &h,
            &before,
            &result,
            case.expect,
        ));
        drop(stale);
        if case.label == "floor-short" {
            let direct = answer(
                case.label,
                h.prepare_pay_route(prepare_args(&h, case.asset), false)
                    .await,
            );
            if direct["ok"] != true {
                failures.push(format!("a direct payment is admitted: {direct}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Testnet toolset envelope commit strictly evaluates the outer rule in the
/// commit's routed stage. Each payment is prepared on the direct route, which
/// the outer rule does not govern. An outer-only floor or reserve the
/// observed account cannot meet refuses before nonce or proof use, signing
/// or sending, with and without a genuine approval; an exactly sufficient
/// floor sends once.
#[tokio::test]
#[serial_test::serial(mainnet_clock)]
#[serial]
async fn testnet_toolset_envelope_commit_strictly_checks_outer_floor() {
    let mut cases: Vec<(Case, bool)> = outer_cases()
        .into_iter()
        .filter(|case| case.outer_decision == "allow" && case.routed == "allow")
        .map(|case| (case, false))
        .collect();
    cases.push((
        Case {
            routed: "require_approval",
            ..Case::new(
                "floor-short-approved",
                floor(NET + 1),
                Expect::Refused("account.floor_refused"),
            )
        },
        true,
    ));
    cases.push((
        Case {
            routed: "require_approval",
            ..Case::new(
                "floor-equal-approved",
                floor(NET),
                Expect::Admitted { approval: true },
            )
        },
        true,
    ));
    let mut failures = Vec::new();
    for (case, approved) in cases {
        let h = toolset_harness(&format!("outer-commit-{}", case.label), &case.rules()).await;
        if case.cover {
            cover_native_history(&h);
        }
        let prepared = answer(
            case.label,
            h.prepare_pay_route(prepare_args(&h, case.asset), false)
                .await,
        );
        assert_eq!(prepared["ok"], true, "{}: {prepared}", case.label);
        let approval = approved.then(|| h.attest(&prepared["data"]));
        let mut args = h.pay_args(&prepared["data"], AMOUNT, approval);
        args.asset = case.asset.to_owned();
        let stale = case.stale.then(stale_observations);
        let before = effects(&h);
        let result = answer(
            case.label,
            h.server
                .call_stellar_toolset_invoke(toolset_commit(&args))
                .await,
        );
        failures.extend(check(
            case.label,
            "commit",
            &h,
            &before,
            &result,
            case.expect,
        ));
        drop(stale);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A newly retained native obligation makes a previously funded preparation
/// fail its outer floor at commit, without consuming its nonce or approval.
#[tokio::test]
#[serial_test::serial(mainnet_clock)]
#[serial]
async fn testnet_toolset_commit_counts_exposure_retained_after_preparation() {
    use stellar_agent_network::mainnet::{MainnetConsumer, digest::BindingFacts};
    use stellar_agent_network::policy_state::{
        MintAuthority, MintRequest, OperationStatus, PolicyAuthorityBinding,
        ledger::{DomainBinding, NativeReservation},
    };
    for approved in [false, true] {
        let routed = if approved {
            "require_approval"
        } else {
            "allow"
        };
        let h = toolset_harness(
            &format!("retained-after-prepare-{approved}"),
            &outer_rules(&floor(NET), "allow", routed),
        )
        .await;
        cover_native_history(&h);
        let prepared = answer(
            "funded preparation",
            h.prepare_pay_route(prepare_args(&h, "native"), true).await,
        );
        assert_eq!(prepared["ok"], true, "{prepared}");
        let approval = approved.then(|| h.attest(&prepared["data"]));
        let args = h.pay_args(&prepared["data"], AMOUNT, approval);
        let store = PersistedWindowStore::for_profile(&h.name);
        assert_eq!(
            OperationStatus::new(&store, &h.profile)
                .native_reserved_stroops(None)
                .unwrap(),
            0
        );
        let now = now_unix_ms().unwrap();
        let policy =
            std::fs::read_to_string(h.policy_dir.path().join(format!("{}.toml", h.name))).unwrap();
        let policy_digest = digest(&canonical_bytes(&policy).unwrap());
        let authority = PolicyAuthorityBinding {
            policy_digest,
            policy_sequence: 1,
            rule_index: 0,
            evaluated_at_ms: now,
            governing_until_ms: now + 60_000,
            scope: stellar_agent_core::mainnet::decision::AuthorityScope::Classic,
        };
        store
            .mint_authorization(
                &h.profile,
                &MintRequest {
                    pair_policy:
                        stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                    chain: h.profile.chain_id,
                    binding: DomainBinding::Soroban {
                        intent_digest: [0x73; 32],
                    },
                    consumer: MainnetConsumer::X402Create,
                    policy_sequence: 1,
                    policy_digest,
                    bindings: BindingFacts {
                        endpoint: Some([1; 32]),
                        signer: [2; 32],
                        policy: [3; 32],
                        enablement: [4; 32],
                        witness: None,
                        reservation: None,
                        authority: authority.digest(),
                        audit: [5; 32],
                        restriction: None,
                    },
                    authority: MintAuthority::Policy(authority),
                    chain_deadline_ms: None,
                    restriction_end_ms: None,
                    authorization_ttl_ms: 60_000,
                    holds: vec![],
                    parent: None,
                    operation: None,
                    intent_digest: None,
                    predecessor: None,
                    approval_operation: None,
                    native_reservation: Some(NativeReservation {
                        debit_stroops: 1,
                        fee_stroops: 0,
                    }),
                    floor: None,
                },
            )
            .unwrap();
        assert_eq!(
            OperationStatus::new(&store, &h.profile)
                .native_reserved_stroops(None)
                .unwrap(),
            1
        );
        let before = effects(&h);
        let ledger = std::fs::read(store.path()).unwrap();
        let audit = crate::common::audit_rows(&h.profile);
        let result = answer(
            "retained exposure commit",
            h.server
                .call_stellar_toolset_invoke(toolset_commit(&args))
                .await,
        );
        assert_eq!(
            result["error"]["code"], "account.floor_refused",
            "approved={approved}: {result}"
        );
        assert_eq!(
            effects(&h),
            before,
            "no nonce, proof, signer or send effect"
        );
        assert_eq!(
            std::fs::read(store.path()).unwrap(),
            ledger,
            "retained obligations unchanged"
        );
        assert_eq!(
            crate::common::audit_rows(&h.profile),
            audit,
            "no later audit row"
        );
    }
}

/// Only first matching rules select a floor observation. Routed and outer
/// minima share that observation at each stage, including equal minima.
#[tokio::test]
#[serial_test::serial(mainnet_clock)]
#[serial]
async fn testnet_toolset_floor_selection_matrix() {
    async fn source_reads(h: &Harness) -> usize {
        let key = account_ledger_key_xdr(&h.source);
        h.rpc
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| {
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                body["method"] == "getLedgerEntries"
                    && body["params"]["keys"]
                        .as_array()
                        .is_some_and(|keys| keys.iter().any(|entry| entry == &key))
            })
            .count()
    }
    let mut baseline = None;
    for (label, routed, outer, shadowed) in [
        ("neither", None, None, false),
        ("routed-only", Some(NET), None, false),
        ("outer-only", None, Some(NET), false),
        ("routed-larger", Some(NET), Some(NET - 1), false),
        ("outer-larger", Some(NET - 1), Some(NET), false),
        ("equal", Some(NET), Some(NET), false),
        ("shadowed", None, None, true),
    ] {
        let mut rules = String::new();
        for (tool, minimum) in [
            ("stellar_pay", routed),
            ("stellar_pay_commit", routed),
            ("stellar_toolset_invoke", outer),
        ] {
            let criterion = minimum.map(floor).unwrap_or_default();
            rules.push_str(&format!(
                "[[rules]]\nmatch = {{ tool = \"{tool}\", chain = \"stellar:testnet\" }}\ncriteria = [{criterion}]\ndecision = \"allow\"\n"
            ));
            if shadowed {
                rules.push_str(&format!(
                    "[[rules]]\nmatch = {{ tool = \"{tool}\", chain = \"stellar:testnet\" }}\ncriteria = [{}]\ndecision = \"allow\"\n",
                    floor(BALANCE + 1)
                ));
            }
        }
        let h = toolset_harness(&format!("floor-matrix-{label}"), &rules).await;
        cover_native_history(&h);
        let before = source_reads(&h).await;
        let prepared = answer(
            label,
            h.prepare_pay_route(prepare_args(&h, "native"), true).await,
        );
        assert_eq!(prepared["ok"], true, "{label}: {prepared}");
        let after_prepare = source_reads(&h).await;
        let args = h.pay_args(&prepared["data"], AMOUNT, None);
        let committed = answer(
            label,
            h.server
                .call_stellar_toolset_invoke(toolset_commit(&args))
                .await,
        );
        assert_eq!(committed["ok"], true, "{label}: {committed}");
        assert_eq!(h.sends.lock().unwrap().len(), 1, "{label}");
        let counts = (
            after_prepare - before,
            source_reads(&h).await - after_prepare,
        );
        if let Some((prepare_base, commit_base)) = baseline {
            let selected = usize::from(routed.is_some() || outer.is_some());
            assert_eq!(
                counts,
                (prepare_base + selected, commit_base + selected),
                "{label}: one shared selected source per stage"
            );
        } else {
            baseline = Some(counts);
        }
        drop(h);
        if label == "outer-only" {
            let h = toolset_harness("floor-direct-control", &rules).await;
            let before = source_reads(&h).await;
            let prepared = answer(
                label,
                h.prepare_pay_route(prepare_args(&h, "native"), false).await,
            );
            assert_eq!(
                prepared["ok"], true,
                "direct preparation ignores the outer floor"
            );
            let after_prepare = source_reads(&h).await;
            let args = h.pay_args(&prepared["data"], AMOUNT, None);
            let committed = answer(label, h.server.call_stellar_pay_commit(args).await);
            assert_eq!(
                committed["ok"], true,
                "direct commit ignores the outer floor"
            );
            assert_eq!(h.sends.lock().unwrap().len(), 1);
            assert_eq!(
                Some((
                    after_prepare - before,
                    source_reads(&h).await - after_prepare
                )),
                baseline,
                "direct calls select no outer observation, even without native coverage"
            );
        }
        if routed.is_some() || outer.is_some() {
            for commit in [false, true] {
                let h = toolset_harness(&format!("floor-short-{label}-{commit}"), &rules).await;
                cover_native_history(&h);
                let prepared = if commit {
                    let prepared = answer(
                        label,
                        h.prepare_pay_route(prepare_args(&h, "native"), true).await,
                    );
                    assert_eq!(prepared["ok"], true, "{label}: funded preparation");
                    Some(h.pay_args(&prepared["data"], AMOUNT, None))
                } else {
                    None
                };
                let key = account_ledger_key_xdr(&h.source);
                Mock::given(method("POST"))
                    .and(wiremock::matchers::body_partial_json(json!({
                        "method": "getLedgerEntries", "params": { "keys": [key] }
                    })))
                    .respond_with(crate::common::TimeoutRpc::new(vec![(
                        key,
                        account_entry_xdr_with_seq(
                            &h.source,
                            i64::try_from(BALANCE - 1).unwrap(),
                            0,
                            42,
                        ),
                    )]))
                    .with_priority(1)
                    .mount(&h.rpc)
                    .await;
                let before = effects(&h);
                let audit = crate::common::audit_rows(&h.profile);
                let result = match prepared {
                    Some(args) => {
                        h.server
                            .call_stellar_toolset_invoke(toolset_commit(&args))
                            .await
                    }
                    None => h.prepare_pay_route(prepare_args(&h, "native"), true).await,
                };
                let result = answer(label, result);
                assert_eq!(
                    result["error"]["code"], "account.floor_refused",
                    "{label}, commit={commit}: the larger minimum governs: {result}"
                );
                assert_eq!(effects(&h), before, "{label}: no later effect");
                assert_eq!(
                    crate::common::audit_rows(&h.profile),
                    audit,
                    "{label}: no later audit row"
                );
            }
        }
    }
}

// ── Payment clock boundaries ────────────────────────────────────────────────

fn clock_failure() -> WalletLifecycleError {
    WalletLifecycleError::ClockError {
        detail: "scripted clock failure".to_owned(),
        source: None,
    }
}

/// Fails only the `failing`th wall-clock read on this thread from now on.
/// The returned counter holds the number of reads made so far.
fn fail_read(
    failing: usize,
) -> (
    stellar_agent_core::timefmt::test_clock::Guard,
    Arc<AtomicUsize>,
) {
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&reads);
    let guard =
        stellar_agent_core::timefmt::test_clock::install(Arc::new(MockClock::new(move || {
            let read = counted.fetch_add(1, Ordering::SeqCst) + 1;
            if read == failing {
                return Err(clock_failure());
            }
            Ok(u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap())
        })));
    (guard, reads)
}

/// The failure, if any, of `answer` to be the typed wallet clock envelope.
fn clock_result_failure(
    label: &str,
    answer: &Result<CallToolResult, rmcp::ErrorData>,
) -> Option<String> {
    let answer = match answer {
        Ok(answer) => answer,
        Err(error) => {
            return Some(format!(
                "{label}: a protocol error instead of wallet.clock_error: {error:?}"
            ));
        }
    };
    let wire = result_json(answer);
    (answer.is_error != Some(true)
        || wire["ok"] != false
        || wire["error"]["code"] != "wallet.clock_error")
        .then(|| format!("{label}: not the wallet clock envelope: {wire}"))
}

/// The stage a scripted clock read fails in.
#[derive(Clone, Copy, Debug)]
enum Stage {
    Prepare { toolset: bool },
    Commit { toolset: bool },
}

/// One run of [`stopping_reads`].
struct Run {
    failing: usize,
    answer: Result<CallToolResult, rmcp::ErrorData>,
    /// The signer key's read count before and after the run.
    signer_reads: (i64, i64),
    /// Whether the run read the nonce key.
    nonce_read: bool,
    /// The approval inbox's entry count before and after the run.
    pending: (usize, usize),
    /// The endpoint's send count before and after the run.
    sends: (usize, usize),
}

impl Run {
    fn label(&self, label: &str) -> String {
        format!("{label} at read {}", self.failing)
    }

    /// The failures of a stopped run that must have changed nothing after
    /// its failed read: no approval write unless `persisted`, and no send.
    fn effect_failures(&self, label: &str, persisted: bool) -> Vec<String> {
        let mut failures = Vec::new();
        let (before, after) = self.pending;
        if after != before + usize::from(persisted) {
            failures.push(format!(
                "{}: inbox entries {before} then {after}",
                self.label(label)
            ));
        }
        if self.sends.0 != self.sends.1 {
            failures.push(format!("{}: sent", self.label(label)));
        }
        failures
    }
}

/// Runs `stage` once for each failing wall-clock read 1, 2, …, each
/// preparing a distinct amount, and each on a fresh direct preparation for
/// a commit, until a run makes fewer reads than the failing one. Returns, in
/// order, the runs whose failed read stopped the stage: the answer is not a
/// success. A run whose failed read the stage tolerates is skipped.
async fn stopping_reads(h: &Harness, stage: Stage) -> Vec<Run> {
    let mut runs = Vec::new();
    for failing in 1..1_000 {
        let amount = AMOUNT - i128::try_from(failing).unwrap();
        let mut args = prepare_args(h, "native");
        args["amount_in_stroops"] = json!(amount.to_string());
        let commit = match stage {
            Stage::Prepare { .. } => None,
            Stage::Commit { .. } => {
                let prepared = h.simulate_pay(amount).await;
                assert_eq!(prepared["ok"], true, "{prepared}");
                Some(h.pay_args(&prepared["data"], amount, None))
            }
        };
        let before = h.nonce_reads.load(Ordering::SeqCst);
        let pending_before = pending(h);
        let sends_before = h.sends.lock().unwrap().len();
        let signer_before = h.signer_reads.load(Ordering::SeqCst);
        let (guard, reads) = fail_read(failing);
        let answer = match (stage, commit) {
            (Stage::Prepare { toolset }, _) => h.prepare_pay_route(args, toolset).await,
            (Stage::Commit { toolset: true }, Some(args)) => {
                h.server
                    .call_stellar_toolset_invoke(toolset_commit(&args))
                    .await
            }
            (Stage::Commit { toolset: false }, Some(args)) => {
                h.server.call_stellar_pay_commit(args).await
            }
            (Stage::Commit { .. }, None) => unreachable!(),
        };
        drop(guard);
        if reads.load(Ordering::SeqCst) < failing {
            return runs;
        }
        let stopped = answer
            .as_ref()
            .map_or(true, |result| result.is_error == Some(true));
        if stopped {
            runs.push(Run {
                failing,
                answer,
                signer_reads: (signer_before, h.signer_reads.load(Ordering::SeqCst)),
                nonce_read: h.nonce_reads.load(Ordering::SeqCst) != before,
                pending: (pending_before, pending(h)),
                sends: (sends_before, h.sends.lock().unwrap().len()),
            });
        }
    }
    panic!("{stage:?}: the stage never completed");
}

/// The last stopped run before the nonce key, with the runs after it.
fn last_before_the_nonce_key(mut runs: Vec<Run>) -> (Run, Vec<Run>) {
    let at = runs
        .iter()
        .rposition(|run| !run.nonce_read)
        .expect("a stopped run precedes the nonce key");
    let after = runs.split_off(at + 1);
    (runs.pop().unwrap(), after)
}

/// Owned payment clock reads return the typed `wallet.clock_error` business
/// result on the public routes and stop the stage:
///
/// - C2, the nonce-mint clock of a direct and a toolset preparation, is the
///   last wall-clock read before the nonce key; an approval persisted before
///   it stays.
/// - C3, the envelope commit clock, is the last wall-clock read before the
///   nonce key on the direct route; on the toolset route the grant lease
///   reads twice more between them.
/// - C9, the approval-insertion clock of a direct and a toolset preparation,
///   fails before the approval write and before any nonce.
/// - C8, the off-mainnet toolset commit queue clock, fails before the
///   approval write, nonce use or send.
#[tokio::test]
#[serial]
async fn payment_clock_failures_are_business_results() {
    let mut failures = Vec::new();
    // C2 under an allowing policy, and after a persisted approval.
    for (routed, toolset) in [
        ("allow", false),
        ("allow", true),
        ("require_approval", false),
        ("require_approval", true),
    ] {
        let label = format!("C2 {routed} toolset={toolset}");
        let h = toolset_harness(
            &format!("clock-c2-{}-{toolset}", routed.replace('_', "-")),
            &outer_rules("", "allow", routed),
        )
        .await;
        let runs = stopping_reads(&h, Stage::Prepare { toolset }).await;
        let (c2, _) = last_before_the_nonce_key(runs);
        failures.extend(clock_result_failure(&c2.label(&label), &c2.answer));
        failures.extend(c2.effect_failures(&label, routed == "require_approval"));
    }

    // C3 on both envelope commit routes, and C6 on the toolset route. The
    // stopped runs, by the wall-clock read that fails:
    //
    // - Direct route: reads 1, 3 and 4 stop before the nonce key, and read 2
    //   is tolerated, so that commit sends. Read 4 is C3. Read 5 is the first
    //   run that reads the nonce key.
    // - Toolset route: reads 1, 2, 3, 5, 6, 7 and 8 stop before the nonce
    //   key, and read 4 is tolerated, so that commit sends. Read 6 is C3, and
    //   reads 7 and 8 are the grant lease reads. Read 9 is C6, the
    //   restriction clock, and the first run that reads the nonce key.
    //
    // C3 and both lease reads return the same wallet clock error, so the read
    // index identifies each run.
    for (toolset, c3_read, nonce_key_read, nonce_key_role) in [
        (false, 4, 5, "the first run that reads the nonce key"),
        (true, 6, 9, "C6, the first run that reads the nonce key"),
    ] {
        let label = format!("C3 toolset={toolset}");
        let h = toolset_harness(
            &format!("clock-c3-{toolset}"),
            &outer_rules("", "allow", "allow"),
        )
        .await;
        let runs = stopping_reads(&h, Stage::Commit { toolset }).await;
        let (mut before, after): (Vec<Run>, Vec<Run>) =
            runs.into_iter().partition(|run| !run.nonce_read);
        let first_after = after
            .first()
            .expect("a stopped run follows the nonce key")
            .failing;
        assert_eq!(
            first_after, nonce_key_read,
            "{label}: read {nonce_key_read} is {nonce_key_role}"
        );
        if toolset {
            let lease_reads = 2;
            assert!(
                before.len() > lease_reads,
                "{label}: C3 and {lease_reads} grant lease reads stop the stage before the nonce key, but {} stopped runs precede it",
                before.len()
            );
            let leases = before.split_off(before.len() - lease_reads);
            let lease_indexes: Vec<usize> = leases.iter().map(|run| run.failing).collect();
            assert_eq!(
                lease_indexes,
                [7, 8],
                "{label}: reads 7 and 8 are the grant lease reads, the last stopped runs before the nonce key"
            );
            for lease in leases {
                let label = format!("{label} lease");
                failures.extend(clock_result_failure(&lease.label(&label), &lease.answer));
                failures.extend(lease.effect_failures(&label, false));
                if lease.signer_reads.0 != lease.signer_reads.1 {
                    failures.push(format!("{}: read the signer", lease.label(&label)));
                }
            }
        }
        let c3 = before.pop().expect("a stopped run precedes the nonce key");
        assert_eq!(
            c3.failing, c3_read,
            "{label}: read {c3_read} is C3, the envelope commit clock"
        );
        failures.extend(clock_result_failure(&c3.label(&label), &c3.answer));
        failures.extend(c3.effect_failures(&label, false));
        if toolset {
            let label = "C6";
            let c6 = after
                .into_iter()
                .next()
                .expect("a stopped run follows the nonce key");
            failures.extend(clock_result_failure(&c6.label(label), &c6.answer));
            failures.extend(c6.effect_failures(label, false));
            if c6.signer_reads.0 != c6.signer_reads.1 {
                failures.push(format!("{}: read the signer", c6.label(label)));
            }
        }
    }

    // C9 on both preparation routes, and C8 on the routed commit queue.
    let mut h = toolset_harness("clock-c9-c8", &outer_rules("", "allow", "require_approval")).await;
    let prepared = h.simulate_pay(AMOUNT).await;
    assert_eq!(prepared["ok"], true, "{prepared}");
    let args = h.pay_args(&prepared["data"], AMOUNT, None);
    h.server
        .set_clock_for_test(Arc::new(MockClock::new(|| Err(clock_failure()))));
    for toolset in [false, true] {
        let label = format!("C9 toolset={toolset}");
        let before = effects(&h);
        let answer = h
            .prepare_pay_route(prepare_args(&h, "native"), toolset)
            .await;
        failures.extend(clock_result_failure(&label, &answer));
        let after = effects(&h);
        if after != before {
            failures.push(format!(
                "{label}: no later effect: {before:?} then {after:?}"
            ));
        }
    }
    let before = effects(&h);
    let answer = h
        .server
        .call_stellar_toolset_invoke(toolset_commit(&args))
        .await;
    failures.extend(clock_result_failure("C8", &answer));
    let after = effects(&h);
    if after != before {
        failures.push(format!("C8: no later effect: {before:?} then {after:?}"));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
