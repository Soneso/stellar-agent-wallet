//! Source-scan regression tests for the audit-writer `(path, key)`
//! discipline.
//!
//! `AuditWriterRegistry` pins one `(path, hmac_key)` pair per profile name
//! for the process lifetime: the first open wins, and any later open with a
//! divergent pair fails (`PathMismatch`/`HmacKeyMismatch`), bricking audit
//! acquisition for that profile name until the process restarts. Every
//! production call site must therefore register the profile's configured
//! `audit_log_path` under the profile's audit chain-root key discipline —
//! never a name-derived default path.

#![allow(clippy::expect_used, clippy::panic, reason = "test-only")]

use stellar_agent_test_support::source_order::{function_body, production_half};

fn call_indices(hay: &str, needles: &[&str]) -> Vec<usize> {
    let mut out = Vec::new();
    for needle in needles {
        let mut at = 0;
        while let Some(rel) = hay[at..].find(needle) {
            let i = at + rel;
            // Exclude fn definitions and rustdoc mentions.
            let prefix = &hay[..i];
            if !prefix.ends_with("fn ") && !prefix.ends_with("async fn ") {
                let line_start = prefix.rfind('\n').map_or(0, |p| p + 1);
                if !hay[line_start..i].trim_start().starts_with("///")
                    && !hay[line_start..i].trim_start().starts_with("//")
                {
                    out.push(i);
                }
            }
            at = i + needle.len();
        }
    }
    out.sort_unstable();
    out
}

fn walk(dir: &std::path::Path, needle: &str, hits: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(dir).expect("read_dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            walk(&path, needle, hits);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let source = std::fs::read_to_string(&path).expect("read source");
            if production_half(&source).contains(needle) {
                hits.push((path.display().to_string(), source));
            }
        }
    }
}

/// No production source in the CLI crate opens [`AuditWriterRegistry`]
/// directly: every CLI acquisition routes through
/// `stellar_agent_network::audit_acquisition`.
#[test]
fn no_cli_source_opens_the_audit_writer_registry() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut hits = Vec::new();
    walk(&src, "AuditWriterRegistry::get_or_open", &mut hits);

    let paths: Vec<&str> = hits.iter().map(|(path, _)| path.as_str()).collect();
    assert!(
        paths.is_empty(),
        "CLI production code must acquire audit writers through \
         stellar_agent_network::audit_acquisition rather than \
         AuditWriterRegistry::get_or_open directly. Call sites: {paths:?}"
    );

    let mut owner_hits = Vec::new();
    walk(&src, "audit_acquisition::", &mut owner_hits);
    assert!(
        owner_hits
            .iter()
            .any(|(path, _)| std::path::Path::new(path).ends_with("commands/value_audit.rs")),
        "expected commands/value_audit.rs to delegate to audit_acquisition::"
    );
}

/// No production code in this crate derives an audit-log path from a profile
/// name. Every reader, the startup advisory included, takes the path from the
/// loaded profile's `audit_log_path`, so a profile configuring a non-default
/// location is scanned and written at that location only.
#[test]
fn no_production_code_derives_the_default_audit_path() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut hits = Vec::new();
    walk(&src, "default_audit_log_path_for(", &mut hits);

    let paths: Vec<&str> = hits.iter().map(|(path, _)| path.as_str()).collect();
    assert!(
        paths.is_empty(),
        "default_audit_log_path_for must not be called from production code; resolve \
         the audit path from the loaded profile. Call sites: {paths:?}"
    );
}

struct CallSite {
    pos: usize,
    from_macro: bool,
}

struct AuditOrderPositions {
    acquires: Vec<CallSite>,
    signers: Vec<CallSite>,
    submits: Vec<CallSite>,
}

fn scan_audit_order(source: &str, signer_load: &str, submit_call: &str) -> AuditOrderPositions {
    use syn::visit::Visit as _;

    struct Visitor<'a> {
        signer_load: &'a str,
        submit_call: &'a str,
        step: usize,
        acquires: Vec<CallSite>,
        signers: Vec<CallSite>,
        submits: Vec<CallSite>,
    }

    impl Visitor<'_> {
        fn record_call(&mut self, ident: &syn::Ident, from_macro: bool) {
            let site = CallSite {
                pos: self.step,
                from_macro,
            };
            self.step += 1;
            if ident == "open_audit_writer" {
                self.acquires.push(site);
            } else if ident == self.signer_load {
                self.signers.push(site);
            } else if ident == self.submit_call {
                self.submits.push(site);
            }
        }

        fn walk_macro_tokens(&mut self, input: syn::parse::ParseStream<'_>) -> syn::Result<()> {
            while !input.is_empty() {
                if input.peek(syn::Ident) {
                    let ident: syn::Ident = input.parse()?;
                    if input.peek(syn::token::Paren) {
                        self.record_call(&ident, true);
                        let content;
                        syn::parenthesized!(content in input);
                        self.walk_macro_tokens(&content)?;
                    }
                } else if input.peek(syn::token::Paren) {
                    let content;
                    syn::parenthesized!(content in input);
                    self.walk_macro_tokens(&content)?;
                } else if input.peek(syn::token::Brace) {
                    let content;
                    syn::braced!(content in input);
                    self.walk_macro_tokens(&content)?;
                } else if input.peek(syn::token::Bracket) {
                    let content;
                    syn::bracketed!(content in input);
                    self.walk_macro_tokens(&content)?;
                } else {
                    input.step(|cursor| {
                        cursor
                            .token_tree()
                            .map(|(_, next)| ((), next))
                            .ok_or_else(|| cursor.error("unexpected end of macro tokens"))
                    })?;
                }
            }
            Ok(())
        }
    }

    impl<'ast> syn::visit::Visit<'ast> for Visitor<'_> {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = &*node.func
                && let Some(segment) = path.path.segments.last()
            {
                self.record_call(&segment.ident, false);
            }
            syn::visit::visit_expr_call(self, node);
        }

        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            for attr in &node.attrs {
                self.visit_attribute(attr);
            }
            self.visit_expr(&node.receiver);
            self.record_call(&node.method, false);
            if let Some(turbofish) = &node.turbofish {
                self.visit_angle_bracketed_generic_arguments(turbofish);
            }
            for arg in &node.args {
                self.visit_expr(arg);
            }
        }

        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            node.parse_body_with(|input: syn::parse::ParseStream<'_>| {
                self.walk_macro_tokens(input)
            })
            .expect("walk macro tokens");
            syn::visit::visit_macro(self, node);
        }
    }

    let parsed = syn::parse_file(source).expect("parse Rust source");
    let mut visitor = Visitor {
        signer_load,
        submit_call,
        step: 0,
        acquires: Vec::new(),
        signers: Vec::new(),
        submits: Vec::new(),
    };
    visitor.visit_file(&parsed);
    AuditOrderPositions {
        acquires: visitor.acquires,
        signers: visitor.signers,
        submits: visitor.submits,
    }
}

fn check_audit_order(
    file: &str,
    source: &str,
    signer_load: &str,
    submit_call: &str,
    all_signers_between: bool,
) -> Result<(), String> {
    let pos = scan_audit_order(source, signer_load, submit_call);
    let acquire = pos
        .acquires
        .iter()
        .find(|call| !call.from_macro)
        .map(|call| call.pos)
        .ok_or_else(|| format!("{file}: missing the audit pre-flight"))?;
    let first_direct_signer = pos
        .signers
        .iter()
        .find(|call| !call.from_macro)
        .map(|call| call.pos)
        .ok_or_else(|| format!("{file}: missing the signer load"))?;
    let signer = pos
        .signers
        .first()
        .map_or(first_direct_signer, |call| call.pos);
    let submit = pos
        .submits
        .iter()
        .find(|call| !call.from_macro)
        .map(|call| call.pos)
        .ok_or_else(|| format!("{file}: missing the submit call"))?;
    if acquire >= signer {
        return Err(format!(
            "{file}: the audit writer must be acquired BEFORE the signing key \
             is loaded (fail-closed pre-flight)"
        ));
    }
    if acquire >= submit {
        return Err(format!(
            "{file}: the audit writer must be acquired BEFORE the submit call \
             (fail-closed pre-flight), not after"
        ));
    }
    if first_direct_signer >= submit {
        return Err(format!(
            "{file}: the signing key must be loaded BEFORE the submit call"
        ));
    }
    if all_signers_between
        && !pos
            .signers
            .iter()
            .all(|call| acquire < call.pos && call.pos < submit)
    {
        return Err(format!(
            "{file}: every rule signer call must follow the first audit acquisition \
             and precede the first submit call"
        ));
    }
    Ok(())
}

fn check_ceremony_call(file: &str, helper_source: &str) -> Result<(), String> {
    let pos = scan_audit_order(helper_source, "software_signer_after_preflight", "");
    if pos.signers.iter().any(|call| !call.from_macro) {
        Ok(())
    } else {
        Err(format!(
            "{file}: resolve_rule_signer must load the software signer through \
             software_signer_after_preflight"
        ))
    }
}

#[test]
fn audit_order_scan_rejects_noncode_decoys() {
    let valid = r#"
        fn run() {
            open_audit_writer();
            resolve_signer();
            submit_multicall_bundle();
        }
    "#;
    assert!(
        check_audit_order(
            "valid.rs",
            valid,
            "resolve_signer",
            "submit_multicall_bundle",
            false
        )
        .is_ok(),
        "real calls in the right order must be accepted"
    );

    let reversed = r#"
        fn run() {
            submit_multicall_bundle();
            resolve_signer();
            open_audit_writer();
        }
    "#;
    assert!(
        check_audit_order(
            "reversed.rs",
            reversed,
            "resolve_signer",
            "submit_multicall_bundle",
            false
        )
        .is_err(),
        "real calls in reverse order must be refused"
    );

    for (label, snippet) in [
        (
            "line comment acquisition",
            r#"
                fn run() {
                    // open_audit_writer()
                    resolve_signer();
                    submit_multicall_bundle();
                }
            "#,
        ),
        (
            "block comment acquisition",
            r#"
                fn run() {
                    /* open_audit_writer() */
                    resolve_signer();
                    submit_multicall_bundle();
                }
            "#,
        ),
        (
            "string literal acquisition",
            r#"
                fn run() {
                    let _ = "open_audit_writer()";
                    resolve_signer();
                    submit_multicall_bundle();
                }
            "#,
        ),
        (
            "raw string literal acquisition",
            r####"
                fn run() {
                    let _ = r#"open_audit_writer()"#;
                    resolve_signer();
                    submit_multicall_bundle();
                }
            "####,
        ),
        (
            "comment-only submit",
            r#"
                fn run() {
                    open_audit_writer();
                    resolve_signer();
                    // submit_multicall_bundle()
                }
            "#,
        ),
        (
            "string-only submit",
            r#"
                fn run() {
                    open_audit_writer();
                    resolve_signer();
                    let _ = "submit_multicall_bundle()";
                }
            "#,
        ),
    ] {
        assert!(
            check_audit_order(
                label,
                snippet,
                "resolve_signer",
                "submit_multicall_bundle",
                false
            )
            .is_err(),
            "{label}: decoy must be refused"
        );
    }
}

#[test]
fn audit_order_scan_tracks_method_and_macro_calls() {
    for (label, snippet) in [
        (
            "macro-body signer before acquisition",
            r#"
                fn run() {
                    tokio::join!(resolve_rule_signer());
                    open_audit_writer();
                    resolve_rule_signer();
                    submit_signed_invoke();
                }
            "#,
        ),
        (
            "nested-group macro signer before acquisition",
            r#"
                fn run() {
                    tokio::select! {
                        _ = async { vec![(resolve_rule_signer())] } => {}
                    }
                    open_audit_writer();
                    resolve_rule_signer();
                    submit_signed_invoke();
                }
            "#,
        ),
        (
            "method-call signer before acquisition",
            r#"
                fn run() {
                    ctx.resolve_rule_signer();
                    open_audit_writer();
                    resolve_rule_signer();
                    submit_signed_invoke();
                }
            "#,
        ),
        (
            "macro-body signer after submit",
            r#"
                fn run() {
                    open_audit_writer();
                    resolve_rule_signer();
                    submit_signed_invoke();
                    tokio::join!(resolve_rule_signer());
                }
            "#,
        ),
        (
            "method-call signer after submit",
            r#"
                fn run() {
                    open_audit_writer();
                    resolve_rule_signer();
                    submit_signed_invoke();
                    ctx.resolve_rule_signer();
                }
            "#,
        ),
        (
            "macro string literal acquisition",
            r#"
                fn run() {
                    tracing::info!("open_audit_writer()");
                    resolve_rule_signer();
                    submit_signed_invoke();
                }
            "#,
        ),
    ] {
        assert!(
            check_audit_order(
                label,
                snippet,
                "resolve_rule_signer",
                "submit_signed_invoke",
                true
            )
            .is_err(),
            "{label}: must be refused"
        );
    }

    let macro_string_literal_signer = r#"
        fn run() {
            tracing::info!("resolve_rule_signer()");
            open_audit_writer();
            resolve_rule_signer();
            submit_signed_invoke();
        }
    "#;
    assert!(
        check_audit_order(
            "macro string literal signer",
            macro_string_literal_signer,
            "resolve_rule_signer",
            "submit_signed_invoke",
            true
        )
        .is_ok(),
        "signer named only inside a macro string literal must be ignored"
    );
}

#[test]
fn audit_order_scan_macro_tokens_cannot_satisfy_acquire_or_submit() {
    for (label, snippet) in [
        (
            "stringify acquisition before late real acquisition",
            r#"
                fn run() {
                    let _ = stringify!(open_audit_writer());
                    resolve_rule_signer();
                    open_audit_writer();
                    submit_signed_invoke();
                }
            "#,
        ),
        (
            "stringify-only acquisition",
            r#"
                fn run() {
                    let _ = stringify!(open_audit_writer());
                    resolve_rule_signer();
                    submit_signed_invoke();
                }
            "#,
        ),
        (
            "macro-only submit",
            r#"
                fn run() {
                    open_audit_writer();
                    resolve_rule_signer();
                    tokio::join!(submit_signed_invoke());
                }
            "#,
        ),
        (
            "stringify-only submit",
            r#"
                fn run() {
                    open_audit_writer();
                    resolve_rule_signer();
                    let _ = stringify!(submit_signed_invoke());
                }
            "#,
        ),
        (
            "stringify-only signer",
            r#"
                fn run() {
                    open_audit_writer();
                    let _ = stringify!(resolve_rule_signer());
                    submit_signed_invoke();
                }
            "#,
        ),
    ] {
        for all_signers_between in [false, true] {
            assert!(
                check_audit_order(
                    label,
                    snippet,
                    "resolve_rule_signer",
                    "submit_signed_invoke",
                    all_signers_between
                )
                .is_err(),
                "{label} (all_signers_between={all_signers_between}): must be refused"
            );
        }
    }

    let method_calls = r#"
        fn run() {
            ctx.open_audit_writer();
            ctx.resolve_rule_signer();
            ctx.submit_signed_invoke();
        }
    "#;
    for all_signers_between in [false, true] {
        assert!(
            check_audit_order(
                "method calls outside macros",
                method_calls,
                "resolve_rule_signer",
                "submit_signed_invoke",
                all_signers_between
            )
            .is_ok(),
            "direct method calls outside macros must satisfy the order check \
             (all_signers_between={all_signers_between})"
        );
    }
}

#[test]
fn audit_order_scan_requires_the_signer_before_the_submit() {
    let signer_after_submit = r#"
        fn run() {
            open_audit_writer();
            submit_multicall_bundle();
            resolve_signer();
        }
    "#;
    for all_signers_between in [false, true] {
        assert!(
            check_audit_order(
                "signer_after_submit.rs",
                signer_after_submit,
                "resolve_signer",
                "submit_multicall_bundle",
                all_signers_between
            )
            .is_err(),
            "signer after submit must be refused (all_signers_between={all_signers_between})"
        );
    }

    let valid = r#"
        fn run() {
            open_audit_writer();
            resolve_signer();
            submit_multicall_bundle();
        }
    "#;
    for all_signers_between in [false, true] {
        assert!(
            check_audit_order(
                "valid.rs",
                valid,
                "resolve_signer",
                "submit_multicall_bundle",
                all_signers_between
            )
            .is_ok(),
            "acquire, signer, submit order must be accepted \
             (all_signers_between={all_signers_between})"
        );
    }
}

#[test]
fn ceremony_check_counts_only_real_calls() {
    for (label, snippet) in [
        (
            "path call",
            r#"
                async fn resolve_rule_signer() {
                    ceremony::software_signer_after_preflight();
                }
            "#,
        ),
        (
            "method call",
            r#"
                async fn resolve_rule_signer() {
                    ceremony.software_signer_after_preflight();
                }
            "#,
        ),
    ] {
        assert!(
            check_ceremony_call(label, snippet).is_ok(),
            "{label}: real call must be accepted"
        );
    }

    for (label, snippet) in [
        (
            "string literal",
            r#"
                async fn resolve_rule_signer() {
                    let _ = "software_signer_after_preflight(";
                }
            "#,
        ),
        (
            "block comment",
            r#"
                async fn resolve_rule_signer() {
                    /* software_signer_after_preflight() */
                }
            "#,
        ),
        (
            "comment after code",
            r#"
                async fn resolve_rule_signer() {
                    let _ = 1; // software_signer_after_preflight()
                }
            "#,
        ),
        (
            "stringify macro body",
            r#"
                async fn resolve_rule_signer() {
                    let _ = stringify!(software_signer_after_preflight());
                }
            "#,
        ),
    ] {
        assert!(
            check_ceremony_call(label, snippet).is_err(),
            "{label}: decoy must be refused"
        );
    }
}

/// The two on-chain smart-account signing verbs acquire the audit writer as
/// a fail-closed PRE-FLIGHT: in each source file, the acquisition must appear
/// before the signing key is loaded, and the first signer load must precede
/// the first submit call.
/// Execute has at least one rule-signer call, and every such call follows
/// the first audit acquisition and precedes the first submission.
/// Its rule-signer helper loads the software signer through a real call to
/// the shared `software_signer_after_preflight` ceremony outside macros.
#[test]
fn signing_verbs_acquire_the_writer_before_submit() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");

    for (file, signer_load, submit_call) in [
        (
            "commands/smart_account/execute.rs",
            "resolve_rule_signer",
            "submit_signed_invoke",
        ),
        (
            "commands/smart_account/multicall.rs",
            "resolve_signer",
            "submit_multicall_bundle",
        ),
    ] {
        let source = std::fs::read_to_string(src.join(file)).expect("read source");
        let production = production_half(&source);
        let is_execute = file == "commands/smart_account/execute.rs";
        if let Err(msg) = check_audit_order(file, production, signer_load, submit_call, is_execute)
        {
            panic!("{msg}");
        }
        if is_execute {
            let production = production.replace("\r\n", "\n");
            let helper = function_body(file, &production, "async fn resolve_rule_signer(");
            if let Err(msg) = check_ceremony_call(file, helper) {
                panic!("{msg}");
            }
        }
    }
}

/// Deny-first ordering: on every reordered value verb, the operator policy
/// gate runs BEFORE the audit pre-flight (a policy denial is a clean refusal
/// that signs and submits nothing, so it must not require a minted audit
/// chain key), and the pre-flight still precedes the stage's signing step.
///
/// EVERY pre-flight call site is checked: for each occurrence (staged files
/// have several: sign-only, submit-only, full pipeline, mainnet pipeline), a
/// policy-eval CALL (definitions excluded) must appear between the previous
/// pre-flight and this one, and a signing step must follow it before the next
/// pre-flight.
#[test]
fn value_verbs_evaluate_policy_before_the_audit_preflight() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");

    for (file, policy_calls, preflight_calls, sign_calls, witness_calls) in [
        (
            "../../stellar-agent-network/src/payment.rs",
            &["evaluate(", ".supplied("][..],
            &["audit_acquisition::for_origin("][..],
            &[
                "attach_signature(",
                "submit_transaction_and_wait(",
                "execute(",
            ][..],
            &[][..],
        ),
        (
            "commands/trustline.rs",
            &["evaluate_value_moving_policy(", "evaluate_mainnet_policy("][..],
            &["value_audit::require_value_audit_writer("][..],
            &["enrolled_keyring_signer(", "authorize_and_submit("][..],
            &["obtain_classic_witness("][..],
        ),
        (
            "commands/accounts/create.rs",
            &["evaluate_create_policy(", "evaluate_mainnet_policy("][..],
            &["audit_acquisition::for_origin("][..],
            &["sponsored_create(", "authorize_and_submit("][..],
            &["obtain_classic_witness("][..],
        ),
    ] {
        let source = std::fs::read_to_string(src.join(file)).expect("read source");
        let production = production_half(&source);
        if file == "../../stellar-agent-network/src/payment.rs" {
            let staged = stellar_agent_test_support::source_order::function_body(
                file,
                production,
                "Mode::Sign(xdr) | Mode::Submit(xdr) => {",
            );
            assert!(
                staged.contains(".supplied("),
                "Sign and Submit must check the supplied envelope"
            );

            use stellar_agent_test_support::source_order::assert_calls_in_order;
            for (function, calls) in [
                (
                    "fn check_guards(",
                    &["check.await?", "cap()?", ".check_native_spendable("][..],
                ),
                (
                    "fn run<",
                    &[
                        ".evaluate(",
                        ".check_guards(",
                        "check_built_fee_cap(",
                        ".witness(",
                        "audit_acquisition::for_origin(",
                        "build_recorder(",
                        "signer()",
                        "submit_transaction_and_wait(",
                    ][..],
                ),
                (
                    "(Request::Claim(_), Mode::Full) => {",
                    &["prepare(now_ms)", "sign(&mut result.envelope_xdr)"],
                ),
                (
                    "Mode::Sign(xdr) | Mode::Submit(xdr) => {",
                    &[
                        "check_envelope_address_forms(",
                        "init()",
                        "checked_client(",
                        ".reconcile(",
                        "load_gate()",
                        ".supplied(",
                    ],
                ),
                (
                    "fn checked<",
                    &[
                        "claimable_balance_ids(",
                        "evaluate(",
                        ".check_guards(",
                        "check_classic_fee_cap_signed(",
                        "obtain_classic_witness_bound(",
                        "witnessed_claim_payload(",
                        "require_retained_witnessed_claim(",
                        "execute(",
                    ],
                ),
            ] {
                assert_calls_in_order(file, production, function, calls);
            }
            assert_calls_in_order(
                "entry.rs",
                include_str!("../../../stellar-agent-claimable/src/entry.rs"),
                "fn guard_claim(",
                &[
                    "require_claimant(",
                    "require_predicate_satisfied(",
                    "fetch_trustline_state(",
                    "check_trustline(",
                ],
            );
        }
        let policies = call_indices(production, policy_calls);
        let preflights = call_indices(production, preflight_calls);
        let signs = call_indices(production, sign_calls);
        if !witness_calls.is_empty() {
            let witnesses = call_indices(production, witness_calls);
            assert_eq!(witnesses.len(), 1, "{file}: one witness call");
            let witness = witnesses[0];
            assert!(
                policies.iter().any(|&p| p < witness),
                "{file}: policy before witness"
            );
            assert!(
                signs.iter().all(|&s| witness < s),
                "{file}: witness before signer"
            );
        }

        assert!(
            !preflights.is_empty(),
            "{file}: no audit pre-flight call found"
        );

        let mut prev_preflight = 0usize;
        for &preflight in &preflights {
            assert!(
                policies
                    .iter()
                    .any(|&p| p > prev_preflight && p < preflight),
                "{file}: the pre-flight at byte {preflight} has no policy-eval \
                 call in its own stage before it (deny-first violated)"
            );
            assert!(
                signs.iter().any(|&s| s > preflight),
                "{file}: the pre-flight at byte {preflight} has no signing \
                 step after it"
            );
            prev_preflight = preflight;
        }
    }
    let source =
        std::fs::read_to_string(src.join("commands/pool/init.rs")).expect("pool init source");
    let production = production_half(&source);
    let witness = call_indices(production, &["obtain_classic_witness("]);
    let signers = call_indices(production, &["enrolled_keyring_signer("]);
    assert_eq!(witness.len(), 1);
    assert!(
        witness[0] < *signers.last().expect("pool signer load"),
        "pool witness precedes the send signer"
    );
}

/// The two `tx` verbs acquire the audit writer by profile origin, the way the
/// value verbs do: fail-closed on a persisted profile, best-effort on the
/// synthesized one. `tx status` acquires it through the accounting delivery
/// writer, which applies the same origin rule.
///
/// A submission on a zero-config profile leaves a receipt holding its source
/// account's sequence. If the verbs that settle it refused on a profile with
/// no audit key, that hold would have nothing able to free it and every later
/// payment from that account would be refused as a duplicate.
#[test]
fn the_tx_verbs_acquire_the_audit_writer_by_profile_origin() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    // The Windows checkout is CRLF; the scan is substring-based, so the
    // normalisation only keeps the reported source readable.
    let read = |file: &str| {
        std::fs::read_to_string(src.join(file))
            .expect("read source")
            .replace("\r\n", "\n")
    };
    let delivery = read("../../stellar-agent-network/src/submission_flow.rs");
    let delivery_writer = delivery
        .split("pub fn accounting_audit_writer(")
        .nth(1)
        .and_then(|body| body.split("\n}\n").next())
        .expect("the accounting delivery writer");
    assert!(
        delivery_writer.contains("audit_acquisition::for_origin("),
        "the accounting delivery writer must be acquired by profile origin"
    );
    for (file, acquisition) in [
        (
            "commands/tx/status.rs",
            "submission_record::accounting_audit_writer(",
        ),
        ("commands/tx/receipt.rs", "audit_acquisition::for_origin("),
    ] {
        let source = read(file);
        assert!(
            source.contains(acquisition),
            "{file}: the audit writer must be acquired by profile origin"
        );
        assert!(
            !production_half(&source).contains("value_audit::require_value_audit_writer("),
            "{file}: no acquisition may skip the profile origin"
        );
        assert!(
            source.contains("load_profile_or_synthesize_testnet("),
            "{file}: the profile must be resolved the way the value verbs resolve it"
        );
    }
}

#[test]
fn deploy_c_acquires_writer_before_deployer() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/commands/accounts/deploy_c.rs");
    let source = std::fs::read_to_string(path).expect("source");
    let production = production_half(&source);
    assert!(
        production.find("resolve_audit_writer(").expect("writer")
            < production
                .find("resolve_deployer_keypair(")
                .expect("signer"),
        "deploy-c writer must precede the deployer"
    );
}
