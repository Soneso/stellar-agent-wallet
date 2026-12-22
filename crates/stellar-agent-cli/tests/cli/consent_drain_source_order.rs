//! CLI consumers of an approval acquire the keyed audit writer after they read
//! the approval and before they load the signing key.
//!
//! The acquisition drains consent rows `stellar-agent approve` queued while
//! this process held the writer, so the row is in the log before the key is
//! touched. The mainnet write path orders its steps the same way: the
//! confirmation, then the drain, then the readiness proof, the recorder and
//! the mint, and the signer only after the mint.

#![allow(clippy::panic, clippy::unwrap_used, reason = "source scan assertions")]

use stellar_agent_test_support::source_order::{
    assert_called_between, assert_calls_in_order, function_body, production_half,
};

/// The shared mainnet steps, from the signer choice to the submit.
const MAINNET_WRITE: &str = include_str!("../../src/common/mainnet_write.rs");

fn mainnet_write_pipeline() -> &'static str {
    let production = production_half(MAINNET_WRITE);
    let wrapper = function_body(
        "common/mainnet_write.rs",
        production,
        "pub(crate) async fn authorize_and_submit<",
    );
    let parsed: syn::ItemFn = syn::parse_str(wrapper).unwrap();
    let [syn::Stmt::Expr(syn::Expr::Await(awaited), None)] = parsed.block.stmts.as_slice() else {
        panic!(
            "common/mainnet_write.rs: authorize_and_submit must only await authorize_and_submit_inner"
        );
    };
    let syn::Expr::Call(pin_call) = &*awaited.base else {
        panic!(
            "common/mainnet_write.rs: authorize_and_submit must Box::pin authorize_and_submit_inner"
        );
    };
    let syn::Expr::Path(pin_path) = &*pin_call.func else {
        panic!("common/mainnet_write.rs: authorize_and_submit must call Box::pin");
    };
    let pin_segments: Vec<_> = pin_path
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    assert_eq!(pin_segments, ["Box", "pin"]);
    assert_eq!(pin_call.args.len(), 1);
    let syn::Expr::Call(inner_call) = &pin_call.args[0] else {
        panic!("common/mainnet_write.rs: Box::pin must wrap authorize_and_submit_inner(req)");
    };
    let syn::Expr::Path(inner_path) = &*inner_call.func else {
        panic!("common/mainnet_write.rs: Box::pin must call authorize_and_submit_inner");
    };
    assert!(inner_path.path.is_ident("authorize_and_submit_inner"));
    assert_eq!(inner_call.args.len(), 1);
    assert!(matches!(
        &inner_call.args[0],
        syn::Expr::Path(arg) if arg.path.is_ident("req")
    ));
    function_body(
        "common/mainnet_write.rs",
        production,
        "async fn authorize_and_submit_inner<",
    )
}

#[test]
fn confirm_mainnet_write_has_one_production_caller() {
    use syn::visit::Visit as _;
    #[derive(Default)]
    struct Calls {
        caller: String,
        found: Vec<String>,
    }
    fn test_only(attrs: &[syn::Attribute]) -> bool {
        attrs.iter().any(|attr| {
            let syn::Meta::List(list) = &attr.meta else {
                return false;
            };
            let tokens = list.tokens.to_string();
            list.path.is_ident("cfg") && (tokens == "test" || tokens.starts_with("all (test ,"))
        })
    }
    impl<'ast> syn::visit::Visit<'ast> for Calls {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            if !test_only(&node.attrs) {
                syn::visit::visit_item_mod(self, node);
            }
        }
        fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
            if test_only(&node.attrs) {
                return;
            }
            let outer = std::mem::replace(&mut self.caller, node.sig.ident.to_string());
            syn::visit::visit_item_fn(self, node);
            self.caller = outer;
        }
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = &*node.func
                && path
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "confirm_mainnet_write")
            {
                self.found.push(self.caller.clone());
            }
            syn::visit::visit_expr_call(self, node);
        }
    }
    let mut calls = Calls::default();
    let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let source = std::fs::read_to_string(path).unwrap();
                calls.visit_file(&syn::parse_file(&source).unwrap());
            }
        }
    }
    assert_eq!(calls.found, ["cli_mainnet_authority"]);
}

#[test]
fn the_wrapper_calls_the_ceremony_only_under_require_approval() {
    use syn::visit::Visit as _;
    #[derive(Default)]
    struct Calls {
        ceremonies: usize,
        insertions: usize,
        borrowed_slots: usize,
    }
    fn path_is(expr: &syn::Expr, name: &str) -> bool {
        matches!(expr, syn::Expr::Path(path) if path.path.is_ident(name))
    }
    impl<'ast> syn::visit::Visit<'ast> for Calls {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = &*node.func {
                if path
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "confirm_mainnet_write")
                {
                    self.ceremonies += 1;
                }
                if path.path.is_ident("Some")
                    && let Some(syn::Expr::Reference(reference)) = node.args.first()
                    && reference.mutability.is_none()
                    && let syn::Expr::Unary(unary) = &*reference.expr
                    && matches!(unary.op, syn::UnOp::Deref(_))
                    && path_is(&unary.expr, "slot")
                {
                    self.borrowed_slots += 1;
                }
            }
            syn::visit::visit_expr_call(self, node);
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            if node.method == "insert" && path_is(&node.receiver, "witness") {
                self.insertions += 1;
            }
            syn::visit::visit_expr_method_call(self, node);
        }
    }
    let parsed = syn::parse_file(include_str!("../../src/common/mainnet_confirm.rs")).unwrap();
    let wrapper = parsed
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Fn(function) if function.sig.ident == "cli_mainnet_authority" => {
                Some(function)
            }
            _ => None,
        })
        .unwrap();
    let [syn::Stmt::Expr(syn::Expr::Match(branches), _)] = wrapper.block.stmts.as_slice() else {
        panic!("the wrapper selects authority with one decision match");
    };
    let syn::Expr::MethodCall(selector) = &*branches.expr else {
        panic!("the match reads the governing decision");
    };
    assert!(path_is(&selector.receiver, "decision"));
    assert_eq!(selector.method, "decision");
    assert!(selector.args.is_empty());
    let mut total = 0;
    for arm in &branches.arms {
        let mut calls = Calls::default();
        calls.visit_arm(arm);
        if calls.ceremonies > 0 {
            let syn::Pat::TupleStruct(pattern) = &arm.pat else {
                panic!("only the approval pattern calls the ceremony");
            };
            let segments: Vec<_> = pattern
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            assert_eq!(segments, ["Decision", "RequireApproval"]);
            assert!(matches!(pattern.elems.first(), Some(syn::Pat::Wild(_))));
            assert_eq!(pattern.elems.len(), 1);
            assert!(arm.guard.is_none());
            assert_eq!(calls.insertions, 1);
            assert_eq!(calls.borrowed_slots, 1);
        }
        total += calls.ceremonies;
    }
    assert_eq!(total, 1);
}

/// The verb sources that carry a mainnet pipeline.
const MAINNET_VERBS: &[(&str, &str, &str)] = &[
    (
        "payment.rs",
        include_str!("../../../stellar-agent-network/src/payment.rs"),
        "async fn checked<",
    ),
    (
        "commands/accounts/create.rs",
        include_str!("../../src/commands/accounts/create.rs"),
        MAINNET_PIPELINE,
    ),
];

/// The start of a verb's mainnet pipeline.
const MAINNET_PIPELINE: &str = "async fn run_mainnet_pipeline<";

/// The text of the item starting at `start`, up to the next item at column 0.
fn item<'a>(file: &str, source: &'a str, start: &str) -> &'a str {
    let source = production_half(source);
    let begin = source
        .find(start)
        .unwrap_or_else(|| panic!("{file}: `{start}` not found"));
    let rest = &source[begin..];
    let end = rest
        .find("\n}\n")
        .unwrap_or_else(|| panic!("{file}: `{start}` has no end"));
    &rest[..end + 3]
}

#[test]
fn mpp_charge_authorize_acquires_the_writer_between_the_approval_read_and_the_signer() {
    assert_called_between(
        "commands/mpp.rs",
        include_str!("../../src/commands/mpp.rs"),
        "async fn commit_cli(",
        "verify_pending_approval(",
        "drain_consent_rows_before_signing(",
        "lazy_signer_from_keyring(",
    );
}

/// The clawback gate reads the opt-in after the audit log opened and before
/// the witness. The ordinary path then opens the audit writer before the
/// signer. The checked path hands the second read to the shared submission,
/// which runs it between the rebuild and the drain that precedes the signer.
#[test]
fn trustline_acquires_the_writer_between_the_opt_in_read_and_the_signer() {
    const TRUSTLINE: &str = include_str!("../../src/commands/trustline.rs");
    const PAYMENT: &str = include_str!("../../../stellar-agent-network/src/payment.rs");
    for (file, source, function, steps) in [
        (
            "commands/trustline.rs",
            TRUSTLINE,
            "fn opted_in(",
            &[
                "verify_mainnet_trustline_clawback_opt_in(",
                "verify_attested_trustline_clawback_opt_in(",
            ][..],
        ),
        (
            "commands/trustline.rs",
            TRUSTLINE,
            "fn consent(",
            &["require_value_audit_writer(", "self.opted_in("],
        ),
        (
            "commands/trustline.rs",
            TRUSTLINE,
            "fn recheck_opt_in(",
            &["self.opted_in("],
        ),
        (
            "payment.rs",
            PAYMENT,
            "pub async fn run<",
            &[
                ".check_guards(",
                ".witness(",
                "audit_acquisition::for_origin(",
                "signer().await",
            ],
        ),
        (
            "commands/pay.rs",
            include_str!("../../src/commands/pay.rs"),
            "async fn run_checked<",
            &[
                "Some(&*trustline.recheck)",
                "authorize_and_submit(MainnetWriteRequest {",
                " recheck,",
            ],
        ),
        (
            "payment.rs",
            PAYMENT,
            "async fn checked<",
            &[
                "check_classic_fee_cap_signed(",
                "audit_acquisition::for_origin(",
                "consent.await",
                "obtain_classic_witness_bound(",
            ],
        ),
        (
            "common/mainnet_write.rs",
            mainnet_write_pipeline(),
            "async fn authorize_and_submit_inner<",
            &[
                "rebuild_canonical(",
                "recheck(profile, &policy.verified)",
                "drain_consent_rows_before_signing(",
            ],
        ),
    ] {
        assert_calls_in_order(file, source, function, steps);
    }
}

#[test]
fn the_mainnet_confirmation_follows_the_enrolled_proof() {
    assert_called_between(
        "common/mainnet_write.rs",
        mainnet_write_pipeline(),
        "async fn authorize_and_submit_inner<",
        "enrolled_signer(",
        "cli_mainnet_authority(",
        "drain_consent_rows_before_signing(",
    );
}

#[test]
fn the_mainnet_drain_sits_between_the_confirmation_and_the_readiness_proof() {
    let delivery = function_body(
        "common/mainnet_write.rs",
        production_half(MAINNET_WRITE),
        "fn consent_delivered(",
    );
    assert!(delivery.contains("operation_entry::require_consent_delivery("));
    assert!(!delivery.contains(".consent_delivery("));
    assert!(!delivery.contains("require_consent_delivered("));
    assert_called_between(
        "common/mainnet_write.rs",
        mainnet_write_pipeline(),
        "async fn authorize_and_submit_inner<",
        "cli_mainnet_authority(",
        "drain_consent_rows_before_signing(",
        "consent_delivered(",
    );
    assert_called_between(
        "common/mainnet_write.rs",
        mainnet_write_pipeline(),
        "async fn authorize_and_submit_inner<",
        "drain_consent_rows_before_signing(",
        "consent_delivered(",
        "audit_readiness(",
    );
}

/// The confirmation's durable join, where the inbox is released and the
/// consent commits.
const MAINNET_CONFIRM: &str = include_str!("../../src/common/mainnet_confirm.rs");

#[test]
fn the_committed_consent_is_verified_from_the_captured_proof_after_the_commit() {
    assert_calls_in_order(
        "common/mainnet_confirm.rs",
        MAINNET_CONFIRM,
        "fn start_integrated(",
        &["drop(guard)", ".reconcile_approval("],
    );
    assert_calls_in_order(
        "common/mainnet_confirm.rs",
        MAINNET_CONFIRM,
        "fn commit_durable(",
        &[
            "persisted_attestation(&pending, nonce)",
            "publication_completion(",
            "drop(pending)",
            "commit_consent(&window, profile, &completion)",
            "verify_committed(context, policy, nonce, &presented, check)",
        ],
    );
    assert_calls_in_order(
        "common/mainnet_confirm.rs",
        MAINNET_CONFIRM,
        "fn verify_committed(",
        &[
            "find_approval_holder(nonce, &lineage)",
            "facts_by_nonce(nonce)",
            "verify_durable_approval(",
        ],
    );
}

#[test]
fn the_mainnet_recorder_is_prepared_between_the_readiness_proof_and_the_mint() {
    for resolver in ["resolve_tx_sign(", "resolve_canonical_tx_sign("] {
        assert_called_between(
            "common/mainnet_write.rs",
            mainnet_write_pipeline(),
            "async fn authorize_and_submit_inner<",
            "audit_readiness(",
            "prepare_mainnet_recorder(",
            resolver,
        );
    }
}

#[test]
fn the_mainnet_signer_is_built_between_the_mint_and_the_attach() {
    for mint in ["resolve_tx_sign(", "begin_canonical_attempt("] {
        assert_called_between(
            "common/mainnet_write.rs",
            mainnet_write_pipeline(),
            "async fn authorize_and_submit_inner<",
            mint,
            "mainnet_signer(",
            "sign_and_submit_authorized(",
        );
    }
}

#[test]
fn each_mainnet_pipeline_reconciles_after_its_probe_and_before_its_policy() {
    assert_calls_in_order(
        "commands/pay.rs",
        include_str!("../../src/commands/pay.rs"),
        "async fn run_checked<",
        &[
            ".checked(",
            "load_mainnet_policy_engine(",
            "reload_mainnet_policy_engine(",
            "authorize_and_submit(",
        ],
    );
    for (file, source, pipeline) in MAINNET_VERBS {
        let after = match *file {
            "payment.rs" => {
                assert!(item(file, source, "async fn probe(").contains(".probe_endpoint("));
                "probe("
            }
            _ => "check_endpoint_identity(",
        };
        // The engine the evaluation reads is the one rebuilt after the pass.
        assert_called_between(
            file,
            source,
            pipeline,
            after,
            if *file == "payment.rs" {
                ".reconcile("
            } else {
                "reconcile_open_reservations("
            },
            if *file == "payment.rs" {
                "reload("
            } else {
                "reload_mainnet_policy_engine("
            },
        );
    }
}

#[test]
fn each_mainnet_pipeline_verifies_its_enablement_before_any_client() {
    for (file, source, pipeline) in MAINNET_VERBS {
        // The pass settles, so the enablement verifies the snapshot's hosts
        // before the client that serves the probe and the pass is built.
        let client_call = match *file {
            "payment.rs" => {
                let checked = item(file, source, "pub struct CheckedPayment");
                let workflow = function_body(file, source, pipeline);
                for local in ["profiles_dir", "timeout"] {
                    assert!(
                        !checked.contains(local) && !workflow.contains(local),
                        "{local} belongs in run_checked"
                    );
                }
                "network.primary_client()"
            }
            _ => "context.primary_client()",
        };
        assert_called_between(
            file,
            source,
            pipeline,
            if *file == "payment.rs" {
                "context.network_context()"
            } else {
                "mainnet_profiles_dir()"
            },
            if *file == "payment.rs" {
                "load()?"
            } else {
                "load_mainnet_policy_engine("
            },
            client_call,
        );
    }
}

#[test]
fn each_mainnet_pipeline_checks_the_audit_writer_between_the_fee_cap_and_the_witness() {
    for (file, source, pipeline) in MAINNET_VERBS {
        assert_called_between(
            file,
            source,
            pipeline,
            "check_classic_fee_cap_signed(",
            "audit_acquisition::for_origin(",
            "obtain_classic_witness_bound(",
        );
    }
}

#[test]
fn no_mainnet_step_builds_a_context_from_the_profile() {
    for (file, source, pipeline) in MAINNET_VERBS {
        let pipeline = item(file, source, pipeline);
        assert!(
            !pipeline.contains("NetworkContext::from_profile("),
            "{file}: the mainnet pipeline takes its context from the write context"
        );
    }
    assert!(
        !production_half(MAINNET_WRITE).contains("NetworkContext::from_profile("),
        "common/mainnet_write.rs: the shared steps take their context from the write context"
    );
}

#[test]
fn no_mainnet_step_records_a_confirmed_window_entry_itself() {
    assert!(
        !production_half(MAINNET_WRITE).contains("record_confirmed("),
        "common/mainnet_write.rs: the window entries settle through the recorder"
    );
    let recorder = item(
        "commands/submission_record.rs",
        include_str!("../../src/commands/submission_record.rs"),
        "pub(crate) fn prepare_mainnet_recorder<",
    );
    assert!(
        !recorder.contains("record_confirmed("),
        "commands/submission_record.rs: the recorder's entries come from the authorization"
    );
}
