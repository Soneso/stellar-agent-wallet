//! Literal recorder omissions at the submission seam and its forwarding sites.
//!
//! The scan checks Rust expressions before each file's first test-module
//! boundary. It checks literal omissions and forwarding syntax, not the runtime
//! value of an Option or the reachability of a call.
//!
//! A file that builds a submit-capable DeFi context owes one recorder
//! attachment or a call to the shared submission step per construction.
//! Each shared step, `submit_defi`, must attach a recorder to its context. The
//! scan does not check that the attachment precedes the adapter call.
//!
//! The MCP classic commit tools submit through two shared helpers. `pay.rs`
//! owes exactly one call to `sign_and_submit_classic`. The files of the other
//! three owe exactly one call each to `commit_on_chain`, which `pay.rs`
//! defines. The file that defines `sign_and_submit_classic` is a covered
//! source whose seam calls carry the recorders.
//!
//! A payment commit authorizes, then obtains the witness, then executes.

#![allow(clippy::expect_used, clippy::panic, reason = "source-scan assertions")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, Member};

/// Each allowance states its scope and pins its number of literal omissions.
const ALLOWED_NONE: &[(&str, usize, &str)] = &[
    (
        "crates/stellar-agent-smart-account/src/deployment/pipeline.rs",
        1,
        "Contract deployment is fee-only with no value legs.",
    ),
    (
        "crates/stellar-agent-defi/src/adapter.rs",
        1,
        "Context constructor leaves recorder attachment to the submitting caller.",
    ),
    (
        "crates/stellar-agent-smart-account/src/timelock.rs",
        1,
        "Cancel uses checked count admission without a final recorder.",
    ),
    (
        "crates/stellar-agent-smart-account/src/managers/rules.rs",
        1,
        "Rule administration uses checked count admission.",
    ),
    (
        "crates/stellar-agent-smart-account/src/managers/signers.rs",
        1,
        "Signer administration uses checked count admission.",
    ),
];

/// The callee names of the submission seam: the submit layer's own entry
/// point, and the injected submission step of sponsored `accounts create`,
/// which production fills with that entry point and which takes the same six
/// arguments. The recorder is the last argument.
const SEAM_CALLEES: &[&str] = &["submit_transaction_and_wait", "submit_and_wait"];

/// The authorized submission seam: nine arguments, the recorder at index 6.
/// Its recorder parameter is a reference, so a call always names one.
const AUTHORIZED_SEAM: (&str, usize, usize) = ("submit_authorized_transaction_and_wait", 9, 6);

/// The deadline-bound submission seam has eight arguments, with the recorder at index 6.
const SENT_BY_SEAM: (&str, usize, usize) = ("submit_transaction_and_wait_sent_by", 8, 6);

/// Files that submit through a shared helper instead of calling the seam,
/// with the helper's callee name and the number of production calls each
/// file owes it. The helper's own file is listed in [`REQUIRED_FILES`].
const DELEGATED_FILES: &[(&str, &str, usize)] = &[
    (
        "crates/stellar-agent-cli/src/commands/trade.rs",
        "submit_defi",
        1,
    ),
    (
        "crates/stellar-agent-cli/src/commands/vault.rs",
        "submit_defi",
        1,
    ),
    (
        "crates/stellar-agent-mcp/src/tools/dex_trade.rs",
        "submit_defi",
        1,
    ),
    (
        "crates/stellar-agent-mcp/src/tools/vault.rs",
        "submit_defi",
        1,
    ),
    (
        "crates/stellar-agent-mcp/src/tools/pay.rs",
        "sign_and_submit_classic",
        1,
    ),
    (
        "crates/stellar-agent-mcp/src/tools/claim.rs",
        "commit_on_chain",
        1,
    ),
    (
        "crates/stellar-agent-mcp/src/tools/trustline.rs",
        "commit_on_chain",
        1,
    ),
    (
        "crates/stellar-agent-mcp/src/tools/create_account.rs",
        "commit_on_chain",
        1,
    ),
    (
        "crates/stellar-agent-cli/src/common/protected_write.rs",
        "sign_and_submit_authorized",
        1,
    ),
    (
        "crates/stellar-agent-mcp/src/tools/submission_record.rs",
        "sign_and_submit_authorized",
        1,
    ),
];

const REQUIRED_FILES: &[&str] = &[
    "crates/stellar-agent-cli/src/commands/submission_record.rs",
    "crates/stellar-agent-network/src/submission_flow.rs",
    "crates/stellar-agent-pool/src/init.rs",
    "crates/stellar-agent-pool/src/submit.rs",
    "crates/stellar-agent-network/src/payment.rs",
    "crates/stellar-agent-cli/src/commands/smart_account/execute.rs",
    "crates/stellar-agent-cli/src/commands/smart_account/timelock/execute.rs",
    "crates/stellar-agent-cli/src/commands/smart_account/timelock/schedule.rs",
    "crates/stellar-agent-mcp/src/tools/submission_record.rs",
    "crates/stellar-agent-mcp/src/tools/sep43_sign_and_submit_transaction.rs",
    "crates/stellar-agent-smart-account/src/submit.rs",
    "crates/stellar-agent-smart-account/src/timelock.rs",
    "crates/stellar-agent-smart-account/src/timelock_submit.rs",
    "crates/stellar-agent-smart-account/src/multicall.rs",
    "crates/stellar-agent-defi/src/adapter.rs",
    "crates/stellar-agent-dex/src/adapter.rs",
    "crates/stellar-agent-defindex/src/adapter.rs",
];

fn workspace_root() -> PathBuf {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    loop {
        if std::fs::read_to_string(path.join("Cargo.toml"))
            .is_ok_and(|text| text.lines().any(|line| line.trim() == "[workspace]"))
        {
            return path;
        }
        assert!(path.pop(), "workspace Cargo.toml must exist");
    }
}

#[test]
fn all_wallet_presend_entries_share_transaction_core() {
    let root = workspace_root();
    let source =
        std::fs::read_to_string(root.join("crates/stellar-agent-network/src/submission_record.rs"))
            .expect("recorder source");
    let syntax = syn::parse_file(&source).expect("recorder syntax");
    let mut adapters = Vec::new();
    for item in &syntax.items {
        if let syn::Item::Impl(item) = item {
            for method in &item.items {
                if let syn::ImplItem::Fn(method) = method
                    && method.sig.ident == "consume_for_submission"
                {
                    adapters.push(method);
                }
            }
        }
    }
    assert_eq!(adapters.len(), 1, "exactly one checked adapter");
    struct AdapterCalls(Vec<String>);
    impl<'ast> Visit<'ast> for AdapterCalls {
        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            self.0.push(call.method.to_string());
            visit::visit_expr_method_call(self, call);
        }
    }
    let mut calls = AdapterCalls(Vec::new());
    calls.visit_block(&adapters[0].block);
    assert_eq!(
        calls
            .0
            .iter()
            .filter(|name| *name == "pre_send_inner")
            .count(),
        1,
        "authorized adapter must delegate to the common transaction owner"
    );
    for forbidden in [
        "claim_receipt",
        "write_pending_row_with_facts",
        "consume_authorization_unsent",
        "mark_submitted",
    ] {
        assert!(
            !calls.0.iter().any(|name| name == forbidden),
            "adapter owns storage stage {forbidden}"
        );
    }
    assert_presend_adapter_closure();
    assert_boundary_helper_calls(&syntax);
}

/// Projection, scope and local exposure are the admitted boundary operations.
/// Attempt ending is the existing cleanup boundary, not a second pre-send engine.
/// Pin their complete call vocabulary so an allowed helper cannot hide storage
/// orchestration or dispatch to another uninspected helper.
fn assert_boundary_helper_calls(syntax: &syn::File) {
    struct Calls(Vec<String>, Vec<(String, String)>);
    impl<'ast> Visit<'ast> for Calls {
        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            self.0
                .push(format!("{}.{}", receiver_name(&call.receiver), call.method));
            visit::visit_expr_method_call(self, call);
        }
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            self.0.push(receiver_name(&call.func));
            visit::visit_expr_call(self, call);
        }
        fn visit_macro(&mut self, item: &'ast syn::Macro) {
            self.1.push((
                item.path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::"),
                item.tokens.to_string(),
            ));
        }
        fn visit_item(&mut self, _: &'ast syn::Item) {
            panic!("nested item in boundary helper");
        }
    }
    for (name, expected) in [
        (
            "lock_audit",
            vec!["writer.lock", ".map_err", "record_unavailable"],
        ),
        (
            "decode_intent_hash",
            vec![
                "stellar_agent_core::hex::decode_hex32",
                ".map_err",
                "record_unavailable",
            ],
        ),
        (
            "presend_refusal_code",
            vec!["authorization_refused_code", "error.code"],
        ),
        (
            "record_unavailable",
            vec!["WalletError::Submission", "detail.into"],
        ),
        (
            "authorization_refused_code",
            vec!["WalletError::Network", ".code"],
        ),
        (
            "end_attempt",
            vec!["self.audit.as_ref", "end_operation_attempt"],
        ),
        (
            "end_operation_attempt_committed",
            vec![
                "Some",
                "Some",
                "Some",
                "OperationResult::default",
                "TransitionEvidence::default",
                "lock_audit",
                "OperationRecorder::new",
                "recorder.transition",
                "committed.append",
                "recorder.take_committed",
                "ended.map",
                ".map_err",
            ],
        ),
        (
            "sac_intent",
            vec![
                "intent.clone",
                ".with_sac_payment",
                ".map",
                "Ok",
                "std::borrow::Cow::Borrowed",
            ],
        ),
        (
            "end_unsent_attempt",
            vec!["self.end_attempt", "code.to_owned"],
        ),
        (
            "mark_exposed",
            vec![
                "self.exposed.lock",
                ".unwrap_or_else",
                ".insert",
                "envelope_hash.to_owned",
                "tx_hash.to_owned",
            ],
        ),
        (
            "require_submission_scope",
            vec![
                "self.is_exposed",
                "TEST_FAIL_RECHECK_SCOPE.replace",
                "Err",
                "self.window_entries.is_empty",
                "intent.chain_scope.require_profile",
                "self.window.require_chain_scope",
            ],
        ),
    ] {
        struct Helpers<'a> {
            name: &'a str,
            found: Vec<syn::Block>,
        }
        impl<'ast> Visit<'ast> for Helpers<'_> {
            fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
                if item.attrs.iter().any(|a| {
                    a.path().is_ident("cfg")
                        && a.parse_args::<syn::Path>()
                            .is_ok_and(|p| p.is_ident("test"))
                }) {
                    return;
                }
                visit::visit_item_mod(self, item);
            }
            fn visit_impl_item_fn(&mut self, method: &'ast syn::ImplItemFn) {
                if method.sig.ident == self.name {
                    self.found.push(method.block.clone());
                }
                visit::visit_impl_item_fn(self, method);
            }
            fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
                if function.sig.ident == self.name {
                    self.found.push(*function.block.clone());
                }
                visit::visit_item_fn(self, function);
            }
        }
        let mut helpers = Helpers {
            name,
            found: Vec::new(),
        };
        helpers.visit_file(syntax);
        assert_eq!(
            helpers.found.len(),
            1,
            "one boundary helper {name} across all cfg alternatives"
        );
        let mut calls = Calls(Vec::new(), Vec::new());
        calls.visit_block(&helpers.found[0]);
        let macros: &[&str] = match name {
            "decode_intent_hash" => &[r#""a submission hash is not 32 hex-encoded bytes: {e}""#],
            "end_attempt" => &[
                r#"profile = %self.profile_name, tool = %self.tool, code = error.code(),
                "submission record: the operation attempt's end was not recorded; it stays \
                 sending until recovery reads it""#,
            ],
            _ => &[],
        };
        let expected_macros: Vec<_> = macros
            .iter()
            .map(|tokens| {
                let path = if name == "decode_intent_hash" {
                    "format"
                } else {
                    "tracing::warn"
                };
                let tokens = syn::parse_str::<syn::Macro>(&format!("approved!({tokens})"))
                    .expect("macro contract")
                    .tokens
                    .to_string();
                (path.to_owned(), tokens)
            })
            .collect();
        assert_eq!(
            calls.1, expected_macros,
            "uninspected boundary macro {name}"
        );
        calls.0.sort();
        let mut expected = expected.into_iter().map(str::to_owned).collect::<Vec<_>>();
        expected.sort();
        assert_eq!(calls.0, expected, "uninspected boundary helper {name}");
    }
}

/// Pins the receiver and complete call vocabulary of the finite adapter contract.
/// Unknown helpers and syntax require an explicit review of this contract.
struct PresendAdapter<'a> {
    receiver: &'a str,
    target: &'a str,
    delegate_calls: usize,
    allow_bound: bool,
}

fn receiver_name(expr: &Expr) -> String {
    match expr {
        Expr::Path(path) => path
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::"),
        Expr::Field(field) => {
            let member = match &field.member {
                Member::Named(name) => name.to_string(),
                Member::Unnamed(index) => index.index.to_string(),
            };
            format!("{}.{member}", receiver_name(&field.base))
        }
        _ => String::new(),
    }
}

impl<'ast> Visit<'ast> for PresendAdapter<'_> {
    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        assert!(
            attribute.path().is_ident("doc"),
            "uninspected adapter attribute"
        );
    }

    fn visit_macro(&mut self, _: &'ast syn::Macro) {
        panic!("macro-hidden pre-send delegation");
    }

    fn visit_item(&mut self, _: &'ast syn::Item) {
        panic!("helper hidden inside adapter");
    }

    fn visit_expr_if(&mut self, expr: &'ast syn::ExprIf) {
        assert!(self.allow_bound, "conditional adapter bypass");
        match expr.cond.as_ref() {
            Expr::Binary(or) if matches!(or.op, syn::BinOp::Or(_)) => {
                for (condition, field) in [(&or.left, "envelope_hash"), (&or.right, "tx_hash")] {
                    let Expr::Binary(ne) = condition.as_ref() else {
                        panic!("binding condition")
                    };
                    assert!(matches!(ne.op, syn::BinOp::Ne(_)));
                    assert_eq!(receiver_name(&ne.left), format!("facts.{field}"));
                    assert_eq!(receiver_name(&ne.right), format!("intent.{field}"));
                }
                assert!(expr.else_branch.is_none());
                assert_eq!(expr.then_branch.stmts.len(), 1);
            }
            Expr::Let(binding) => {
                let Expr::MethodCall(call) = binding.expr.as_ref() else {
                    panic!("binding identity condition")
                };
                assert_eq!(receiver_name(&call.receiver), "binding.exposure");
                assert_eq!(call.method, "intent_id");
                assert!(expr.else_branch.is_some());
            }
            _ => panic!("uninspected bound condition"),
        }
        visit::visit_expr_if(self, expr);
    }

    fn visit_expr_return(&mut self, expr: &'ast syn::ExprReturn) {
        assert!(self.allow_bound, "early adapter bypass");
        let Some(value) = &expr.expr else {
            panic!("empty adapter return")
        };
        let Expr::Call(error) = value.as_ref() else {
            panic!("adapter return")
        };
        assert_eq!(receiver_name(&error.func), "Err");
        let Some(Expr::Call(mismatch)) = error.args.first() else {
            panic!("binding refusal")
        };
        assert_eq!(
            receiver_name(&mismatch.func),
            "crate::signed_intent::mismatch"
        );
        visit::visit_expr_return(self, expr);
    }

    fn visit_expr_loop(&mut self, _: &'ast syn::ExprLoop) {
        panic!("adapter loop");
    }
    fn visit_expr_while(&mut self, _: &'ast syn::ExprWhile) {
        panic!("adapter loop");
    }
    fn visit_expr_for_loop(&mut self, _: &'ast syn::ExprForLoop) {
        panic!("adapter loop");
    }

    fn visit_expr_match(&mut self, expr: &'ast syn::ExprMatch) {
        assert_eq!(self.receiver, "self");
        assert_eq!(self.target, "consume_for_submission");
        assert_grant_dispatch(expr);
        visit::visit_expr_match(self, expr);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let name = call.method.to_string();
        let receiver = receiver_name(&call.receiver);
        if name == self.target {
            assert_eq!(receiver, self.receiver, "delegate receiver");
            self.delegate_calls += 1;
        } else {
            let allowed = match receiver.as_str() {
                "self" => [
                    "sac_intent",
                    "end_unsent_attempt",
                    "require_submission_scope",
                    "mark_exposed",
                ]
                .contains(&name.as_str()),
                "self.window" => self.allow_bound && name == "bind_signed_intent",
                "binding.exposure" => {
                    self.allow_bound && ["intent_id", "compare_bound"].contains(&name.as_str())
                }
                "authorization" => {
                    ["check_recorder", "id", "entries", "consume_expect"].contains(&name.as_str())
                }
                "self.pre_send_entered" => {
                    self.receiver == "self.inner"
                        && self.target == "pre_send_authorized"
                        && name == "store"
                }
                "error" => ["code", "report"].contains(&name.as_str()),
                "projected" | "self.audit" => name == "as_ref",
                "intent.chain_scope" => self.allow_bound && name == "chain",
                "" => ["map_err", "inspect_err", "ok_or", "network_passphrase"]
                    .contains(&name.as_str()),
                _ => false,
            };
            assert!(allowed, "uninspected adapter call {receiver}.{name}");
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        match call.func.as_ref() {
            Expr::Path(path) => {
                let name = path
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::");
                assert!(
                    [
                        "Ok",
                        "Err",
                        "Some",
                        "crate::signed_intent::mismatch",
                        "crate::BindFacts::from_envelope",
                        "decode_intent_hash",
                        "presend_refusal_code",
                        "AuthorizedPathError::Refused",
                        "crate::checked::digest::content_digest",
                        "crate::checked::digest::entries_digest",
                        "AuthorizationConsumed::new",
                    ]
                    .contains(&name.as_str()),
                    "uninspected helper {name}"
                );
            }
            Expr::Paren(expr) if matches!(expr.expr.as_ref(), Expr::Closure(_)) => {}
            _ => panic!("indirect adapter call"),
        }
        visit::visit_expr_call(self, call);
    }
}

fn assert_delegate_tail(expr: &Expr, receiver: &str, target: &str) {
    match expr {
        Expr::Block(block) => {
            let [syn::Stmt::Expr(tail, None)] = block.block.stmts.as_slice() else {
                panic!("one delegated expression per grant arm");
            };
            assert_delegate_tail(tail, receiver, target);
        }
        Expr::Match(dispatch) => {
            assert_eq!(receiver, "self");
            assert_eq!(target, "consume_for_submission");
            assert_grant_dispatch(dispatch);
            for arm in &dispatch.arms {
                assert_delegate_tail(&arm.body, receiver, target);
            }
        }
        Expr::Await(expr) => assert_delegate_tail(&expr.base, receiver, target),
        Expr::Try(expr) => assert_delegate_tail(&expr.expr, receiver, target),
        Expr::MethodCall(call) if call.method == "map_err" => {
            assert_delegate_tail(&call.receiver, receiver, target)
        }
        Expr::MethodCall(call) => {
            assert_eq!(receiver_name(&call.receiver), receiver);
            assert_eq!(call.method, target);
        }
        _ => panic!("adapter does not return the delegated result"),
    }
}

fn assert_grant_dispatch(dispatch: &syn::ExprMatch) {
    assert_eq!(receiver_name(&dispatch.expr), "grant");
    assert_eq!(dispatch.arms.len(), 2);
    for (arm, variant) in dispatch.arms.iter().zip(["Mainnet", "Testnet"]) {
        assert!(arm.guard.is_none());
        let syn::Pat::TupleStruct(pattern) = &arm.pat else {
            panic!("checked grant variant");
        };
        assert_eq!(
            pattern
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>(),
            ["crate", "RecorderSubmitGrant", variant]
        );
        assert_eq!(pattern.elems.len(), 1);
        let Some(syn::Pat::Ident(binding)) = pattern.elems.first() else {
            panic!("one checked grant per variant");
        };
        assert_eq!(binding.ident, "grant");
        assert!(binding.subpat.is_none());
    }
}

fn assert_presend_adapter_closure() {
    let root = workspace_root();
    for (path, ty, receiver) in [
        (
            "crates/stellar-agent-network/src/submission_record.rs",
            "WalletSubmissionRecorder",
            "self",
        ),
        (
            "crates/stellar-agent-network/src/submit.rs",
            "BoundIntentRecorder",
            "self.0",
        ),
        (
            "crates/stellar-agent-network/src/submission_flow.rs",
            "StageMarkedRecorder",
            "self.inner",
        ),
    ] {
        let source = std::fs::read_to_string(root.join(path)).expect("recorder source");
        let syntax = syn::parse_file(&source).expect("recorder syntax");
        struct Impls<'a> {
            ty: &'a str,
            found: Vec<syn::ItemImpl>,
        }
        impl<'ast> Visit<'ast> for Impls<'_> {
            fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
                if item.attrs.iter().any(|a| {
                    a.path().is_ident("cfg")
                        && a.parse_args::<syn::Path>()
                            .is_ok_and(|p| p.is_ident("test"))
                }) {
                    return;
                }
                visit::visit_item_mod(self, item);
            }
            fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
                if let syn::Type::Path(ty) = item.self_ty.as_ref()
                    && ty.path.segments.last().is_some_and(|s| s.ident == self.ty)
                    && item
                        .trait_
                        .as_ref()
                        .is_some_and(|(_, p, _)| p.is_ident("SubmissionRecorder"))
                {
                    assert!(
                        item.attrs.iter().all(|a| a
                            .path()
                            .segments
                            .last()
                            .is_some_and(|s| s.ident == "async_trait" || s.ident == "doc")),
                        "conditional recorder impl"
                    );
                    self.found.push(item.clone());
                }
                visit::visit_item_impl(self, item);
            }
        }
        let mut scan = Impls {
            ty,
            found: Vec::new(),
        };
        scan.visit_file(&syntax);
        assert_eq!(
            scan.found.len(),
            1,
            "exactly one {ty} recorder impl in all cfg alternatives"
        );
        let methods: Vec<_> = scan.found[0]
            .items
            .iter()
            .map(|item| match item {
                syn::ImplItem::Fn(method) => method,
                _ => panic!("uninspected recorder impl item"),
            })
            .collect();
        let mut names: Vec<_> = methods.iter().map(|m| m.sig.ident.to_string()).collect();
        names.sort();
        assert_eq!(
            names,
            [
                "admit_signed_intent",
                "cancel_unexposed",
                "outcome",
                "pre_send",
                "pre_send_authorized",
                "pre_send_bound"
            ]
        );
        for method in methods
            .iter()
            .filter(|m| m.sig.ident.to_string().starts_with("pre_send"))
        {
            let name = method.sig.ident.to_string();
            let target = if ty == "WalletSubmissionRecorder" {
                if name == "pre_send_authorized" {
                    "consume_for_submission"
                } else {
                    "pre_send_inner"
                }
            } else {
                &name
            };
            let mut adapter = PresendAdapter {
                receiver,
                target,
                delegate_calls: 0,
                allow_bound: ty == "WalletSubmissionRecorder" && name == "pre_send_bound",
            };
            adapter.visit_impl_item_fn(method);
            assert_eq!(
                adapter.delegate_calls,
                if ty == "WalletSubmissionRecorder" && name == "pre_send_authorized" {
                    2
                } else {
                    1
                },
                "{ty}::{name} delegates exactly once per checked-chain arm"
            );
            let Some(syn::Stmt::Expr(tail, None)) = method.block.stmts.last() else {
                panic!("adapter result")
            };
            assert_delegate_tail(tail, receiver, target);
        }
        if ty == "BoundIntentRecorder" {
            let outcome = methods
                .iter()
                .find(|m| m.sig.ident == "outcome")
                .expect("outcome");
            assert!(outcome.attrs.iter().all(|a| a.path().is_ident("doc")));
            let [syn::Stmt::Expr(Expr::Match(dispatch), None)] = outcome.block.stmts.as_slice()
            else {
                panic!("bound outcome dispatch");
            };
            assert_eq!(receiver_name(&dispatch.expr), "outcome");
            assert_eq!(dispatch.arms.len(), 2);
            assert!(
                dispatch.arms.iter().all(|arm| arm.guard.is_none()),
                "conditional outcome bypass"
            );
            let syn::Pat::Ident(other) = &dispatch.arms[1].pat else {
                panic!("forwarded outcome pattern");
            };
            assert_eq!(other.ident, "other");
            assert!(other.subpat.is_none());
            for (index, arm) in dispatch.arms.iter().enumerate() {
                let expression = if index == 0 {
                    let Expr::Block(block) = arm.body.as_ref() else {
                        panic!("translated outcome block");
                    };
                    let [syn::Stmt::Expr(expression, Some(_))] = block.block.stmts.as_slice()
                    else {
                        panic!("translated outcome call");
                    };
                    expression
                } else {
                    arm.body.as_ref()
                };
                let Expr::Await(awaited) = expression else {
                    panic!("awaited outcome");
                };
                let Expr::MethodCall(call) = awaited.base.as_ref() else {
                    panic!("outcome delegate");
                };
                assert_eq!(receiver_name(&call.receiver), "self.0");
                assert_eq!(call.method, "outcome");
            }
            let syn::Pat::Struct(pattern) = &dispatch.arms[0].pat else {
                panic!("not-sent pattern");
            };
            assert_eq!(
                pattern.path.segments.last().expect("variant").ident,
                "NotSent"
            );
            struct OutcomeCalls(Vec<String>);
            impl<'ast> Visit<'ast> for OutcomeCalls {
                fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
                    if call.method == "outcome" {
                        assert_eq!(call.args.len(), 2);
                        assert_eq!(receiver_name(&call.args[0]), "intent");
                        assert!(
                            matches!(&call.args[1], Expr::Reference(_))
                                || receiver_name(&call.args[1]) == "other"
                        );
                    }
                    self.0
                        .push(format!("{}.{}", receiver_name(&call.receiver), call.method));
                    visit::visit_expr_method_call(self, call);
                }
                fn visit_expr_call(&mut self, _: &'ast syn::ExprCall) {
                    panic!("outcome helper");
                }
                fn visit_macro(&mut self, _: &'ast syn::Macro) {
                    panic!("outcome macro");
                }
                fn visit_item(&mut self, _: &'ast syn::Item) {
                    panic!("outcome nested helper");
                }
                fn visit_expr_if(&mut self, _: &'ast syn::ExprIf) {
                    panic!("conditional outcome bypass");
                }
                fn visit_expr_return(&mut self, _: &'ast syn::ExprReturn) {
                    panic!("early outcome bypass");
                }
                fn visit_expr_struct(&mut self, value: &'ast syn::ExprStruct) {
                    assert_eq!(
                        value.path.segments.last().expect("variant").ident,
                        "Rejected"
                    );
                    assert!(value.rest.is_none());
                    assert_eq!(value.fields.len(), 3);
                    let unused = &value.fields[2];
                    assert!(
                        matches!(&unused.member, Member::Named(member) if member == "sequence_unused")
                    );
                    assert!(
                        matches!(&unused.expr, Expr::Lit(literal)
                            if matches!(&literal.lit, syn::Lit::Bool(value) if !value.value)),
                        "an exposed envelope keeps its sequence number"
                    );
                    for (field, name) in value.fields.iter().zip(["code", "error"]) {
                        assert!(matches!(&field.member, Member::Named(member) if member == name));
                        let Expr::MethodCall(clone) = &field.expr else {
                            panic!("forwarded refusal field");
                        };
                        assert_eq!(clone.method, "clone");
                        assert_eq!(receiver_name(&clone.receiver), name);
                        assert!(clone.args.is_empty());
                    }
                    visit::visit_expr_struct(self, value);
                }
            }
            let mut calls = OutcomeCalls(Vec::new());
            calls.visit_block(&outcome.block);
            assert_eq!(
                calls.0,
                [
                    "self.0.outcome",
                    "code.clone",
                    "error.clone",
                    "self.0.outcome"
                ]
            );
        }
        if ty == "WalletSubmissionRecorder" {
            let helpers: Vec<_> = syntax
                .items
                .iter()
                .filter_map(|item| match item {
                    syn::Item::Impl(item) if item.trait_.is_none() => Some(item),
                    _ => None,
                })
                .flat_map(|i| {
                    if i.items.iter().any(|item| {
                        matches!(item,
                        syn::ImplItem::Fn(method) if method.sig.ident == "consume_for_submission")
                    }) {
                        assert!(
                            i.attrs.iter().all(|a| a.path().is_ident("doc")),
                            "conditional authorization adapter impl"
                        );
                    }
                    &i.items
                })
                .filter_map(|item| match item {
                    syn::ImplItem::Fn(method) if method.sig.ident == "consume_for_submission" => {
                        Some(method)
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(helpers.len(), 1, "one inspected authorization adapter");
            let mut adapter = PresendAdapter {
                receiver: "self",
                target: "pre_send_inner",
                delegate_calls: 0,
                allow_bound: false,
            };
            adapter.visit_impl_item_fn(helpers[0]);
            assert_eq!(adapter.delegate_calls, 1);
            let statements = &helpers[0].block.stmts;
            let syn::Stmt::Expr(completion, Some(_)) = &statements[statements.len() - 2] else {
                panic!("proof precedes completion")
            };
            assert_delegate_tail(completion, "self", "pre_send_inner");
        }
    }
}

fn rust_files(path: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(path).expect("source directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            rust_files(&path, files);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
}

fn literal_none(expr: &Expr) -> bool {
    match expr {
        Expr::Call(call) => {
            matches!(call.func.as_ref(), Expr::Path(path) if path.path.segments.last().is_some_and(|segment| segment.ident == "NoValue"))
        }
        Expr::Path(path) => path
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "None"),
        Expr::Paren(paren) => literal_none(&paren.expr),
        Expr::Group(group) => literal_none(&group.expr),
        _ => false,
    }
}

fn recorder_member(member: &Member) -> bool {
    matches!(member, Member::Named(name) if (name == "submission_recorder" || name == "admission"))
}

struct Site {
    line: usize,
    none: bool,
}

struct RecorderSites {
    test_boundary: usize,
    sites: Vec<Site>,
    /// Calls building a DeFi context that carries submit capability. Each one
    /// owes a recorder attachment in the same file.
    submit_contexts: usize,
    /// Production calls per callee name of [`DELEGATED_FILES`].
    delegations: BTreeMap<String, usize>,
}

impl RecorderSites {
    fn record(&mut self, span: proc_macro2::Span, value: &Expr) {
        let line = span.start().line;
        if line < self.test_boundary {
            self.sites.push(Site {
                line,
                none: literal_none(value),
            });
        }
    }
}

impl<'ast> Visit<'ast> for RecorderSites {
    fn visit_impl_item_fn(&mut self, method: &'ast syn::ImplItemFn) {
        if method.sig.ident == "submit_defi" && method.span().start().line < self.test_boundary {
            assert!(
                method.block.stmts.iter().any(|stmt| {
                    let syn::Stmt::Expr(Expr::Assign(assign), _) = stmt else {
                        return false;
                    };
                    receiver_name(&assign.left) == "ctx.submission_recorder"
                        && !literal_none(&assign.right)
                }),
                "submit_defi must attach the recorder to ctx"
            );
        }
        visit::visit_impl_item_fn(self, method);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(function) = call.func.as_ref()
            && let Some(name) = function.path.segments.last()
            && call.span().start().line < self.test_boundary
        {
            if SEAM_CALLEES.iter().any(|seam| name.ident == seam) {
                assert_eq!(
                    call.args.len(),
                    6,
                    "submission seam argument shape at line {}",
                    call.span().start().line
                );
                self.record(call.span(), call.args.last().expect("recorder argument"));
            } else if let Some((_, arity, recorder)) = [AUTHORIZED_SEAM, SENT_BY_SEAM]
                .into_iter()
                .find(|(seam, _, _)| name.ident == seam)
            {
                assert_eq!(
                    call.args.len(),
                    arity,
                    "submission seam argument shape at line {}",
                    call.span().start().line
                );
                self.record(
                    call.span(),
                    call.args.iter().nth(recorder).expect("recorder argument"),
                );
            } else if (name.ident == "new_with_submit_ctx"
                && function.path.segments[0].ident != "Self")
                || (name.ident == "for_profile"
                    && function
                        .path
                        .segments
                        .iter()
                        .any(|s| s.ident == "DefiAdapterCtx"))
            {
                self.submit_contexts += 1;
            } else if DELEGATED_FILES
                .iter()
                .any(|(_, helper, _)| name.ident == helper)
            {
                *self.delegations.entry(name.ident.to_string()).or_default() += 1;
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_assign(&mut self, assign: &'ast syn::ExprAssign) {
        if let Expr::Field(field) = assign.left.as_ref()
            && recorder_member(&field.member)
        {
            self.record(assign.span(), &assign.right);
        }
        visit::visit_expr_assign(self, assign);
    }

    fn visit_field_value(&mut self, field: &'ast syn::FieldValue) {
        if recorder_member(&field.member) {
            self.record(field.span(), &field.expr);
        }
        visit::visit_field_value(self, field);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if (call.method == "submit_defi" || call.method == "commit_on_chain")
            && call.span().start().line < self.test_boundary
        {
            *self.delegations.entry(call.method.to_string()).or_default() += 1;
        }
        // The optional setter is generated by the args builder; both forms
        // attach a recorder.
        if call.method == "submission_recorder"
            || call.method == "maybe_submission_recorder"
            || call.method == "admission"
        {
            assert_eq!(call.args.len(), 1, "recorder setter argument shape");
            self.record(
                call.span(),
                call.args.first().expect("recorder setter value"),
            );
        }
        visit::visit_expr_method_call(self, call);
    }
}

#[test]
fn a_payment_commit_authorizes_before_the_witness_and_the_execution() {
    let file = "crates/stellar-agent-network/src/payment.rs";
    let source = std::fs::read_to_string(workspace_root().join(file)).expect("source file");
    stellar_agent_test_support::source_order::assert_calls_in_order(
        file,
        &source,
        "pub async fn commit<",
        &[
            "checked_rebuild_intent(",
            "= match self {",
            "authorize(&envelope",
            "finalize_canonical(",
            ".obtain(network, profile, &envelope",
            "execute(decision",
        ],
    );
}

#[test]
fn every_value_submission_carries_a_recorder() {
    let root = workspace_root();
    let mut files = Vec::new();
    for entry in std::fs::read_dir(root.join("crates")).expect("workspace crates") {
        let src = entry.expect("crate entry").path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut files);
        }
    }
    files.sort();
    let mut found = BTreeMap::new();
    let mut delegated = std::collections::BTreeSet::new();
    let mut violations = Vec::new();
    for path in files {
        let source = std::fs::read_to_string(&path).expect("Rust source");
        let syntax =
            syn::parse_file(&source).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        if syntax.attrs.iter().any(|attribute| {
            attribute.path().is_ident("cfg")
                && attribute
                    .parse_args::<syn::Path>()
                    .is_ok_and(|path| path.is_ident("test"))
        }) {
            continue;
        }
        // Test-only imports can precede production functions; the test module
        // marks the boundary of the production half.
        let test_boundary = syntax
            .items
            .iter()
            .find_map(|item| {
                let syn::Item::Mod(module) = item else {
                    return None;
                };
                module
                    .attrs
                    .iter()
                    .any(|attribute| {
                        attribute.path().is_ident("cfg")
                            && attribute
                                .parse_args::<syn::Path>()
                                .is_ok_and(|path| path.is_ident("test"))
                    })
                    .then(|| module.span().start().line)
            })
            .unwrap_or(usize::MAX);
        let mut scan = RecorderSites {
            test_boundary,
            sites: Vec::new(),
            submit_contexts: 0,
            delegations: BTreeMap::new(),
        };
        scan.visit_file(&syntax);
        let relative = path
            .strip_prefix(&root)
            .expect("workspace source")
            .to_string_lossy()
            .replace('\\', "/");
        if let Some((_, helper, expected)) = DELEGATED_FILES
            .iter()
            .find(|(file, _, _)| *file == relative)
        {
            let calls = scan.delegations.get(*helper).copied().unwrap_or(0);
            if calls != *expected {
                violations.push(format!(
                    "{relative}: expects {expected} production call(s) to `{helper}`, found {calls}"
                ));
            }
            delegated.insert(relative.clone());
        }
        if scan.sites.is_empty() && scan.submit_contexts == 0 {
            continue;
        }
        if !ALLOWED_NONE
            .iter()
            .any(|(allowed, _, _)| *allowed == relative)
        {
            for site in &scan.sites {
                if site.none {
                    violations.push(format!(
                        "{relative}:{}: submission recorder is literal None",
                        site.line
                    ));
                }
            }
        }
        let attached = scan.sites.iter().filter(|site| !site.none).count();
        if attached + scan.delegations.get("submit_defi").copied().unwrap_or(0)
            < scan.submit_contexts
        {
            violations.push(format!(
                "{relative}: {} submit-capable DeFi context(s) built, {attached} recorder \
                 attachment(s) present",
                scan.submit_contexts
            ));
        }
        found.insert(relative, scan.sites);
    }
    for (file, expected, reason) in ALLOWED_NONE {
        assert!(!reason.is_empty(), "allowance must explain {file}");
        let count = found
            .get(*file)
            .map_or(0, |sites| sites.iter().filter(|site| site.none).count());
        if count != *expected {
            violations.push(format!("{file}: allowance expects {expected} literal None recorder(s), found {count}; {reason}"));
        }
    }
    for file in REQUIRED_FILES {
        if !found.contains_key(*file) {
            violations.push(format!("missing covered source: {file}"));
        }
    }
    for (file, _, _) in DELEGATED_FILES {
        if !delegated.contains(*file) {
            violations.push(format!("missing delegating source: {file}"));
        }
    }
    assert!(
        violations.is_empty(),
        "submission recorder omissions:\n{}",
        violations.join("\n")
    );
    let count: usize = found.values().map(Vec::len).sum();
    assert!(
        count >= 26,
        "expected at least 26 submission/recorder sites, found {count}"
    );
}
