//! Every value verb runs the bounded reconciliation pass before its own
//! policy gate.
//!
//! A submission whose outcome never came back holds a spending-window
//! reservation when the policy produced window entries for it. That
//! reservation counts against the operator's caps through its accounting
//! horizon or, without a time bound, until an operator clears it. The bounded pass is what expires a time-bounded one at its
//! horizon without the operator asking, so a value verb that skips it lets a
//! stale hold shrink
//! every later action's headroom. Two public documents state the rule for
//! every value verb, so the scan is what keeps the statement true.
//!
//! What it proves is that each verb's source carries the call, at least as
//! many times as the verb has submitting pipelines. It proves neither where in
//! the body the call sits nor that the path reaches it; the behavioural pins
//! for the pass live in `stellar-agent-network/tests/network/window_reconcile.rs`
//! and the commit integration tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics acceptable in a source scan"
)]

/// The value verbs and the source that has to call the pass.
///
/// `pay` shares a single reconciliation step across three paths.
/// `claim` carries three pipelines (the full one,
/// `--submit-only` and the mainnet one), and `trustline` and sponsored
/// `accounts create` two each (the full one and the mainnet one), which the
/// occurrence count covers. `trade` and both vault calls share the DeFi gate.
const VALUE_VERB_SOURCES: &[(&str, &str, usize)] = &[
    (
        "pay",
        include_str!("../../../stellar-agent-network/src/payment.rs"),
        1,
    ),
    ("claim", include_str!("../../src/commands/claim.rs"), 3),
    (
        "trustline",
        include_str!("../../src/commands/trustline.rs"),
        2,
    ),
    (
        "accounts create",
        include_str!("../../src/commands/accounts/create.rs"),
        2,
    ),
    (
        "smart-account execute",
        include_str!("../../src/commands/smart_account/execute.rs"),
        1,
    ),
    (
        "smart-account multicall",
        include_str!("../../src/commands/smart_account/multicall.rs"),
        1,
    ),
    (
        "smart-account timelock execute",
        include_str!("../../src/commands/smart_account/timelock/execute.rs"),
        1,
    ),
];

/// The call every value verb makes.
const PASS_CALL: &str = "reconcile_open_reservations(";

#[test]
fn every_value_verb_runs_the_bounded_reconciliation_pass() {
    for caller in [
        include_str!("../../src/commands/trade.rs"),
        include_str!("../../src/commands/vault.rs"),
    ] {
        assert!(caller.contains("operation.evaluate("));
    }
    stellar_agent_test_support::source_order::assert_calls_in_order(
        "submission_record.rs",
        include_str!("../../src/commands/submission_record.rs"),
        "pub(super) async fn evaluate(",
        &[
            PASS_CALL,
            "observe_intents(",
            "evaluate_value_moving_policy_with_value(",
        ],
    );
    let mut missing: Vec<String> = Vec::new();
    for (verb, source, expected) in VALUE_VERB_SOURCES {
        // The Windows checkout is CRLF; the scan counts occurrences, so the
        // normalisation only keeps the reported source readable.
        let normalised = source.replace("\r\n", "\n");
        if *verb == "pay" {
            assert_eq!(
                normalised.matches(".reconcile(").count(),
                3,
                "full, submit and checked pay"
            );
        }
        let found = normalised.matches(PASS_CALL).count();
        if found < *expected {
            missing.push(format!(
                "{verb}: found {found} call(s) to {PASS_CALL}, expected at least {expected}"
            ));
        }
    }
    assert!(
        missing.is_empty(),
        "every value verb's source must call the bounded reconciliation pass; \
         the scan counts call sites and proves neither ordering nor \
         reachability:\n{}",
        missing.join("\n")
    );
}
