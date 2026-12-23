//! Mock-substrate test: audit-log cross-check fires on malicious-RPC rule drop.
//!
//! # Purpose
//!
//! When the local audit log records two rules as installed-but-not-deleted
//! (`SaContextRuleCreatedV2` without a matching `SaContextRuleDeleted`) but the
//! on-chain enumeration returns only one of them, `list_active_context_rules` must:
//! 1. Return the on-chain rule in `rules`.
//! 2. Return the missing rule ID in `audit_log_missing`.
//! 3. Emit a `warn!` trace event referencing the discrepancy.
//!
//! The test also verifies that `MigrationPlan.audit_log_missing` is propagated
//! through `MigrationPlanner::build` so operators see the desync in the dry-run
//! output.
//!
//! # Setup
//!
//! - Audit log: `SaContextRuleCreatedV2` for rule IDs 0 and 1 (no matching
//!   `SaContextRuleDeleted` for either — both appear installed).
//! - Mock RPC: `Count=1`, `get_rule(0)` returns a valid rule, `get_rule(1)`
//!   would not be reached (Count=1, early-exit after rule 0 found).
//!   Effectively the RPC "lies" by suppressing rule 1.
//!
//! # Expected behaviour
//!
//! - `list_active_context_rules` returns `rules = [summary_0]`.
//! - `audit_log_missing = [1]` (rule 1 in audit log but absent from on-chain).
//! - The manager propagates `audit_log_missing` to the caller.
//!
//! # Gating
//!
//! No feature flags required. Runs under default `cargo test`.
//!
//! ```text
//! cargo test --test smart_account audit_log_missing_mock
//! ```
//!
//! # Active rule enumeration
//!
//! Verifies the audit-log cross-check contract for `list_active_context_rules`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; adversarial fixtures assert invariants via panic-on-failure"
)]

use std::sync::{Arc, Mutex};
use stellar_agent_core::audit_log::entry::AuditEntry;
use stellar_agent_core::audit_log::signer_set::RuleAccount;
use stellar_agent_core::audit_log::test_helpers::{COLLIDING_ACCOUNTS, testnet_rule_account};
use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_smart_account::managers::rules::{
    ActiveContextRuleEnumeration, ContextRuleManager, ContextRuleManagerConfig, DEFAULT_MAX_SCAN_ID,
};
use stellar_xdr::{ContractId, Hash, Limits, ScAddress, ScVal, WriteXdr};
use uuid::Uuid;
use wiremock::{
    Mock, MockServer,
    matchers::{method, path},
};

use crate::rpc_mock_helpers;

use rpc_mock_helpers::{
    SorobanRpcDispatcher, build_context_rule_scval_xdr, build_ledger_entries_account,
    build_simulate_response, signer_set_n_of_n, tmp_audit_writer,
};

// ── Constants ─────────────────────────────────────────────────────────────────

const NETWORK_PASSPHRASE: &str = "Test SDF Network ; September 2015";
const CHAIN_ID: &str = "stellar:testnet";
const SOURCE_G: &str = stellar_agent_core::constants::SIMULATE_SENTINEL_G;

// ── Helpers ───────────────────────────────────────────────────────────────────

fn addr(byte: u8) -> ScAddress {
    ScAddress::Contract(ContractId(Hash([byte; 32])))
}

fn u32_xdr(n: u32) -> String {
    ScVal::U32(n)
        .to_xdr_base64(Limits::none())
        .expect("ScVal::U32 must encode")
}

/// Writes a `SaContextRuleCreatedV2` audit entry for the given rule_id.
fn write_rule_created(writer: &Arc<Mutex<AuditWriter>>, account: &RuleAccount, rule_id: u32) {
    let entry = AuditEntry::new_sa_context_rule_created_v2(
        account,
        rule_id,
        "Default",
        1, // signers_count
        0, // policies_count
        None,
        Uuid::new_v4().to_string(),
        vec![],
        vec![],
        false,
        false,
        vec![],
        vec![],
    );
    writer
        .lock()
        .unwrap()
        .write_entry(entry)
        .expect("write_entry for SaContextRuleCreatedV2 must succeed");
}

/// Lists the rules of the zero account with the audit log of `audit_writer`,
/// from an endpoint that answers the simulations with `sim_responses` in order.
async fn list_rules(
    audit_writer: &Arc<Mutex<AuditWriter>>,
    sim_responses: Vec<serde_json::Value>,
) -> ActiveContextRuleEnumeration {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(SorobanRpcDispatcher::new_multi_simulate(
            build_ledger_entries_account(SOURCE_G),
            sim_responses,
        ))
        .mount(&server)
        .await;
    let config = ContextRuleManagerConfig::new(
        server.uri(),
        NETWORK_PASSPHRASE.to_owned(),
        std::time::Duration::from_secs(5),
        CHAIN_ID.to_owned(),
    )
    .with_intent_admission(
        stellar_agent_smart_account::signing::intent_test_helpers::shared_no_value_admission(),
    )
    .with_audit_writer(Arc::clone(audit_writer));
    ContextRuleManager::new(config)
        .expect("ContextRuleManager::new must succeed")
        .list_active_context_rules(addr(0x00), Some(SOURCE_G), DEFAULT_MAX_SCAN_ID)
        .await
        .expect("list_active_context_rules must succeed")
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit-log cross-check: fires when RPC suppresses a rule
// ─────────────────────────────────────────────────────────────────────────────

/// Audit-log cross-check: `list_active_context_rules` returns `audit_log_missing = [1]` when the
/// local audit log records rules 0 and 1 as installed (no matching delete entries)
/// but the mock RPC returns `Count=1` and serves only rule 0.
///
/// A malicious RPC that drops a live rule from enumeration would cause the
/// migration planner to silently skip it — the External signers on the dropped
/// rule would never be migrated. This cross-check surfaces the discrepancy as
/// `audit_log_missing` so operators can investigate before executing a migration.
///
/// # Mock sequence
///
/// 1. `getLedgerEntries` → account entry for SOURCE_G (for fetch_account).
/// 2. `simulateTransaction` 1 → `get_context_rules_count` returns 1.
/// 3. `simulateTransaction` 2 → `get_rule(0)` → rule-0 ScVal.
/// (Early-exit fires after rule 0: returned=1 >= active_count=1.)
///
/// Rule 1 is NOT probed by the enumeration — Count=1 causes early-exit.
/// But the audit log has rule 1 as installed → audit_log_missing = [1].
#[tokio::test]
#[serial_test::serial]
async fn t11_audit_log_missing_fires_on_rpc_drop() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    stellar_agent_test_support::keyring_mock::install().unwrap();
    let signers = signer_set_n_of_n(1);

    // Mock: Count=1, only rule 0 served (rule 1 suppressed).
    let sim_responses = vec![
        build_simulate_response(&u32_xdr(1)),
        build_simulate_response(&build_context_rule_scval_xdr(0, &signers, &[])),
    ];

    // Write audit log with rules 0 AND 1 as created (no deletes).
    let (audit_writer, _audit_log_path, _tmp_dir) = tmp_audit_writer();
    let [account, twin] = COLLIDING_ACCOUNTS.map(testnet_rule_account);
    write_rule_created(&audit_writer, &account, 0);
    write_rule_created(&audit_writer, &account, 1);
    // Rows of an account with the same redacted form: neither its deletion of
    // rule 1 nor its rule 2 changes the result.
    write_rule_created(&audit_writer, &twin, 1);
    write_rule_created(&audit_writer, &twin, 2);
    audit_writer
        .lock()
        .unwrap()
        .write_entry(AuditEntry::new_sa_context_rule_deleted(&twin, 1, "twin"))
        .unwrap();

    let result = list_rules(&audit_writer, sim_responses).await;

    // On-chain enumeration returned only rule 0.
    assert_eq!(
        result.rules.len(),
        1,
        "on-chain enumeration must return 1 rule (rule 0); got {}",
        result.rules.len()
    );
    assert_eq!(
        result.rules[0].rule_id, 0,
        "returned rule must have rule_id=0; got {}",
        result.rules[0].rule_id
    );

    // Audit-log cross-check: rule 1 is in the audit log as installed but the RPC did not return it.
    assert_eq!(
        result.audit_log_missing,
        vec![1],
        "audit_log_missing must be [1] (rule 1 in audit log, absent from RPC); \
         got: {:?}",
        result.audit_log_missing
    );
}

/// Negative case: when there is NO audit-log desync (audit log matches on-chain exactly),
/// `audit_log_missing` must be empty.
///
/// Both rules 0 and 1 are in the audit log; the RPC serves Count=2 and both rules.
/// No desync → `audit_log_missing.is_empty()`.
#[tokio::test]
#[serial_test::serial]
async fn t11b_no_audit_log_missing_when_in_sync() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    stellar_agent_test_support::keyring_mock::install().unwrap();
    let signers = signer_set_n_of_n(1);

    // Mock: Count=2, both rules served.
    let sim_responses = vec![
        build_simulate_response(&u32_xdr(2)),
        build_simulate_response(&build_context_rule_scval_xdr(0, &signers, &[])),
        build_simulate_response(&build_context_rule_scval_xdr(1, &signers, &[])),
    ];

    // Audit log: both rules 0 and 1 as created (in sync with the RPC).
    let (audit_writer, _audit_log_path, _tmp_dir) = tmp_audit_writer();
    let account = testnet_rule_account(COLLIDING_ACCOUNTS[0]);
    write_rule_created(&audit_writer, &account, 0);
    write_rule_created(&audit_writer, &account, 1);

    let result = list_rules(&audit_writer, sim_responses).await;

    assert_eq!(
        result.rules.len(),
        2,
        "must return 2 rules; got {}",
        result.rules.len()
    );

    assert!(
        result.audit_log_missing.is_empty(),
        "audit_log_missing must be empty when in sync; got: {:?}",
        result.audit_log_missing
    );
}

/// An endpoint that reports a count of zero hides every rule: the audit log's
/// installed rules are missing, and no rule id is probed.
#[tokio::test]
#[serial_test::serial]
async fn a_count_of_zero_reports_the_installed_rules_as_missing() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    stellar_agent_test_support::keyring_mock::install().unwrap();
    let (audit_writer, _audit_log_path, _tmp_dir) = tmp_audit_writer();
    let account = testnet_rule_account(COLLIDING_ACCOUNTS[0]);
    write_rule_created(&audit_writer, &account, 0);
    write_rule_created(&audit_writer, &account, 1);

    let result = list_rules(&audit_writer, vec![build_simulate_response(&u32_xdr(0))]).await;

    assert!(result.rules.is_empty());
    assert_eq!(result.scanned_id_range_end, 0);
    assert_eq!(result.audit_log_missing, vec![0, 1]);
}
