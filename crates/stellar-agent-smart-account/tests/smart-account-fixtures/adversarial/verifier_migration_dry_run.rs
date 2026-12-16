//! Mock-substrate tests for the migration planner.
//!
//! # Coverage map
//!
//! | Test | Mechanism | Coverage |
//! |------|-----------|----------|
//! | [`preflight_unknown_destination_via_planner`] | wiremock planner invocation | Pre-flight 1 rejects unlisted destination hash |
//! | [`preflight_mutable_destination_error_shape`] | wiremock planner invocation | `VerifierMigrationFailed { phase: "preflight_destination_mutable" }` wire code |
//! | [`revoked_destination_error_shape`] | wiremock planner invocation | `VerifierWasmRevoked` wire code |
//! | [`empty_plan_via_planner`] | wiremock planner invocation | `MigrationPlan::total_transaction_count() == 0` on zero-rule account |
//! | [`plan_total_tx_count_two_per_signer_step`] | wiremock planner invocation | `2 * signer_steps.len()` invariant per CAP-46 |
//! | [`external_ref_destination_fails_preflight_destination_mutable`] | wiremock planner invocation | external-reference destination refused as mutable, naming owner and tag |
//! | [`unresolved_external_ref_destination_is_refused_as_unsupported`] | wiremock planner invocation | `sa.contract_instance_unsupported` (`ExternalRefUnresolved`) |
//! | [`source_scan_plans_signer_whose_verifier_reference_resolves_to_from_hash`] | wiremock planner invocation | source scan reads a reference's resolved hash |
//! | [`destination_changing_executable_between_identification_and_probe_is_refused`] | wiremock planner invocation | `sa.contract_instance_unsupported` (`ExecutableChanged`) |
//! | [`a_rule_with_an_undecodable_signer_refuses_the_plan`] | wiremock planner invocation | `VerifierMigrationFailed { phase: "plan_build" }` naming the rule and the undecodable signer |
//! | [`a_rule_deleted_between_the_listing_and_the_read_refuses_without_its_id`] | wiremock planner invocation, wallet log capture | `VerifierMigrationFailed { phase: "plan_build" }` with the fixed not-found class and no rule id |
//!
//! All tests are end-to-end [`MigrationPlanner::build`] invocations against a
//! wiremock HTTP server.
//!
//! # Gating
//!
//! `--features test-helpers` enables the test-only struct constructors
//! (`MigrationPlan::new_for_test`, `RuleMigration::new_for_test`,
//! `SignerMigrationStep::new_for_test`).
//!
//! Wiremock tests additionally require `wiremock` in `[dev-dependencies]`
//! (already declared in `crates/stellar-agent-smart-account/Cargo.toml`).
//!
//! Run with:
//!
//! ```text
//! cargo test -p stellar-agent-smart-account --features test-helpers \
//!   --test smart_account adversarial_fixtures::verifier_migration
//! ```
//!
//! # Implements
//!
//! Verifier diversification acceptance criteria for the migration planner.

use stellar_agent_smart_account::error::SaError;
use stellar_agent_smart_account::managers::migration::MigrationPlanner;
use stellar_agent_smart_account::managers::signers::SignersManager;
use stellar_agent_smart_account::verifier_allowlist::{VERIFIER_ALLOWLIST, VerifierAuditStatus};
use stellar_xdr::LedgerEntryData;
use stellar_xdr::{
    ContractDataDurability, ContractDataEntry, ContractExecutable, ContractId, ExtensionPoint,
    Hash, Limits, ScAddress, ScBytes, ScContractInstance, ScMap, ScMapEntry, ScSymbol, ScVal,
    ScVec, VecM, WriteXdr,
};
use uuid::Uuid;
use wiremock::{
    Mock, MockServer,
    matchers::{method, path},
};

use super::rpc_mock_helpers::{
    SOURCE_G, SorobanRpcDispatcher, account_entry_xdr, account_key_xdr, append_signer_to_rule_xdr,
    assert_refusal_holds_no_marker, build_context_rule_external_signers_xdr,
    build_ledger_entries_account_and_contract, build_simulate_response, contract_instance_key_xdr,
    entries_for_requested_keys, manager_two_url, tmp_audit_writer, unknown_tag_signer_scval,
    wallet_traced,
};

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

/// OZ WebAuthn verifier v0.7.1 wasm hash — the legacy `VERIFIER_ALLOWLIST[1]`
/// entry (one of two Provisional OZ entries; still recognised).
///
/// `vendor/oz-webauthn-verifier/v0.7.1/PROVENANCE.md` SHA-256 anchor.
/// OZ source SHA: `3f81125bed3114cc93f5fca6d13240082050269a` (tag v0.7.1).
const OZ_VERIFIER_HASH: [u8; 32] = [
    0x67, 0x80, 0x06, 0x90, 0x9b, 0x50, 0xc6, 0xc3, 0x65, 0xc0, 0x33, 0xf1, 0x37, 0x19, 0x7e, 0x91,
    0x0d, 0x83, 0x96, 0xa2, 0xc6, 0x8e, 0x92, 0x81, 0x32, 0x7a, 0x2e, 0xd7, 0xdb, 0xf4, 0xb2, 0x7a,
];

/// Test-only revoked verifier hash included in `VERIFIER_ALLOWLIST` under
/// `--features test-helpers`.
const TEST_REVOKED_HASH: [u8; 32] = [0xeeu8; 32];

// ─────────────────────────────────────────────────────────────────────────────
// Shared helpers
// ─────────────────────────────────────────────────────────────────────────────

/// The contract strkey of `address`.
fn scaddress_strkey(address: &ScAddress) -> String {
    stellar_agent_core::sc_address::scaddress_to_strkey(address).expect("contract strkey")
}

/// Runs `test` on a current-thread runtime under a TRACE capture, and returns
/// its value with the captured events.
fn traced<T>(test: impl std::future::Future<Output = T>) -> (T, String) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let mut value = None;
    let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
        value = Some(runtime.block_on(test));
    });
    (value.expect("the test ran"), logs)
}

/// Asserts that the pre-flight event fired, and that neither `logs` nor
/// `error` in its Display, Debug and serialized forms holds the destination
/// `strkey`, whole or abbreviated.
fn assert_destination_absent(error: &SaError, logs: &str, strkey: &str) {
    assert!(
        logs.contains("MigrationPlanner::build: starting pre-flight"),
        "{logs}"
    );
    let redacted = stellar_agent_core::observability::redact_strkey_first5_last5(strkey);
    let forms = format!(
        "{error}\n{error:?}\n{}\n{logs}",
        serde_json::to_string(error).unwrap()
    );
    assert!(!forms.contains(strkey), "{forms}");
    assert!(!forms.contains(&redacted), "{forms}");
}

/// A contract address with the given byte fill.
fn addr(byte: u8) -> ScAddress {
    ScAddress::Contract(ContractId(Hash([byte; 32])))
}

/// Encodes `ScVal::U32(n)` to XDR base64 — used as the `get_context_rules_count` return.
fn u32_xdr(n: u32) -> String {
    ScVal::U32(n)
        .to_xdr_base64(Limits::none())
        .expect("ScVal::U32 must encode to XDR")
}

/// Builds a `getLedgerEntries` response with an account entry and a mutable
/// contract instance carrying an `Admin` storage key.
fn mutable_ledger_entries_account_and_contract(
    account_g: &str,
    contract: &ScAddress,
    wasm_hash: [u8; 32],
) -> serde_json::Value {
    let admin_holder = stellar_xdr::ScAddress::Account(stellar_xdr::AccountId(
        stellar_xdr::PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256([0xaau8; 32])),
    ));
    // #[contracttype] encodes the unit enum variant `Admin` as
    // ScVal::Vec(Some(ScVec([Symbol]))) — soroban-sdk-macros-25.3.1
    // derive_enum.rs:298-303 / :363-367 (same form as the production matcher
    // in managers/verifiers.rs).
    let admin_symbol = ScVal::Symbol(ScSymbol(
        b"Admin"
            .to_vec()
            .try_into()
            .expect("Admin fits in ScSymbol"),
    ));
    let admin_entry = ScMapEntry {
        key: ScVal::Vec(Some(
            vec![admin_symbol]
                .try_into()
                .expect("single-element ScVec construction is infallible"),
        )),
        val: ScVal::Address(admin_holder),
    };
    let storage: ScMap = vec![admin_entry]
        .try_into()
        .expect("one storage entry fits");
    let instance = ScContractInstance {
        executable: ContractExecutable::Wasm(Hash(wasm_hash)),
        storage: Some(storage),
    };
    let entry_xdr = LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: contract.clone(),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
        val: ScVal::ContractInstance(instance),
    })
    .to_xdr_base64(Limits::none())
    .expect("mutable ContractInstance XDR must encode");

    serde_json::json!({
        "entries": [
            {
                "key": account_key_xdr(account_g),
                "xdr": account_entry_xdr(account_g, 100),
                "lastModifiedLedgerSeq": 100
            },
            {
                "key": contract_instance_key_xdr(contract),
                "xdr": entry_xdr,
                "lastModifiedLedgerSeq": 100
            }
        ],
        "latestLedger": 1000
    })
}

/// Builds a `SignersManager` backed by a wiremock server and returns it with the server.
///
/// Both primary and secondary RPC URLs point at the same server. The `_tmp_dir` returned
/// by `tmp_audit_writer` must be held by the caller for the duration of the test.
async fn manager_with_server(server: &MockServer) -> (SignersManager, tempfile::TempDir) {
    let (audit_writer, audit_log_path, tmp_dir) = tmp_audit_writer();
    let manager = manager_two_url(&server.uri(), &server.uri(), audit_writer, audit_log_path);
    (manager, tmp_dir)
}

// ─────────────────────────────────────────────────────────────────────────────
// preflight_destination_unknown — planner invocation (wiremock path)
// ─────────────────────────────────────────────────────────────────────────────

/// `MigrationPlanner::build` returns `VerifierMigrationFailed { phase: "preflight_destination_unknown" }`
/// when the mock RPC serves a destination verifier with a wasm hash that is NOT in
/// `VERIFIER_ALLOWLIST`.
///
/// # Mock sequence
///
/// `getLedgerEntries` returns a contract instance with a requested hash outside the
/// allowlist. Pre-flight 1 checks the hash against `VERIFIER_ALLOWLIST` and
/// finds no match. The planner returns
/// `VerifierMigrationFailed { phase: "preflight_destination_unknown" }`.
///
/// No `simulateTransaction` call is issued (pre-flight fails before rule enumeration).
///
/// The refused hash is named by no channel of the refusal, whole or as its
/// first eight bytes, nor is its executable summary: not the Display, Debug
/// and source chain, the serialized form, the MCP error envelope, or the
/// wallet's logs, which hold the destination's observation.
///
/// # Implements
///
/// Verifier diversification pre-flight gate 1: destination hash must be in the allowlist.
#[test]
#[serial_test::serial]
fn preflight_unknown_destination_via_planner() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let requested: [u8; 32] = std::array::from_fn(|i| 0xb7 ^ u8::try_from(i).unwrap());
    assert!(
        VERIFIER_ALLOWLIST
            .iter()
            .all(|entry| entry.wasm_hash != requested),
        "the requested hash is outside the allowlist"
    );
    let requested_full = hex::encode(requested);
    let requested_first8 = hex::encode(&requested[..8]);

    let (result, logs) = wallet_traced(async move {
        let server = MockServer::start().await;

        // The mock destination verifier address.
        let dest_addr = addr(0xAB);

        // getLedgerEntries returns a contract instance with the requested hash + account entry
        // for SOURCE_G (required by ContextRuleManager::simulate_read_only which calls
        // fetch_account before every simulateTransaction, including the pre-flight
        // fetch_observed_executable call).
        let ledger_resp =
            build_ledger_entries_account_and_contract(SOURCE_G, &dest_addr, requested);
        let simulate_resp = build_simulate_response(&u32_xdr(0));

        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(SorobanRpcDispatcher::new(ledger_resp, simulate_resp))
            .mount(&server)
            .await;

        let (manager, _tmp_dir) = manager_with_server(&server).await;
        let planner = MigrationPlanner::new(&manager);

        let request_id = Uuid::new_v4().to_string();
        let smart_account = addr(0x01);
        // from_hash may be anything; only the dest hash matters for pre-flight 1.
        let from_hash = [0xABu8; 32];

        planner
            .build(smart_account, from_hash, dest_addr, &request_id)
            .await
    });

    let err = result.expect_err("pre-flight 1 must reject the requested destination");

    // Wire code must be "sa.verifier_migration_failed".
    assert_eq!(
        err.wire_code(),
        "sa.verifier_migration_failed",
        "wire_code must be 'sa.verifier_migration_failed'; got: {}",
        err.wire_code()
    );

    let SaError::VerifierMigrationFailed { phase, detail, .. } = &err else {
        panic!("expected VerifierMigrationFailed; got {err:?}");
    };
    assert_eq!(*phase, "preflight_destination_unknown");
    assert_eq!(
        detail,
        "destination verifier wasm hash must be in VERIFIER_ALLOWLIST"
    );
    assert!(
        logs.contains("observe_contract: observed contract executable"),
        "the destination's observation event is captured: {logs}"
    );
    assert_refusal_holds_no_marker(
        &err,
        &logs,
        &[&requested_full, &requested_first8],
        &["wasm"],
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// preflight_destination_mutable — planner invocation
// ─────────────────────────────────────────────────────────────────────────────

/// `MigrationPlanner::build` returns `VerifierMigrationFailed {
/// phase: "preflight_destination_mutable" }` when the destination verifier
/// contract has a non-zero `Admin` key in instance storage.
///
/// # Implements
///
/// Verifier diversification pre-flight gate 3: destination verifier must be immutable.
#[tokio::test]
#[serial_test::serial]
async fn preflight_mutable_destination_error_shape() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let server = MockServer::start().await;
    let dest_addr = addr(0xBE);
    let ledger_resp =
        mutable_ledger_entries_account_and_contract(SOURCE_G, &dest_addr, OZ_VERIFIER_HASH);
    let simulate_resp = build_simulate_response(&u32_xdr(0));

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(SorobanRpcDispatcher::new(ledger_resp, simulate_resp))
        .mount(&server)
        .await;

    let (manager, _tmp_dir) = manager_with_server(&server).await;
    let planner = MigrationPlanner::new(&manager);
    let request_id = Uuid::new_v4().to_string();
    let result = planner
        .build(addr(0x01), [0xABu8; 32], dest_addr, &request_id)
        .await;

    let err = result.expect_err("mutable destination verifier must be refused");

    assert_eq!(
        err.wire_code(),
        "sa.verifier_migration_failed",
        "wire_code must be 'sa.verifier_migration_failed'"
    );

    let msg = err.to_string();
    assert!(
        msg.contains("preflight_destination_mutable"),
        "Display must contain the phase; got: {msg}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// revoked destination — planner invocation
// ─────────────────────────────────────────────────────────────────────────────

/// `MigrationPlanner::build` returns `VerifierWasmRevoked` when the
/// destination verifier hash maps to a `Revoked` allowlist entry.
///
/// Uses the `--features test-helpers` revoked fixture entry so production
/// allowlist contents remain unchanged.
///
/// # Implements
///
/// Verifier diversification pre-flight gate 2: destination verifier must not be revoked.
#[tokio::test]
#[serial_test::serial]
async fn revoked_destination_error_shape() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let server = MockServer::start().await;
    let dest_addr = addr(0xEF);
    let ledger_resp =
        build_ledger_entries_account_and_contract(SOURCE_G, &dest_addr, TEST_REVOKED_HASH);
    let simulate_resp = build_simulate_response(&u32_xdr(0));

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(SorobanRpcDispatcher::new(ledger_resp, simulate_resp))
        .mount(&server)
        .await;

    let (manager, _tmp_dir) = manager_with_server(&server).await;
    let planner = MigrationPlanner::new(&manager);
    let request_id = Uuid::new_v4().to_string();
    let result = planner
        .build(addr(0x01), [0xABu8; 32], dest_addr, &request_id)
        .await;

    let err = result.expect_err("revoked destination verifier must be refused");

    assert_eq!(
        err.wire_code(),
        "sa.verifier_wasm_revoked",
        "wire_code must be 'sa.verifier_wasm_revoked'"
    );

    // The revoked hash is refused, so the Display names the reason alone.
    let msg = err.to_string();
    assert_eq!(
        msg,
        "verifier wasm hash flagged as revoked: reason='test-only revoked verifier fixture'"
    );
    assert!(
        !msg.contains("eeeeeeee"),
        "Display holds no part of the revoked hash; got: {msg}"
    );
    assert!(
        matches!(err, SaError::VerifierWasmRevoked { .. }),
        "expected VerifierWasmRevoked, got {err:?}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// empty plan — planner invocation (wiremock path)
// ─────────────────────────────────────────────────────────────────────────────

/// `MigrationPlanner::build` returns an empty plan when the mock RPC serves
/// a destination verifier with the OZ WebAuthn hash (in `VERIFIER_ALLOWLIST`,
/// `Audited`, immutable) and `get_context_rules_count` returns `0`.
///
/// # Mock sequence
///
/// 1. `getLedgerEntries` (×2 parallel for two-RPC fetch_observed_executable) →
///    contract instance with `OZ_VERIFIER_HASH` + `storage: None` (immutable).
/// 2. `getLedgerEntries` (×2 parallel for detect_contract_mutability) →
///    same response (both use `ContractDataEntry`; `storage: None` → `Immutable`).
/// 3. `simulateTransaction` → `get_context_rules_count` returns `ScVal::U32(0)`.
///
/// Since primary and secondary point to the same mock server, the dispatcher
/// serves all `getLedgerEntries` calls with the same canned response.
///
/// # Assertions
///
/// - `plan.affected_rules.is_empty()` (no rules to scan).
/// - `plan.total_transaction_count() == 0`.
/// - `plan.warnings.is_empty()` (0 txs → no inter-tx hazard warning).
/// - `plan.destination_audit_status` is `Provisional`.
/// - `plan.to_hash == OZ_VERIFIER_HASH`.
///
/// # Implements
///
/// Verifier diversification plan-build phase: zero-rule account produces an empty plan.
#[tokio::test]
#[serial_test::serial]
async fn empty_plan_via_planner() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let server = MockServer::start().await;

    let dest_addr = addr(0xCD);

    // getLedgerEntries → OZ verifier hash (for fetch_observed_executable +
    // detect_contract_mutability) AND account entry for SOURCE_G (for fetch_account
    // inside ContextRuleManager::simulate_read_only → list_active_context_rules).
    let ledger_resp =
        build_ledger_entries_account_and_contract(SOURCE_G, &dest_addr, OZ_VERIFIER_HASH);

    // simulateTransaction → get_context_rules_count returns 0.
    let simulate_resp = build_simulate_response(&u32_xdr(0));

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(SorobanRpcDispatcher::new(ledger_resp, simulate_resp))
        .mount(&server)
        .await;

    let (manager, _tmp_dir) = manager_with_server(&server).await;
    let planner = MigrationPlanner::new(&manager);

    let request_id = Uuid::new_v4().to_string();
    let smart_account = addr(0x01);
    let from_hash = [0x11u8; 32];

    let plan = planner
        .build(smart_account, from_hash, dest_addr, &request_id)
        .await
        .expect("MigrationPlanner::build must succeed: OZ hash is Provisional + Immutable");

    // Destination hash must be OZ hash.
    assert_eq!(
        plan.to_hash, OZ_VERIFIER_HASH,
        "plan.to_hash must match the OZ verifier hash served by the mock"
    );

    // to_hash must be in VERIFIER_ALLOWLIST (pre-flight 1 passed).
    let in_allowlist = VERIFIER_ALLOWLIST
        .iter()
        .any(|e| e.wasm_hash == plan.to_hash);
    assert!(in_allowlist, "plan.to_hash must be in VERIFIER_ALLOWLIST");

    // Destination audit status must be Provisional (pre-flight 2 passed).
    assert!(
        matches!(
            plan.destination_audit_status,
            VerifierAuditStatus::Provisional { .. }
        ),
        "destination_audit_status must be Provisional; got: {:?}",
        plan.destination_audit_status
    );

    // No affected rules — get_context_rules_count returned 0.
    assert!(
        plan.affected_rules.is_empty(),
        "affected_rules must be empty when rule_count == 0"
    );

    // Total transaction count must be 0.
    assert_eq!(
        plan.total_transaction_count(),
        0,
        "total_transaction_count must be 0 for an empty affected_rules"
    );

    // No warnings for 0 transactions (threshold is > 2, not >= 2).
    assert!(
        plan.warnings.is_empty(),
        "warnings must be empty for a 0-tx plan; got: {:?}",
        plan.warnings
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// plan total tx count is 2 * signer_steps per CAP-46
// ─────────────────────────────────────────────────────────────────────────────

/// A full planner invocation with 3 affected rules and 2 External signers
/// per rule yields `total_transaction_count() == 12`.
///
/// CAP-46 permits exactly one
/// `InvokeHostFunctionOp` per Soroban transaction. Each signer migration step
/// is therefore a remove + add pair = 2 transactions.
///
/// OZ reference:
/// - `remove_signer` at `packages/accounts/src/smart_account/mod.rs:405-408`
///   (SHA `a9c4216`).
/// - `add_signer` at `packages/accounts/src/smart_account/mod.rs:374-377`
///   (SHA `a9c4216`).
///
/// # Implements
///
/// Verifier diversification transaction-count invariant: 2 transactions per signer step.
#[tokio::test]
#[serial_test::serial]
async fn plan_total_tx_count_two_per_signer_step() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let server = MockServer::start().await;
    let smart_account = addr(0x01);
    let dest_addr = addr(0xCD);
    let key_data = [0xABu8; 32];

    let rule_0_xdr = build_context_rule_external_signers_xdr(0, &[10, 11], &dest_addr, &key_data);
    let rule_1_xdr = build_context_rule_external_signers_xdr(1, &[20, 21], &dest_addr, &key_data);
    let rule_2_xdr = build_context_rule_external_signers_xdr(2, &[30, 31], &dest_addr, &key_data);
    let ledger_resp =
        build_ledger_entries_account_and_contract(SOURCE_G, &dest_addr, OZ_VERIFIER_HASH);
    let sim_responses = vec![
        build_simulate_response(&u32_xdr(3)),
        build_simulate_response(&rule_0_xdr),
        build_simulate_response(&rule_1_xdr),
        build_simulate_response(&rule_2_xdr),
        build_simulate_response(&rule_0_xdr),
        build_simulate_response(&rule_1_xdr),
        build_simulate_response(&rule_2_xdr),
    ];

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(SorobanRpcDispatcher::new_multi_simulate(
            ledger_resp,
            sim_responses,
        ))
        .mount(&server)
        .await;

    let (manager, _tmp_dir) = manager_with_server(&server).await;
    let planner = MigrationPlanner::new(&manager).with_max_scan_id(10);
    let request_id = Uuid::new_v4().to_string();
    let plan = planner
        .build(smart_account, OZ_VERIFIER_HASH, dest_addr, &request_id)
        .await
        .expect("planner must build 3-rule, 6-signer-step migration plan");

    assert_eq!(plan.affected_rules.len(), 3, "must affect 3 rules");
    for rule in &plan.affected_rules {
        assert_eq!(
            rule.signer_steps.len(),
            2,
            "rule {} must contain two affected signer steps",
            rule.rule_id
        );
        assert_eq!(
            rule.transaction_count(),
            4,
            "rule {}: 2 signers -> 4 transactions",
            rule.rule_id
        );
        for step in &rule.signer_steps {
            assert_eq!(step.key_data, key_data, "rule {}", rule.rule_id);
        }
    }
    assert_eq!(
        plan.total_transaction_count(),
        12,
        "3 rules * 2 signers * 2 tx per signer = 12 transactions"
    );
    assert!(
        !plan.warnings.is_empty(),
        "12-tx plan must produce inter-tx failure warning"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// sparse-ID migration planner (regression-lock for the gap-iteration bug)
// ─────────────────────────────────────────────────────────────────────────────

/// `MigrationPlanner::build` correctly identifies affected rules across a
/// sparse-ID gap via `collect_affected_rules`.
///
/// # Setup
///
/// - Smart account has `Count=2` active rules, IDs `[0, gap@1, 2]` (rule 1 was deleted).
/// - Both rules 0 and 2 contain one `External(dest_addr, key_data)` signer whose
///   verifier wasm hash is `OZ_VERIFIER_HASH` (served by the getLedgerEntries mock).
/// - `from_hash = OZ_VERIFIER_HASH` — both External signers match the migration source.
/// - `to_verifier_addr = dest_addr` with the same `OZ_VERIFIER_HASH` (allowlisted).
///
/// # Iteration invariant
///
/// `collect_affected_rules` delegates rule discovery to `list_active_context_rules`,
/// which scans `[0, max_scan_id)` and skips gaps. With `Count=2` and a gap at ID 1,
/// the scan returns summaries for IDs 0 and 2. `collect_affected_rules` then fetches
/// External signer data for BOTH and produces `affected_rules = [{rule_id: 0}, {rule_id: 2}]`.
///
/// # Mock sequence
///
/// `getLedgerEntries` → account entry (SOURCE_G) + dest-addr contract instance
///   (OZ_VERIFIER_HASH). This single response serves ALL getLedgerEntries calls:
///   - `fetch_observed_executable` (pre-flight 1, two-RPC consultation).
///   - `detect_contract_mutability` (pre-flight 3, two-RPC consultation).
///   - `fetch_account` inside `ContextRuleManager::simulate_read_only` (called
///     by `get_rules_count` + `get_rule` in `list_active_context_rules`).
///   - `fetch_observed_executable` for each External signer's verifier address.
///
/// `simulateTransaction` sequence:
///   1. `get_context_rules_count` → `ScVal::U32(2)`.
///   2. `get_rule(0)` → rule-0 ScVal (External signer, from `list_active_context_rules`).
///   3. `get_rule(1)` → error `"Error(Contract, #3000)"` (gap).
///   4. `get_rule(2)` → rule-2 ScVal (External signer, from `list_active_context_rules`).
///   5. `get_context_rule(0)` → rule-0 ScVal (from `fetch_external_signers_for_rule`).
///   6. `get_context_rule(2)` → rule-2 ScVal (from `fetch_external_signers_for_rule`).
///
/// # Assertions
///
/// - `plan.affected_rules.len() == 2` (not 1 as the pre-refactor iteration would produce).
/// - `plan.affected_rules[0].rule_id == 0`.
/// - `plan.affected_rules[1].rule_id == 2`.
/// - `plan.total_transaction_count() == 4` (1 External signer × 2 tx × 2 rules).
/// - `plan.rules_skipped_count == 1` (gap at ID 1 from list_active_context_rules).
///
/// # Implements
///
/// Active-rule enumeration: sparse-ID gap handling in `collect_affected_rules`.
#[tokio::test]
#[serial_test::serial]
async fn t9_sparse_id_migration_planner() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let server = MockServer::start().await;

    let smart_account = addr(0x01);
    let dest_addr = addr(0xCD); // destination verifier — OZ_VERIFIER_HASH in getLedgerEntries

    // Key data for the External signers — 32 bytes.
    let key_data = [0xABu8; 32];

    // Both rules carry signer_id = 10 (External signer on each rule).
    let signer_ids = [10u32];
    let rule_0_xdr = build_context_rule_external_signers_xdr(0, &signer_ids, &dest_addr, &key_data);
    let rule_2_xdr = build_context_rule_external_signers_xdr(2, &signer_ids, &dest_addr, &key_data);

    // getLedgerEntries → account entry (for fetch_account in simulate_read_only)
    // + contract instance for dest_addr with OZ_VERIFIER_HASH.
    let ledger_resp =
        build_ledger_entries_account_and_contract(SOURCE_G, &dest_addr, OZ_VERIFIER_HASH);

    // simulateTransaction sequence:
    // [count=2, rule_0, notfound@1, rule_2, get_ctx_rule_0, get_ctx_rule_2]
    let not_found_resp = serde_json::json!({
        "error": "Error(Contract, #3000)",
        "latestLedger": 1000
    });
    let sim_responses = vec![
        build_simulate_response(&u32_xdr(2)), // get_context_rules_count → 2
        build_simulate_response(&rule_0_xdr), // get_rule(0) → rule-0 summary
        not_found_resp,                       // get_rule(1) → ContextRuleNotFound (gap)
        build_simulate_response(&rule_2_xdr), // get_rule(2) → rule-2 summary
        build_simulate_response(&rule_0_xdr), // get_context_rule(0) → External signer data
        build_simulate_response(&rule_2_xdr), // get_context_rule(2) → External signer data
    ];

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(SorobanRpcDispatcher::new_multi_simulate(
            ledger_resp,
            sim_responses,
        ))
        .mount(&server)
        .await;

    let (manager, _tmp_dir) = manager_with_server(&server).await;
    let planner = MigrationPlanner::new(&manager).with_max_scan_id(50);

    let request_id = Uuid::new_v4().to_string();
    // from_hash = OZ_VERIFIER_HASH: the External signers' verifier maps to this hash.
    let from_hash = OZ_VERIFIER_HASH;

    let plan = planner
        .build(smart_account, from_hash, dest_addr, &request_id)
        .await
        .expect(
            "MigrationPlanner::build must succeed: \
             OZ hash is Provisional + Immutable + sparse-ID gap handled correctly",
        );

    // Core regression-lock: pre-refactor returned [{rule_id: 0}] only.
    // Post-refactor must return [{rule_id: 0}, {rule_id: 2}].
    assert_eq!(
        plan.affected_rules.len(),
        2,
        "affected_rules must contain both rules [0, 2]; \
         0..rule_count iteration would silently miss rule 2. \
         Got {} affected rules: {:?}",
        plan.affected_rules.len(),
        plan.affected_rules
            .iter()
            .map(|r| r.rule_id)
            .collect::<Vec<_>>()
    );

    assert_eq!(
        plan.affected_rules[0].rule_id, 0,
        "affected_rules[0].rule_id must be 0; got {}",
        plan.affected_rules[0].rule_id
    );
    assert_eq!(
        plan.affected_rules[1].rule_id, 2,
        "affected_rules[1].rule_id must be 2; got {}",
        plan.affected_rules[1].rule_id
    );

    // Each rule has 1 affected External signer → 2 tx each → 4 total.
    assert_eq!(
        plan.total_transaction_count(),
        4,
        "total_transaction_count must be 4 (2 rules × 1 signer × 2 tx); \
         got {}",
        plan.total_transaction_count()
    );

    // Gap at ID 1 → rules_skipped_count includes enumeration-phase skip.
    assert!(
        plan.rules_skipped_count >= 1,
        "rules_skipped_count must be >= 1 (gap at ID 1); got {}",
        plan.rules_skipped_count
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// a rule the wallet cannot read in full refuses the plan
// ─────────────────────────────────────────────────────────────────────────────

/// `MigrationPlanner::build` refuses the whole plan when one enumerated rule
/// holds a signer the wallet cannot decode, naming the rule, the signer's
/// index and id and the decoder's reason. The plan never reports success
/// while that rule's External signers still point at the source verifier.
///
/// # Mock sequence
///
/// `simulateTransaction`: `get_context_rules_count` returns `2`, then
/// `get_rule(0)` and `get_rule(1)` return the two rules. Rule 0 holds one
/// External signer (id `10`); rule 1 holds one External signer (id `20`) and
/// a signer with id `21` whose tag is unknown. The rule enumeration decodes
/// rule 1 with the shared context-rule decoder and refuses it, so no per-rule
/// read follows.
#[tokio::test]
#[serial_test::serial]
async fn a_rule_with_an_undecodable_signer_refuses_the_plan() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let server = MockServer::start().await;
    let smart_account = addr(0x01);
    let dest_addr = addr(0xCD);
    let key_data = [0xABu8; 32];

    let rule_0_xdr = build_context_rule_external_signers_xdr(0, &[10], &dest_addr, &key_data);
    let rule_1_xdr = append_signer_to_rule_xdr(
        &build_context_rule_external_signers_xdr(1, &[20], &dest_addr, &key_data),
        21,
        &unknown_tag_signer_scval(),
    );
    let ledger_resp =
        build_ledger_entries_account_and_contract(SOURCE_G, &dest_addr, OZ_VERIFIER_HASH);
    let sim_responses = vec![
        build_simulate_response(&u32_xdr(2)),
        build_simulate_response(&rule_0_xdr),
        build_simulate_response(&rule_1_xdr),
    ];
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(SorobanRpcDispatcher::new_multi_simulate(
            ledger_resp,
            sim_responses,
        ))
        .mount(&server)
        .await;

    let (manager, _tmp_dir) = manager_with_server(&server).await;
    let result = MigrationPlanner::new(&manager)
        .with_max_scan_id(10)
        .build(
            smart_account,
            OZ_VERIFIER_HASH,
            dest_addr,
            &Uuid::new_v4().to_string(),
        )
        .await;

    let err = match result {
        Err(err) => err,
        Ok(plan) => panic!(
            "the plan must be refused; got {} affected rules and rules_skipped_count {}",
            plan.affected_rules.len(),
            plan.rules_skipped_count
        ),
    };
    let SaError::VerifierMigrationFailed { phase, detail, .. } = &err else {
        panic!("expected VerifierMigrationFailed, got {err:?}");
    };
    assert_eq!(*phase, "plan_build");
    assert_eq!(
        detail,
        "rule-signer inventory failed: smart-account deployment failed at phase simulate: \
         parse ContextRule id=1: get_context_rule: signer at index 1 (id 21) is not a \
         recognised Signer: signer tag must be Delegated or External"
    );
    assert_eq!(err.wire_code(), "sa.verifier_migration_failed");
}

/// `MigrationPlanner::build` refuses the whole plan when one enumerated rule
/// holds an `External` signer whose `Vec` carries a fourth item, naming the
/// rule, the signer's index and id, and the surplus item count.
///
/// # Mock sequence
///
/// As in [`a_rule_with_an_undecodable_signer_refuses_the_plan`]: rule 0 holds
/// one External signer (id `10`); rule 1 holds one External signer (id `20`)
/// and a signer with id `21` that encodes `External` with four items.
#[tokio::test]
#[serial_test::serial]
async fn a_rule_with_a_surplus_item_signer_refuses_the_plan() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let server = MockServer::start().await;
    let smart_account = addr(0x01);
    let dest_addr = addr(0xCD);
    let key_data = [0xABu8; 32];

    let surplus_items: VecM<ScVal> = vec![
        ScVal::Symbol(ScSymbol::try_from("External").expect("tag fits in ScSymbol")),
        ScVal::Address(dest_addr.clone()),
        ScVal::Bytes(ScBytes(
            key_data.to_vec().try_into().expect("key data fits"),
        )),
        ScVal::U32(0),
    ]
    .try_into()
    .expect("signer Vec fits");
    let rule_0_xdr = build_context_rule_external_signers_xdr(0, &[10], &dest_addr, &key_data);
    let rule_1_xdr = append_signer_to_rule_xdr(
        &build_context_rule_external_signers_xdr(1, &[20], &dest_addr, &key_data),
        21,
        &ScVal::Vec(Some(ScVec(surplus_items))),
    );
    let ledger_resp =
        build_ledger_entries_account_and_contract(SOURCE_G, &dest_addr, OZ_VERIFIER_HASH);
    let sim_responses = vec![
        build_simulate_response(&u32_xdr(2)),
        build_simulate_response(&rule_0_xdr),
        build_simulate_response(&rule_1_xdr),
    ];
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(SorobanRpcDispatcher::new_multi_simulate(
            ledger_resp,
            sim_responses,
        ))
        .mount(&server)
        .await;

    let (manager, _tmp_dir) = manager_with_server(&server).await;
    let result = MigrationPlanner::new(&manager)
        .with_max_scan_id(10)
        .build(
            smart_account,
            OZ_VERIFIER_HASH,
            dest_addr,
            &Uuid::new_v4().to_string(),
        )
        .await;

    let err = match result {
        Err(err) => err,
        Ok(plan) => panic!(
            "the plan must be refused; got {} affected rules and rules_skipped_count {}",
            plan.affected_rules.len(),
            plan.rules_skipped_count
        ),
    };
    let SaError::VerifierMigrationFailed { phase, detail, .. } = &err else {
        panic!("expected VerifierMigrationFailed, got {err:?}");
    };
    assert_eq!(*phase, "plan_build");
    assert_eq!(
        detail,
        "rule-signer inventory failed: smart-account deployment failed at phase simulate: \
         parse ContextRule id=1: get_context_rule: signer at index 1 (id 21) is not a \
         recognised Signer: External signer expected 3 items, got 4"
    );
    assert_eq!(err.wire_code(), "sa.verifier_migration_failed");
}

/// `MigrationPlanner::build` refuses the whole plan when its own read of a
/// rule holds a signer the wallet cannot decode, naming the rule, the
/// signer's index and id, and the decoder's reason.
///
/// # Mock sequence
///
/// `simulateTransaction`: `get_context_rules_count` returns `2`. Then
/// `get_rule(0)` and `get_rule(1)` return the two rules, and
/// `get_context_rule(0)` and `get_context_rule(1)` return them again. Rule 0
/// holds one External signer (id `10`) at both reads. The enumeration reads
/// rule 1 with one External signer (id `20`); the planner's read of rule 1
/// also holds a signer with id `21` whose tag is unknown, so the rule changed
/// between the two reads.
#[tokio::test]
#[serial_test::serial]
async fn a_rule_that_gains_an_undecodable_signer_after_the_listing_refuses_the_plan() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let server = MockServer::start().await;
    let smart_account = addr(0x01);
    let dest_addr = addr(0xCD);
    let key_data = [0xABu8; 32];

    let rule_0_xdr = build_context_rule_external_signers_xdr(0, &[10], &dest_addr, &key_data);
    let listed_rule_1_xdr =
        build_context_rule_external_signers_xdr(1, &[20], &dest_addr, &key_data);
    let read_rule_1_xdr =
        append_signer_to_rule_xdr(&listed_rule_1_xdr, 21, &unknown_tag_signer_scval());
    let ledger_resp =
        build_ledger_entries_account_and_contract(SOURCE_G, &dest_addr, OZ_VERIFIER_HASH);
    let sim_responses = vec![
        build_simulate_response(&u32_xdr(2)),
        build_simulate_response(&rule_0_xdr),
        build_simulate_response(&listed_rule_1_xdr),
        build_simulate_response(&rule_0_xdr),
        build_simulate_response(&read_rule_1_xdr),
    ];
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(SorobanRpcDispatcher::new_multi_simulate(
            ledger_resp,
            sim_responses,
        ))
        .mount(&server)
        .await;

    let (manager, _tmp_dir) = manager_with_server(&server).await;
    let result = MigrationPlanner::new(&manager)
        .with_max_scan_id(10)
        .build(
            smart_account,
            OZ_VERIFIER_HASH,
            dest_addr,
            &Uuid::new_v4().to_string(),
        )
        .await;

    let err = match result {
        Err(err) => err,
        Ok(plan) => panic!(
            "the plan must be refused; got {} affected rules and rules_skipped_count {}",
            plan.affected_rules.len(),
            plan.rules_skipped_count
        ),
    };
    let SaError::VerifierMigrationFailed { phase, detail, .. } = &err else {
        panic!("expected VerifierMigrationFailed, got {err:?}");
    };
    assert_eq!(*phase, "plan_build");
    assert_eq!(
        detail,
        "get_context_rule(1): signer at index 1 (id 21) is not a recognised Signer: \
         signer tag must be Delegated or External"
    );
    assert_eq!(err.wire_code(), "sa.verifier_migration_failed");
}

/// `MigrationPlanner::build` refuses the plan when a rule the enumeration
/// listed is gone at the planner's own read, and neither the error nor the
/// logs hold the rule's id.
///
/// # Mock sequence
///
/// `simulateTransaction`: `get_context_rules_count` returns `2`. The
/// enumeration reads rule 0 (no signers), gaps at ids 1 to 188, and rule
/// 189. The planner's read of rule 0 returns it again; its read of rule 189
/// answers `Error(Contract, #3000)` (`ContextRuleNotFound`) with a diagnostic
/// event log whose `fn_call` data renders the id. Rule 0 keeps the gap count
/// apart from the id.
#[test]
#[serial_test::serial]
fn a_rule_deleted_between_the_listing_and_the_read_refuses_without_its_id() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    use stellar_agent_test_support::rejected_value::{assert_no_marker, assert_no_marker_in_text};

    const RULE_ID: u32 = 189;
    let smart_account = addr(0x01);
    let dest_addr = addr(0xCD);
    let key_data = [0xABu8; 32];
    let smart_account_strkey = scaddress_strkey(&smart_account);

    let rule_0_xdr = build_context_rule_external_signers_xdr(0, &[], &dest_addr, &key_data);
    let listed_rule_xdr =
        build_context_rule_external_signers_xdr(RULE_ID, &[10], &dest_addr, &key_data);
    let gap = serde_json::json!({
        "error": "Error(Contract, #3000)",
        "latestLedger": 1000
    });
    // The host's rendering of a contract panic: the error, then the
    // diagnostic event log, newest first, whose `fn_call` event carries the
    // invocation's arguments.
    let deleted = serde_json::json!({
        "error": format!(
            "HostError: Error(Contract, #3000)\n\nEvent log (newest first):\n   \
             0: [Diagnostic Event] contract:{smart_account_strkey}, topics:[error, \
             Error(Contract, #3000)], data:\"escalating Ok(ScErrorType::Contract) \
             frame-exit to Err\"\n   \
             1: [Diagnostic Event] topics:[fn_call, {smart_account_strkey}, \
             get_context_rule], data:{RULE_ID}\n"
        ),
        "latestLedger": 1000
    });
    let marker = RULE_ID.to_string();
    assert!(
        deleted["error"].as_str().unwrap().contains(&marker),
        "the mock renders the rule id"
    );
    let mut sim_responses = vec![
        build_simulate_response(&u32_xdr(2)),
        build_simulate_response(&rule_0_xdr),
    ];
    sim_responses.extend((1..RULE_ID).map(|_| gap.clone()));
    sim_responses.extend([
        build_simulate_response(&listed_rule_xdr),
        build_simulate_response(&rule_0_xdr),
        deleted,
    ]);
    let ledger_resp =
        build_ledger_entries_account_and_contract(SOURCE_G, &dest_addr, OZ_VERIFIER_HASH);

    let ((result, server_address), logs) = wallet_traced(async {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(SorobanRpcDispatcher::new_multi_simulate(
                ledger_resp,
                sim_responses,
            ))
            .mount(&server)
            .await;
        let (manager, _tmp_dir) = manager_with_server(&server).await;
        let result = MigrationPlanner::new(&manager)
            .with_max_scan_id(RULE_ID + 1)
            .build(
                smart_account,
                OZ_VERIFIER_HASH,
                dest_addr,
                "req-deleted-between-reads",
            )
            .await;
        (result, *server.address())
    });
    // The HTTP client's events name the mock server by its ephemeral port,
    // whose digits can hold the marker. The two forms they print, the socket
    // address and `Port(<n>)`, are replaced by fixed placeholders. Every
    // other number in the capture is fixed by this test's mock sequence.
    let logs = logs
        .replace(&server_address.to_string(), "<mock-server>")
        .replace(
            &format!("Port({})", server_address.port()),
            "Port(<mock-port>)",
        );
    assert!(
        logs.contains("connecting to <mock-server>") && logs.contains("Port(<mock-port>)"),
        "the capture holds the HTTP client's events: {logs}"
    );

    let err = match result {
        Err(err) => err,
        Ok(plan) => panic!(
            "the plan must be refused; got {} affected rules and rules_skipped_count {}",
            plan.affected_rules.len(),
            plan.rules_skipped_count
        ),
    };
    let SaError::VerifierMigrationFailed { phase, detail, .. } = &err else {
        panic!("expected VerifierMigrationFailed, got {err:?}");
    };
    assert_eq!(*phase, "plan_build");
    assert_eq!(
        detail,
        "get_context_rule simulation failed: smart-account deployment failed at phase \
         simulate: get_context_rule: rule_id must identify an existing on-chain rule \
         [OZ:ContextRuleNotFound]"
    );
    assert_eq!(err.wire_code(), "sa.verifier_migration_failed");
    assert!(
        logs.contains("MigrationPlanner: list_active_context_rules returned 2 active rules"),
        "{logs}"
    );
    assert_no_marker(&err, &marker);
    assert_no_marker_in_text(&serde_json::to_string(&err).unwrap(), &marker);
    assert_no_marker_in_text(&logs, &marker);
}

// ─────────────────────────────────────────────────────────────────────────────
// external-reference destinations and sources
// ─────────────────────────────────────────────────────────────────────────────

/// Executable owner of the external-reference fixtures (the all-zero ed25519
/// account).
const EXTERNAL_REF_OWNER: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

/// Returns `response` (a `getLedgerEntries` result) with an
/// external-reference instance for `contract` naming `EXTERNAL_REF_OWNER` /
/// `tag` appended, and the owner's tag entry holding `resolved` when given.
fn with_external_ref(
    mut response: serde_json::Value,
    contract: &ScAddress,
    tag: &[u8],
    resolved: Option<[u8; 32]>,
) -> serde_json::Value {
    use stellar_agent_test_support::xdr_fixtures;

    let contract_strkey =
        stellar_agent_core::sc_address::scaddress_to_strkey(contract).expect("contract strkey");
    let entries = response["entries"]
        .as_array_mut()
        .expect("ledger response has entries");
    entries.push(xdr_fixtures::ledger_entry_from_response_json(
        &xdr_fixtures::external_ref_instance_ledger_entries_json(
            &contract_strkey,
            EXTERNAL_REF_OWNER,
            tag,
        ),
    ));
    if let Some(hash) = resolved {
        entries.push(xdr_fixtures::ledger_entry_from_response_json(
            &xdr_fixtures::executable_tag_ledger_entries_json(EXTERNAL_REF_OWNER, tag, hash),
        ));
    }
    response
}

/// A destination whose executable is an external reference resolving to an
/// allowlisted hash passes identification and fails the mutability preflight
/// with a detail stating the check.
#[test]
#[serial_test::serial]
fn external_ref_destination_fails_preflight_destination_mutable() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let dest_addr = addr(0xA1);
    let dest_strkey = scaddress_strkey(&dest_addr);
    let (err, logs) = traced(async {
        let server = MockServer::start().await;
        // The account entry comes from the helper; the destination instance is
        // the external reference appended below.
        let ledger_resp = with_external_ref(
            build_ledger_entries_account_and_contract(SOURCE_G, &addr(0xA2), OZ_VERIFIER_HASH),
            &dest_addr,
            b"dest-v1",
            Some(OZ_VERIFIER_HASH),
        );
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(SorobanRpcDispatcher::new(
                ledger_resp,
                build_simulate_response(&u32_xdr(0)),
            ))
            .mount(&server)
            .await;

        let (manager, _tmp_dir) = manager_with_server(&server).await;
        MigrationPlanner::new(&manager)
            .build(
                addr(0x01),
                [0xABu8; 32],
                dest_addr,
                &Uuid::new_v4().to_string(),
            )
            .await
            .expect_err("an external-reference destination must be refused")
    });

    assert_eq!(err.wire_code(), "sa.verifier_migration_failed");
    let msg = err.to_string();
    assert!(msg.contains("preflight_destination_mutable"), "{msg}");
    assert!(
        msg.ends_with(
            ": to_verifier must identify an immutable verifier contract; deploy or select an \
             immutable verifier."
        ),
        "{msg}"
    );
    assert_destination_absent(&err, &logs, &dest_strkey);
}

/// A destination with no contract instance is refused at the
/// destination-unknown phase with the check, and the error holds the
/// destination in no form.
#[test]
#[serial_test::serial]
fn destination_without_wasm_code_reports_the_check() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let dest_addr = addr(0xA5);
    let dest_strkey = scaddress_strkey(&dest_addr);
    let (err, logs) = traced(async {
        let server = MockServer::start().await;
        let ledger_resp =
            build_ledger_entries_account_and_contract(SOURCE_G, &addr(0xA6), OZ_VERIFIER_HASH);
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(SorobanRpcDispatcher::new(
                ledger_resp,
                build_simulate_response(&u32_xdr(0)),
            ))
            .mount(&server)
            .await;

        let (manager, _tmp_dir) = manager_with_server(&server).await;
        MigrationPlanner::new(&manager)
            .build(
                addr(0x01),
                [0xABu8; 32],
                dest_addr,
                &Uuid::new_v4().to_string(),
            )
            .await
            .expect_err("a destination without Wasm code must be refused")
    });

    assert_eq!(err.wire_code(), "sa.verifier_migration_failed");
    let msg = err.to_string();
    assert!(msg.contains("preflight_destination_unknown"), "{msg}");
    assert!(
        msg.ends_with(
            ": to_verifier must identify a deployed verifier contract with Wasm code; deploy an \
             allowlisted immutable verifier."
        ),
        "{msg}"
    );
    assert_destination_absent(&err, &logs, &dest_strkey);
}

/// A destination whose external reference has no live tag entry is refused
/// with `sa.contract_instance_unsupported`, reason `ExternalRefUnresolved`,
/// before the no-deployed-Wasm check.
#[tokio::test]
#[serial_test::serial]
async fn unresolved_external_ref_destination_is_refused_as_unsupported() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let server = MockServer::start().await;
    let dest_addr = addr(0xA3);
    let ledger_resp = with_external_ref(
        build_ledger_entries_account_and_contract(SOURCE_G, &addr(0xA4), OZ_VERIFIER_HASH),
        &dest_addr,
        b"dest-v1",
        None,
    );
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(SorobanRpcDispatcher::new(
            ledger_resp,
            build_simulate_response(&u32_xdr(0)),
        ))
        .mount(&server)
        .await;

    let (manager, _tmp_dir) = manager_with_server(&server).await;
    let err = MigrationPlanner::new(&manager)
        .build(
            addr(0x01),
            [0xABu8; 32],
            dest_addr,
            &Uuid::new_v4().to_string(),
        )
        .await
        .expect_err("an unresolved destination must be refused");

    assert_eq!(err.wire_code(), "sa.contract_instance_unsupported");
    assert!(
        matches!(
            err,
            SaError::ContractInstanceUnsupported {
                rule_id: None,
                reason: stellar_agent_smart_account::AdminOrOwnerKey::ExternalRefUnresolved,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(
        !err.to_string()
            .contains("deployed verifier contract with Wasm code"),
        "{err}"
    );
}

/// The source scan plans a signer whose verifier is an external reference
/// resolving to `from_hash`.
#[tokio::test]
#[serial_test::serial]
async fn source_scan_plans_signer_whose_verifier_reference_resolves_to_from_hash() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let server = MockServer::start().await;
    let smart_account = addr(0x01);
    let dest_addr = addr(0xCD);
    let source_verifier = addr(0xA5);
    let from_hash = [0x77u8; 32];
    let key_data = [0xABu8; 32];

    let rule_0_xdr = build_context_rule_external_signers_xdr(0, &[10], &source_verifier, &key_data);
    let ledger_resp = with_external_ref(
        build_ledger_entries_account_and_contract(SOURCE_G, &dest_addr, OZ_VERIFIER_HASH),
        &source_verifier,
        b"source-v1",
        Some(from_hash),
    );
    let sim_responses = vec![
        build_simulate_response(&u32_xdr(1)), // get_context_rules_count → 1
        build_simulate_response(&rule_0_xdr), // get_rule(0)
        build_simulate_response(&rule_0_xdr), // get_context_rule(0)
    ];
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(SorobanRpcDispatcher::new_multi_simulate(
            ledger_resp,
            sim_responses,
        ))
        .mount(&server)
        .await;

    let (manager, _tmp_dir) = manager_with_server(&server).await;
    let plan = MigrationPlanner::new(&manager)
        .with_max_scan_id(10)
        .build(
            smart_account,
            from_hash,
            dest_addr,
            &Uuid::new_v4().to_string(),
        )
        .await
        .expect("planner builds a plan for a reference-backed source verifier");

    assert_eq!(plan.to_hash, OZ_VERIFIER_HASH);
    assert_eq!(plan.affected_rules.len(), 1, "rule 0 is affected");
    assert_eq!(plan.affected_rules[0].rule_id, 0);
    assert_eq!(
        plan.affected_rules[0].signer_steps.len(),
        1,
        "the reference-backed signer is planned"
    );
    assert_eq!(plan.total_transaction_count(), 2);
}

/// Serves the entries of `before` a `getLedgerEntries` request names until
/// `switch_after` requests have asked for `instance_key`, then those of
/// `after`, so the destination's identification (one instance request per
/// endpoint) and its mutability probe (one more per endpoint) observe
/// different executables. `simulateTransaction` is answered with `simulate`.
struct SwitchingLedgerDispatcher {
    before: serde_json::Value,
    after: serde_json::Value,
    simulate: serde_json::Value,
    instance_key: String,
    switch_after: usize,
    instance_requests: std::sync::atomic::AtomicUsize,
}

impl wiremock::Respond for SwitchingLedgerDispatcher {
    fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
        use std::sync::atomic::Ordering;

        let body: serde_json::Value =
            serde_json::from_slice(&request.body).unwrap_or(serde_json::json!({}));
        let result = match body["method"].as_str() {
            Some("getLedgerEntries") => {
                let asks_for_instance = body["params"]["keys"].as_array().is_some_and(|keys| {
                    keys.iter().any(|k| k.as_str() == Some(&self.instance_key))
                });
                let served_before = if asks_for_instance {
                    self.instance_requests.fetch_add(1, Ordering::SeqCst) < self.switch_after
                } else {
                    self.instance_requests.load(Ordering::SeqCst) <= self.switch_after
                };
                let response = if served_before {
                    &self.before
                } else {
                    &self.after
                };
                entries_for_requested_keys(response, &body)
            }
            Some("simulateTransaction") => self.simulate.clone(),
            _ => serde_json::json!({}),
        };
        wiremock::ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": body.get("id").cloned().unwrap_or(serde_json::json!(1)),
                "result": result
            }))
            .insert_header("content-type", "application/json")
    }
}

/// A destination identified as an allowlisted resolved external reference
/// that the mutability probe then observes as immutable Wasm is refused with
/// `ContractInstanceUnsupported { reason: ExecutableChanged }` and no plan.
#[tokio::test]
#[serial_test::serial]
async fn destination_changing_executable_between_identification_and_probe_is_refused() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let server = MockServer::start().await;
    let dest_addr = addr(0xA6);
    // Identification: the destination is a reference resolving to the
    // allowlisted OZ hash. The helper's own contract entry is for another
    // address and is ignored.
    let before = with_external_ref(
        build_ledger_entries_account_and_contract(SOURCE_G, &addr(0xA7), OZ_VERIFIER_HASH),
        &dest_addr,
        b"dest-v1",
        Some(OZ_VERIFIER_HASH),
    );
    // Probe: the destination is now an immutable Wasm instance with the same
    // hash (no instance storage).
    let after = build_ledger_entries_account_and_contract(SOURCE_G, &dest_addr, OZ_VERIFIER_HASH);
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(SwitchingLedgerDispatcher {
            before,
            after,
            simulate: build_simulate_response(&u32_xdr(0)),
            instance_key: contract_instance_key_xdr(&dest_addr),
            switch_after: 2,
            instance_requests: std::sync::atomic::AtomicUsize::new(0),
        })
        .mount(&server)
        .await;

    let (manager, _tmp_dir) = manager_with_server(&server).await;
    let result = MigrationPlanner::new(&manager)
        .build(
            addr(0x01),
            [0xABu8; 32],
            dest_addr,
            &Uuid::new_v4().to_string(),
        )
        .await;

    let err = result.expect_err("a destination that changed executable must not produce a plan");
    assert_eq!(
        err.wire_code(),
        "sa.contract_instance_unsupported",
        "{err:?}"
    );
    assert!(
        matches!(
            err,
            SaError::ContractInstanceUnsupported {
                rule_id: None,
                reason: stellar_agent_smart_account::AdminOrOwnerKey::ExecutableChanged,
                ..
            }
        ),
        "{err:?}"
    );
}
