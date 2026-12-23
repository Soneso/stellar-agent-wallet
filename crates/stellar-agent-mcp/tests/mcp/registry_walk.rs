//! Registry walk test — inventory registry ↔ rmcp ToolRouter parity.
//!
//! Acceptance criteria:
//!
//! (a) Every rmcp router entry has a matching `McpToolRegistration` record in the
//!     inventory registry.
//! (b) Every `McpToolRegistration` record's `name` appears in the rmcp router.
//! (c) For `stellar_balances` specifically: `destructive_hint == false`,
//!     `read_only_hint == true`, and the values match the rmcp `tools/list`
//!     response.
//! (d) For `stellar_friendbot`: `destructive_hint == true`,
//!     `read_only_hint == false`, `chain_id_required == true`.
//!
//! # Design
//!
//! `WalletServer::new` builds its tool registry from
//! `inventory::iter::<McpToolRegistration>()`.  This test independently iterates
//! the same inventory registry and cross-checks it against the rmcp router
//! exposed by `WalletServer::router_tool_names()`, verifying:
//!
//! - No orphaned registry records (registration without router entry).
//! - No orphaned router entries (router entry without registration record).
//! - Annotation values are correct for both registered tools.
//!
//! The test fails the build if the pairing breaks — preventing silent drift
//! between `#[mcp_tool_item]` annotations and `#[tool]` annotations on the same fn.
//!
//! With at least two registered tools (`stellar_balances` + `stellar_friendbot`),
//! `every_router_tool_has_registry_record` and `every_registry_record_appears_in_router`
//! are not vacuously true.  Trybuild compile-fail negative tests provide additional
//! coverage of malformed registrations.
//!
//! # Fail-closed duplicate-registration test
//!
//! `duplicate_registration_fails_closed` synthesises two `McpToolRegistration`
//! values with the same `name` and asserts that `build_tool_registry` returns
//! `Err(BuildRegistryError::DuplicateRegistration)`.  The `inventory` iterator
//! cannot be seeded with synthetic records (it is populated at link time), so
//! this test calls the same duplicate-check helper that production uses.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics acceptable in integration tests"
)]

use std::collections::HashSet;

use stellar_agent_core::{
    policy::{BuildRegistryError, McpToolRegistration},
    profile::schema::Profile,
};
use stellar_agent_mcp::server::{WalletServer, check_duplicate_registrations};
use stellar_agent_test_support::source_order::{
    assert_called_between, assert_calls_in_order, assert_not_called, production_half,
};

/// Pins integration order within shared compositions and CLI fee selection;
/// donor checks establish single ownership and adapter absence.
#[test]
fn balance_fee_clients_follow_validation() {
    assert_calls_in_order(
        "network account",
        include_str!("../../../stellar-agent-network/src/account.rs"),
        "pub async fn read_balances<",
        &[
            "validate_balance_read(",
            "Vec::with_capacity(",
            "prepare_balance_assets(",
            "build_read_client(",
            "fetch_account(",
        ],
    );
    assert_calls_in_order(
        "CLI fees",
        include_str!("../../../stellar-agent-cli/src/commands/fees/stats.rs"),
        "pub(super) async fn run(",
        &["resolve_rpc_url(", "read_fee_statistics("],
    );
    assert_calls_in_order(
        "network fees",
        include_str!("../../../stellar-agent-network/src/fees.rs"),
        "pub async fn read_fee_statistics(",
        &["build_read_client(", "fetch_fee_stats("],
    );
    assert_calls_in_order(
        "network read client",
        include_str!("../../../stellar-agent-network/src/rpc_endpoint.rs"),
        "pub(crate) fn build_read_client(",
        &[
            "validate_profile_rpc_url(",
            "selected.rpc_url =",
            "selected.primary_client(",
        ],
    );
}

#[test]
fn balance_fee_shared_reads_follow_dispatch() {
    assert_calls_in_order(
        "MCP balances",
        include_str!("../../src/tools/balances.rs"),
        "async fn stellar_balances(",
        &["dispatch_gate(", "read_balances("],
    );
    assert_calls_in_order(
        "MCP fees",
        include_str!("../../src/tools/fee_stats.rs"),
        "async fn stellar_fee_stats(",
        &[
            "dispatch_gate(",
            "self.security_profile()",
            "read_fee_statistics(",
        ],
    );
    assert_calls_in_order(
        "balance delegate",
        include_str!("../../src/tools/balances.rs"),
        "pub(super) async fn invoke_stellar_balances(",
        &["self.stellar_balances("],
    );
    assert_calls_in_order(
        "toolset route",
        include_str!("../../src/tools/toolsets.rs"),
        "async fn route_to_matrix_tool(",
        &["StellarBalancesArgs", "invoke_stellar_balances("],
    );
    for name in ["stellar_balances", "stellar_fee_stats"] {
        let registration = find_registration(name).unwrap();
        assert!(registration.read_only_hint);
        assert_eq!(
            registration.value_kind,
            stellar_agent_core::policy::ToolValueKind::ReadOnly
        );
    }
}

#[test]
fn balances_use_one_read_composition() {
    assert_calls_in_order(
        "CLI balances",
        include_str!("../../../stellar-agent-cli/src/commands/balances.rs"),
        "pub(crate) async fn run(",
        &[
            "read_balances(",
            "ReadEndpoint::Standalone(",
            "Asset::parse(",
        ],
    );
    assert_calls_in_order(
        "MCP balances",
        include_str!("../../src/tools/balances.rs"),
        "async fn stellar_balances(",
        &[
            "read_balances(",
            "ReadEndpoint::Context(",
            "Asset::from_code_and_issuer(",
        ],
    );
    assert_calls_in_order(
        "balance delegate",
        include_str!("../../src/tools/balances.rs"),
        "pub(super) async fn invoke_stellar_balances(",
        &["self.stellar_balances("],
    );
    assert_calls_in_order(
        "balance test helper",
        include_str!("../../src/tools/balances.rs"),
        "pub async fn call_stellar_balances(",
        &["self.stellar_balances("],
    );
    assert_calls_in_order(
        "toolset route",
        include_str!("../../src/tools/toolsets.rs"),
        "async fn route_to_matrix_tool(",
        &["StellarBalancesArgs", "invoke_stellar_balances("],
    );
}

#[test]
fn fees_use_one_read_composition() {
    assert_calls_in_order(
        "CLI fees",
        include_str!("../../../stellar-agent-cli/src/commands/fees/stats.rs"),
        "pub(super) async fn run(",
        &["resolve_rpc_url(", "read_fee_statistics("],
    );
    assert_calls_in_order(
        "MCP fees",
        include_str!("../../src/tools/fee_stats.rs"),
        "async fn stellar_fee_stats(",
        &["ReadEndpoint::ProfileFee", "read_fee_statistics("],
    );
    assert_calls_in_order(
        "fee test helper",
        include_str!("../../src/tools/fee_stats.rs"),
        "pub async fn call_stellar_fee_stats(",
        &["self.stellar_fee_stats("],
    );
    assert_calls_in_order(
        "network fees",
        include_str!("../../../stellar-agent-network/src/fees.rs"),
        "pub async fn read_fee_statistics(",
        &["build_read_client(", "fetch_fee_stats("],
    );
}

#[test]
fn balance_fee_composition_keeps_output_boundaries() {
    assert_calls_in_order(
        "CLI balances",
        include_str!("../../../stellar-agent-cli/src/commands/balances.rs"),
        "pub(crate) async fn run(",
        &[
            "read_balances(",
            "print_success(",
            "BalanceReadCompositionError::Validation(",
            "print_error(",
            "BalanceReadCompositionError::Asset(",
            "BalanceReadCompositionError::Client(",
            "into_wallet_error(\"--rpc-url\")",
            "BalanceReadCompositionError::Fetch(",
        ],
    );
    assert_calls_in_order(
        "CLI fees",
        include_str!("../../../stellar-agent-cli/src/commands/fees/stats.rs"),
        "pub(super) async fn run(",
        &[
            "resolve_rpc_url(",
            "print_error(",
            "read_fee_statistics(",
            "print_success(",
            "FeeReadCompositionError::Client(",
            "into_wallet_error(\"--rpc-url\")",
            "FeeReadCompositionError::Fetch(",
        ],
    );
    assert_calls_in_order(
        "CLI fees print_success",
        include_str!("../../../stellar-agent-cli/src/commands/fees/stats.rs"),
        "fn print_success(",
        &["print_success_table_to(", "render_json("],
    );
    assert_calls_in_order(
        "CLI fees print_success_table_to",
        include_str!("../../../stellar-agent-cli/src/commands/fees/stats.rs"),
        "fn print_success_table_to(",
        &[
            "exit_code_after_output(",
            "render_fee_stats_table(",
            "out.flush()",
        ],
    );
    assert_calls_in_order(
        "CLI fees print_error",
        include_str!("../../../stellar-agent-cli/src/commands/fees/stats.rs"),
        "fn print_error(",
        &["print_error_table_to(", "render_json("],
    );
    assert_calls_in_order(
        "CLI fees print_error_table_to",
        include_str!("../../../stellar-agent-cli/src/commands/fees/stats.rs"),
        "fn print_error_table_to(",
        &["exit_code_after_output(", "print_error_table("],
    );
    assert_calls_in_order(
        "CLI fees print_error_table",
        include_str!("../../../stellar-agent-cli/src/commands/fees/stats.rs"),
        "fn print_error_table(",
        &["write_table_error("],
    );
    assert_calls_in_order(
        "CLI write_table_error",
        include_str!("../../../stellar-agent-cli/src/common/render.rs"),
        "fn write_table_error(",
        &["write_table_error_line(", "sanitize_for_table("],
    );
    assert_calls_in_order(
        "CLI write_table_error_line",
        include_str!("../../../stellar-agent-cli/src/common/render.rs"),
        "fn write_table_error_line(",
        &["writeln!(", "out.flush()"],
    );
    assert_calls_in_order(
        "MCP balances",
        include_str!("../../src/tools/balances.rs"),
        "async fn stellar_balances(",
        &[
            "read_balances(",
            "Envelope::ok(",
            "BalanceReadCompositionError::Validation(",
            "validate_g_strkey(",
            "rmcp::ErrorData::invalid_params(",
            "BalanceReadCompositionError::Asset(",
            "asset_refusal_text(",
            "BalanceReadCompositionError::Client(",
            "rpc_client_failure(",
            "BalanceReadCompositionError::Fetch(",
            "redacted_wallet_error_envelope(",
        ],
    );
    assert_calls_in_order(
        "MCP fees",
        include_str!("../../src/tools/fee_stats.rs"),
        "async fn stellar_fee_stats(",
        &[
            "read_fee_statistics(",
            "Envelope::ok(",
            "FeeReadCompositionError::Client(ReadClientError::InvalidInput(",
            "rmcp::ErrorData::invalid_params(",
            "FeeReadCompositionError::Client(ReadClientError::Construction(",
            "rpc_client_failure(",
            "FeeReadCompositionError::Fetch(",
            "ledger_err_result(",
        ],
    );
}

#[test]
fn balance_fee_composition_has_no_surface_donors() {
    assert_not_called(
        "CLI balances",
        include_str!("../../../stellar-agent-cli/src/commands/balances.rs"),
        "pub(crate) async fn run(",
        &[
            "validate_balance_read(",
            "prepare_balance_assets(",
            "build_read_client(",
            "fetch_account(",
        ],
    );
    assert_not_called(
        "MCP balances",
        include_str!("../../src/tools/balances.rs"),
        "async fn stellar_balances(",
        &[
            "validate_balance_read(",
            "prepare_balance_assets(",
            "build_read_client(",
            "fetch_account(",
        ],
    );
    assert_not_called(
        "CLI fees",
        include_str!("../../../stellar-agent-cli/src/commands/fees/stats.rs"),
        "pub(super) async fn run(",
        &["build_read_client(", "fetch_fee_stats("],
    );
    assert_not_called(
        "MCP fees",
        include_str!("../../src/tools/fee_stats.rs"),
        "async fn stellar_fee_stats(",
        &[
            "fee_stats_client(",
            "build_read_client(",
            "fetch_fee_stats(",
        ],
    );
    let mcp_fee_prod = production_half(include_str!("../../src/tools/fee_stats.rs"));
    assert!(
        !mcp_fee_prod.contains("fn fee_stats_client"),
        "MCP fees production code must remove fee_stats_client"
    );
    assert!(
        !mcp_fee_prod.contains("FeeStatsClientError"),
        "MCP fees production code must remove FeeStatsClientError"
    );
    assert_calls_in_order(
        "CLI balances",
        include_str!("../../../stellar-agent-cli/src/commands/balances.rs"),
        "pub(crate) async fn run(",
        &["read_balances("],
    );
    assert_calls_in_order(
        "MCP balances",
        include_str!("../../src/tools/balances.rs"),
        "async fn stellar_balances(",
        &["read_balances("],
    );
    assert_calls_in_order(
        "CLI fees",
        include_str!("../../../stellar-agent-cli/src/commands/fees/stats.rs"),
        "pub(super) async fn run(",
        &["read_fee_statistics("],
    );
    assert_calls_in_order(
        "MCP fees",
        include_str!("../../src/tools/fee_stats.rs"),
        "async fn stellar_fee_stats(",
        &["read_fee_statistics("],
    );
    assert_calls_in_order(
        "network account",
        include_str!("../../../stellar-agent-network/src/account.rs"),
        "pub async fn read_balances<",
        &[
            "validate_balance_read(",
            "prepare_balance_assets(",
            "build_read_client(",
            "fetch_account(",
        ],
    );
    assert_calls_in_order(
        "network fees",
        include_str!("../../../stellar-agent-network/src/fees.rs"),
        "pub async fn read_fee_statistics(",
        &["build_read_client(", "fetch_fee_stats("],
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: iterate all registered McpToolRegistration records
// ─────────────────────────────────────────────────────────────────────────────

fn collect_registry_names() -> HashSet<&'static str> {
    inventory::iter::<McpToolRegistration>()
        .map(|reg| reg.name)
        .collect()
}

fn find_registration(name: &str) -> Option<&'static McpToolRegistration> {
    inventory::iter::<McpToolRegistration>().find(|reg| reg.name == name)
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: get rmcp router tool names
// ─────────────────────────────────────────────────────────────────────────────

/// Returns the set of tool names in the rmcp `ToolRouter` for `WalletServer`.
///
/// Uses `WalletServer::router_tool_names()` which builds the same merged route
/// inventory that is cached in `WalletServer::tool_router` for runtime dispatch.
fn collect_router_names() -> HashSet<String> {
    WalletServer::router_tool_names().into_iter().collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// (a) Every router entry has a matching registry record
// ─────────────────────────────────────────────────────────────────────────────

/// Acceptance (a): every rmcp router entry must have a matching
/// `McpToolRegistration` in the inventory registry.
///
/// Failure means a fn has `#[tool]` but is missing `#[mcp_tool_item]`.
#[test]
fn every_router_tool_has_registry_record() {
    let registry = collect_registry_names();
    let router_names = collect_router_names();

    for tool_name in &router_names {
        assert!(
            registry.contains(tool_name.as_str()),
            "Router tool '{}' has no matching McpToolRegistration in inventory registry. \
             Add #[mcp_tool_item(name = \"{}\", ...)] alongside #[tool(name = \"{}\", ...)].",
            tool_name,
            tool_name,
            tool_name,
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// (b) Every registry record appears in the router
// ─────────────────────────────────────────────────────────────────────────────

/// Acceptance (b): every `McpToolRegistration` record's `name`
/// must appear in the rmcp ToolRouter.
///
/// Failure means a fn has `#[mcp_tool_item]` but is missing `#[tool]` (or the
/// names are mismatched between the two attributes).
#[test]
fn every_registry_record_appears_in_router() {
    let registry = collect_registry_names();
    let router_names = collect_router_names();
    let router_name_strs: HashSet<&str> = router_names.iter().map(|s| s.as_str()).collect();

    for reg_name in &registry {
        assert!(
            router_name_strs.contains(reg_name),
            "McpToolRegistration for '{}' has no matching router entry. \
             Check that #[mcp_tool_item(name = \"{}\")] and #[tool(name = \"{}\")] \
             are both present on the same fn and that the names match.",
            reg_name,
            reg_name,
            reg_name,
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Registered tool annotation contract
// ─────────────────────────────────────────────────────────────────────────────

/// Every covered tool is registered in inventory with its expected
/// `destructive_hint`, `read_only_hint`, and `chain_id_required` annotations.
#[test]
fn registered_tool_annotations_match_contract() {
    const CASES: [(&str, bool, bool, bool); 32] = [
        ("stellar_balances", false, true, true),
        ("stellar_friendbot", true, false, true),
        ("stellar_create_account", false, false, true),
        ("stellar_create_account_commit", true, false, true),
        ("stellar_pay", false, false, true),
        ("stellar_pay_commit", true, false, true),
        ("stellar_sep43_get_address", false, true, true),
        ("stellar_sep43_get_network", false, true, true),
        ("stellar_sep43_sign_transaction", false, false, true),
        ("stellar_sep43_sign_auth_entry", false, false, true),
        ("stellar_sep43_sign_message", false, false, true),
        ("stellar_x402_create_payment", false, false, true),
        ("stellar_x402_parse_receipt", false, true, false),
        ("stellar_sep48_preview_invocation", false, true, true),
        ("stellar_sep47_discover", false, true, true),
        ("stellar_sep53_sign_message", false, false, true),
        ("stellar_sep53_verify_message", false, true, true),
        ("stellar_sep7_parse_uri", false, true, true),
        ("stellar_sep6_deposit_info", false, true, true),
        ("stellar_sep24_interactive_url", false, false, true),
        ("stellar_x402_authenticated_payment", false, false, true),
        ("stellar_toolset_list", false, true, false),
        ("stellar_toolset_invoke", true, false, false),
        ("stellar_trustline", false, false, true),
        ("stellar_trustline_commit", true, false, true),
        ("stellar_claim", false, false, true),
        ("stellar_claim_commit", true, false, true),
        ("stellar_rules_list", false, true, true),
        ("stellar_rules_get", false, true, true),
        ("stellar_rule_create", false, false, true),
        ("stellar_rule_create_commit", true, false, true),
        ("stellar_signed_intents_list", false, true, false),
    ];

    for (tool, destructive, read_only, chain_id_required) in CASES {
        let reg = find_registration(tool).unwrap_or_else(|| {
            panic!("case {tool}: McpToolRegistration not found in inventory registry")
        });
        assert_eq!(
            reg.destructive_hint, destructive,
            "case {tool}: destructive_hint"
        );
        assert_eq!(reg.read_only_hint, read_only, "case {tool}: read_only_hint");
        assert_eq!(
            reg.chain_id_required, chain_id_required,
            "case {tool}: chain_id_required"
        );
    }
}

/// Confirms that `WalletServer::new`'s built registry propagates annotation values
/// correctly for every registered tool — i.e. `build_tool_registry()` preserves
/// the `#[mcp_tool_item]` annotations through to the policy-engine dispatch site.
///
/// Both `stellar_balances` and `stellar_friendbot` must round-trip; the test
/// fails the build if either tool drops any field.
///
/// Also asserts that `WalletServer::new` is `Ok` for a valid (non-duplicate)
/// registry — the fail-closed path is tested by `duplicate_registration_fails_closed`.
#[test]
#[serial_test::serial]
fn wallet_server_registry_matches_inventory() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    // Explicitly set Noop so WalletServer::new succeeds without a policy file
    // on disk (PolicyEngineKind::default() is V1).
    let profile_testnet = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    let server = WalletServer::new(profile_testnet)
        .expect("WalletServer::new must succeed with a valid (no duplicate) registry");

    // Iterate every registration and verify the WalletServer descriptor matches.
    for reg in inventory::iter::<stellar_agent_core::policy::McpToolRegistration>() {
        let descriptor = server
            .tool_registry_descriptor(reg.name)
            .unwrap_or_else(|| {
                panic!(
                    "tool '{}' is in the inventory registry but not in WalletServer's \
                     tool_registry — build_tool_registry() dropped it",
                    reg.name
                )
            });

        assert_eq!(
            descriptor.destructive_hint, reg.destructive_hint,
            "tool '{}': ToolDescriptor.destructive_hint must match \
             McpToolRegistration.destructive_hint",
            reg.name
        );
        assert_eq!(
            descriptor.read_only_hint, reg.read_only_hint,
            "tool '{}': ToolDescriptor.read_only_hint must match \
             McpToolRegistration.read_only_hint",
            reg.name
        );
        assert_eq!(
            descriptor.chain_id_required, reg.chain_id_required,
            "tool '{}': ToolDescriptor.chain_id_required must match \
             McpToolRegistration.chain_id_required",
            reg.name
        );
    }
}

/// Guards against `get_info` instruction-string drift: every tool registered in
/// the inventory registry must be named in the `instructions` string the server
/// advertises in its `initialize` response.  Adding a tool without adding its
/// line to `INSTRUCTIONS_STATIC` in `server.rs` fails this test.
#[test]
#[serial_test::serial]
fn instructions_string_names_every_registered_tool() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    use rmcp::ServerHandler as _;

    let profile_testnet = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    let server = WalletServer::new(profile_testnet)
        .expect("WalletServer::new must succeed with a valid registry");
    let instructions = server
        .get_info()
        .instructions
        .expect("get_info must return an instructions string");

    for reg in inventory::iter::<stellar_agent_core::policy::McpToolRegistration>() {
        assert!(
            instructions.contains(reg.name),
            "tool '{}' is registered but not named in the get_info instructions string; \
             add it to INSTRUCTIONS_STATIC in server.rs",
            reg.name
        );
    }
}

/// Verifies that the registry contains exactly the registered tools.
///
/// If this test fails, either `inventory::collect!(McpToolRegistration)` was not
/// called, or the `#[mcp_tool_item]` expansion failed silently.
///
/// The count assertion guards against a tool being accidentally added or dropped.
/// When the tool set changes, update the expected count and the name list below.
#[test]
fn registry_contains_forty_five_tools() {
    let registry = collect_registry_names();
    assert_eq!(
        registry.len(),
        45,
        "registry must contain exactly 45 tools \
         (stellar_balances + stellar_friendbot + stellar_create_account \
         + stellar_create_account_commit + stellar_pay + stellar_pay_commit \
         + stellar_fee_stats + stellar_sep43_get_address + stellar_sep43_get_network \
         + stellar_sep43_sign_transaction + stellar_sep43_sign_auth_entry \
         + stellar_sep43_sign_message + stellar_sep43_sign_and_submit_transaction \
         + stellar_x402_create_payment + stellar_x402_parse_receipt \
         + stellar_sep48_preview_invocation + stellar_sep47_discover \
         + stellar_sep53_sign_message + stellar_sep53_verify_message \
         + stellar_sep7_parse_uri + stellar_sep6_deposit_info \
         + stellar_sep24_interactive_url + stellar_x402_authenticated_payment \
         + stellar_toolset_list + stellar_toolset_invoke \
         + stellar_defindex_vault_deposit + stellar_defindex_vault_withdraw \
         + stellar_dex_trade + stellar_dex_quote \
         + stellar_trustline + stellar_trustline_commit \
         + stellar_claim + stellar_claim_commit \
         + stellar_rules_list + stellar_rules_get \
         + stellar_rule_create + stellar_rule_create_commit \
         + stellar_mpp_charge_prepare + stellar_mpp_charge_commit \
         + stellar_mpp_record_receipt + stellar_mpp_reconcile_transaction \
         + stellar_mpp_authorization_status + stellar_transaction_status \
         + stellar_signed_intents_list + stellar_approval_status); \
         got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_transaction_status"),
        "registry must contain stellar_transaction_status; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_balances"),
        "registry must contain stellar_balances; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_friendbot"),
        "registry must contain stellar_friendbot; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_create_account"),
        "registry must contain stellar_create_account; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_create_account_commit"),
        "registry must contain stellar_create_account_commit; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_pay"),
        "registry must contain stellar_pay; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_pay_commit"),
        "registry must contain stellar_pay_commit; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_fee_stats"),
        "registry must contain stellar_fee_stats; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_sep43_get_address"),
        "registry must contain stellar_sep43_get_address; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_sep43_get_network"),
        "registry must contain stellar_sep43_get_network; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_sep43_sign_transaction"),
        "registry must contain stellar_sep43_sign_transaction; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_sep43_sign_auth_entry"),
        "registry must contain stellar_sep43_sign_auth_entry; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_sep43_sign_message"),
        "registry must contain stellar_sep43_sign_message; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_sep43_sign_and_submit_transaction"),
        "registry must contain stellar_sep43_sign_and_submit_transaction; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_x402_create_payment"),
        "registry must contain stellar_x402_create_payment; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_x402_parse_receipt"),
        "registry must contain stellar_x402_parse_receipt; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_sep48_preview_invocation"),
        "registry must contain stellar_sep48_preview_invocation; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_sep47_discover"),
        "registry must contain stellar_sep47_discover; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_sep53_sign_message"),
        "registry must contain stellar_sep53_sign_message; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_sep53_verify_message"),
        "registry must contain stellar_sep53_verify_message; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_sep7_parse_uri"),
        "registry must contain stellar_sep7_parse_uri; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_sep6_deposit_info"),
        "registry must contain stellar_sep6_deposit_info; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_sep24_interactive_url"),
        "registry must contain stellar_sep24_interactive_url; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_x402_authenticated_payment"),
        "registry must contain stellar_x402_authenticated_payment; got: {registry:?}"
    );
    // Generic toolset-invocation surface.
    assert!(
        registry.contains("stellar_toolset_list"),
        "registry must contain stellar_toolset_list; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_toolset_invoke"),
        "registry must contain stellar_toolset_invoke; got: {registry:?}"
    );
    // DeFindex vault adapter — deposit and withdraw.
    assert!(
        registry.contains("stellar_defindex_vault_deposit"),
        "registry must contain stellar_defindex_vault_deposit; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_defindex_vault_withdraw"),
        "registry must contain stellar_defindex_vault_withdraw; got: {registry:?}"
    );
    // Soroswap DEX swap adapter — trade and quote.
    assert!(
        registry.contains("stellar_dex_trade"),
        "registry must contain stellar_dex_trade; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_dex_quote"),
        "registry must contain stellar_dex_quote; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_trustline"),
        "registry must contain stellar_trustline; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_trustline_commit"),
        "registry must contain stellar_trustline_commit; got: {registry:?}"
    );
    // Claimable-balance claim adapter — simulate and commit.
    assert!(
        registry.contains("stellar_claim"),
        "registry must contain stellar_claim; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_claim_commit"),
        "registry must contain stellar_claim_commit; got: {registry:?}"
    );
    // Smart-account rules observability — read-only.
    assert!(
        registry.contains("stellar_rules_list"),
        "registry must contain stellar_rules_list; got: {registry:?}"
    );
    assert!(
        registry.contains("stellar_rules_get"),
        "registry must contain stellar_rules_get; got: {registry:?}"
    );
    for name in [
        "stellar_mpp_charge_prepare",
        "stellar_mpp_charge_commit",
        "stellar_mpp_record_receipt",
        "stellar_mpp_reconcile_transaction",
        "stellar_mpp_authorization_status",
    ] {
        assert!(
            registry.contains(name),
            "registry must contain {name}; got: {registry:?}"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Duplicate-registration fail-closed test
// ─────────────────────────────────────────────────────────────────────────────

/// Exercises the fail-closed duplicate-registration logic.
///
/// The `inventory` iterator is populated at link time and cannot be seeded
/// with synthetic records in a test.  This test directly exercises the same
/// HashMap-insertion logic used by `build_tool_registry()` to verify the
/// `Err(DuplicateRegistration)` path.
///
/// Fail-closed contract: a duplicate `name` in the registry MUST cause startup
/// failure, not silent first-registration-wins.  This prevents a malicious
/// second `McpToolRegistration` with `destructive_hint = false` from shadowing
/// a legitimate `destructive_hint = true` entry, which would bypass the
/// mainnet write-tools gate.
///
/// # Relationship to runtime gate
///
/// The runtime check in `build_tool_registry()` delegates to
/// `check_duplicate_registrations()`. This test calls that same helper with
/// synthetic inputs that mirror what the inventory iterator would yield with a
/// duplicate.
/// The `check-mcp-tool-registry-generated.sh` script provides a complementary
/// fast-fail static check by grepping for duplicate `name = "..."` literals.
#[test]
fn duplicate_registration_fails_closed() {
    // Two distinct registrations — must succeed.
    let distinct = [
        McpToolRegistration {
            name: "stellar_balances",
            destructive_hint: false,
            read_only_hint: true,
            chain_id_required: true,
            value_kind: stellar_agent_core::policy::ToolValueKind::ReadOnly,
        },
        McpToolRegistration {
            name: "stellar_pay",
            destructive_hint: true,
            read_only_hint: false,
            chain_id_required: true,
            value_kind: stellar_agent_core::policy::ToolValueKind::ReadOnly,
        },
    ];
    assert!(
        check_duplicate_registrations(&distinct).is_ok(),
        "two distinct registrations must succeed"
    );

    // Duplicate name — MUST fail closed.
    // The second entry shadows the first with destructive_hint = false,
    // which is the exact attack vector this gate closes.
    let duplicate = [
        McpToolRegistration {
            name: "stellar_pay",
            destructive_hint: true,
            read_only_hint: false,
            chain_id_required: true,
            value_kind: stellar_agent_core::policy::ToolValueKind::ReadOnly,
        },
        McpToolRegistration {
            name: "stellar_pay",     // same name — attacker variant
            destructive_hint: false, // would shadow the legitimate destructive=true entry
            read_only_hint: false,
            chain_id_required: false,
            value_kind: stellar_agent_core::policy::ToolValueKind::ReadOnly,
        },
    ];
    let result = check_duplicate_registrations(&duplicate);
    assert!(
        matches!(
            result,
            Err(BuildRegistryError::DuplicateRegistration {
                name: "stellar_pay"
            })
        ),
        "duplicate registration must return Err(DuplicateRegistration), got {result:?}"
    );

    // Verify the error message contains the tool name (useful for operator diagnostics).
    let err_msg = result.unwrap_err().to_string();
    assert!(
        err_msg.contains("stellar_pay"),
        "DuplicateRegistration error message must name the tool: {err_msg}"
    );
}

/// Verifies that `WalletServer::new` is `Ok` when the real production registry
/// contains no duplicates — belt-and-braces against a regression where the
/// production fns accidentally share a name.
#[test]
#[serial_test::serial]
fn wallet_server_new_succeeds_with_production_registry() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    // Explicitly set Noop so WalletServer::new succeeds without a policy file
    // on disk (PolicyEngineKind::default() is V1).
    let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    assert!(
        WalletServer::new(profile).is_ok(),
        "WalletServer::new must succeed with the production registry (no duplicates expected)"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Wire-format drift guard: every tool INPUT schema must not carry a raw
// integer/number-typed value-denominated property.
// ─────────────────────────────────────────────────────────────────────────────

/// A JSON-Schema property discovered under a value-denominated-looking name
/// that is typed as a raw integer/number rather than a string.
#[derive(Debug)]
struct NumericValueField {
    tool_name: String,
    field_name: String,
    json_type: String,
}

/// Exact field names allowed to be integer/number-typed despite matching the
/// value-denominated name pattern below. Each entry is a COUNT-like or
/// budget-like field that is genuinely not a stroop/base-unit amount, or a
/// third-party passthrough field explicitly out of scope for this wire
/// convention (see the crate-level amount-wire rustdoc for the class rule).
///
/// Built empirically: run `wire_drift_guard_input_schemas_have_no_raw_numeric_amount_fields`
/// with this set emptied to regenerate, then re-populate with a one-line
/// justification per entry.
const ALLOWED_NUMERIC_FIELD_NAMES: &[(&str, &str)] = &[];

/// Returns `true` if a JSON-Schema `"type"` value denotes `"integer"` or
/// `"number"`.
///
/// `schemars` (draft 2020-12) renders a required field's type as a bare
/// string (`"type": "integer"`) but an `Option<T>` field's type as an array
/// including `"null"` (`"type": ["integer", "null"]`) — both forms must be
/// checked, or every optional numeric field silently evades this guard.
fn schema_type_is_numeric(type_value: &serde_json::Value) -> bool {
    match type_value {
        serde_json::Value::String(s) => s == "integer" || s == "number",
        serde_json::Value::Array(arr) => arr
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s == "integer" || s == "number")),
        _ => false,
    }
}

/// Resolves a `{"$ref": "#/$defs/Name"}` node against `root`'s `$defs` map.
///
/// Returns `None` when `node` is not a `$ref` object or the target is absent
/// from `$defs` (schemars always emits a resolvable local `$defs` ref for
/// this crate's schemas, so an absent target indicates a walker bug, not a
/// production schema issue — returning `None` here simply skips the branch
/// rather than panicking).
fn resolve_ref<'a>(
    root: &'a serde_json::Value,
    node: &serde_json::Value,
) -> Option<&'a serde_json::Value> {
    let ref_path = node.get("$ref")?.as_str()?;
    let name = ref_path.strip_prefix("#/$defs/")?;
    root.get("$defs")?.get(name)
}

/// Returns `true` if `node` (or, when `node` is a `$ref`, its resolved
/// target) is directly typed as `"integer"`/`"number"` — checked via
/// [`schema_type_is_numeric`] on `node`'s own `"type"` key only (does not
/// recurse into nested `anyOf`; the caller handles the `anyOf` fan-out).
fn node_is_numeric(root: &serde_json::Value, node: &serde_json::Value) -> bool {
    if let Some(type_value) = node.get("type")
        && schema_type_is_numeric(type_value)
    {
        return true;
    }
    if let Some(resolved) = resolve_ref(root, node) {
        return node_is_numeric(root, resolved);
    }
    false
}

/// Recursively walks a JSON-Schema node, looking for `properties` entries
/// whose name matches `(?i)(_stroops|amount|balance|limit|fee|budget|qty|spend|price)`
/// and whose type resolves to `"integer"`/`"number"` (rather than
/// `"string"`), across every representation `schemars` (draft 2020-12) emits:
///
/// - Required field: bare `"type": "integer"`.
/// - `Option<primitive>`: `"type": ["integer", "null"]`.
/// - `Option<RefType>` / enum-shaped field: `"anyOf": [{"$ref": "..."}, {"type": "null"}]`
///   — each `anyOf` branch is checked, resolving `$ref` against the tool's
///   own `$defs` map.
///
/// Also walks into `items` (array schemas) and `properties` (nested object
/// schemas) so a `Vec<Struct>` or nested-object input field is covered, AND
/// descends into each `anyOf` branch's `$ref`-resolved target so a field
/// shaped `Option<Struct { amount: u64 }>` — an object hidden behind an
/// `anyOf`/`$ref` indirection rather than exposed as a direct `properties`
/// entry — cannot evade the guard.
fn walk_schema_for_numeric_value_fields(
    tool_name: &str,
    root: &serde_json::Value,
    schema: &serde_json::Value,
    findings: &mut Vec<NumericValueField>,
) {
    let Some(properties) = schema.get("properties").and_then(|p| p.as_object()) else {
        return;
    };

    for (field_name, field_schema) in properties {
        if matches_value_denominated_name(field_name) {
            let mut hit_type: Option<String> = None;
            if let Some(type_value) = field_schema.get("type")
                && schema_type_is_numeric(type_value)
            {
                hit_type = Some(type_value.to_string());
            }
            if hit_type.is_none()
                && let Some(branches) = field_schema.get("anyOf").and_then(|v| v.as_array())
            {
                for branch in branches {
                    if node_is_numeric(root, branch) {
                        hit_type = Some(format!("anyOf branch: {branch}"));
                        break;
                    }
                }
            }
            if let Some(json_type) = hit_type {
                findings.push(NumericValueField {
                    tool_name: tool_name.to_owned(),
                    field_name: field_name.clone(),
                    json_type,
                });
            }
        }
        // Recurse into nested object schemas.
        walk_schema_for_numeric_value_fields(tool_name, root, field_schema, findings);
        // Recurse into each `anyOf` branch's `$ref`-resolved target (e.g.
        // `Option<Struct>`, where the struct's own `amount`-shaped fields
        // live behind the ref, not as direct properties on this node).
        if let Some(branches) = field_schema.get("anyOf").and_then(|v| v.as_array()) {
            for branch in branches {
                if let Some(resolved) = resolve_ref(root, branch) {
                    walk_schema_for_numeric_value_fields(tool_name, root, resolved, findings);
                } else {
                    walk_schema_for_numeric_value_fields(tool_name, root, branch, findings);
                }
            }
        }
        // Recurse into array item schemas (e.g. Vec<Struct> fields).
        if let Some(items) = field_schema.get("items") {
            walk_schema_for_numeric_value_fields(tool_name, root, items, findings);
        }
    }
}

/// Case-insensitive match against the value-denominated name pattern:
/// `(?i)(_stroops|amount|balance|limit|fee|budget|qty|spend|price)`.
fn matches_value_denominated_name(field_name: &str) -> bool {
    let lower = field_name.to_ascii_lowercase();
    [
        "_stroops", "amount", "balance", "limit", "fee", "budget", "qty", "spend", "price",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Wire-format drift guard (input schemas only).
///
/// Walks every registered tool's rmcp `input_schema` and fails if any
/// property whose name matches the value-denominated pattern above is typed
/// as a raw JSON integer/number rather than a string. A JSON number backed by
/// `f64` cannot represent a stroop/base-unit amount exactly once it exceeds
/// `2^53`; every value-denominated MCP tool input MUST be a decimal string
/// (see `amount_wire.rs` / `stellar_agent_core::wire_stroops` for the
/// convention this enforces).
///
/// # Scope
///
/// This guard covers INPUT schemas only. It does NOT protect the reader/output
/// side of the convention (a tool could still emit a numeric-typed field in
/// its `CallToolResult` JSON body — rmcp tools do not declare
/// `#[tool(output_schema)]` here, so there is no machine-checkable output
/// schema to walk). Response-side conformance is pinned by the per-tool wire
/// shape tests added alongside the string-encoding migration (see
/// `pay_integration.rs`, `create_account_integration.rs`,
/// `trustline_integration.rs`, `claim_integration.rs`, and the `wire_stroops`
/// unit tests) — this guard and those tests are complementary, not
/// substitutes for each other.
#[test]
fn wire_drift_guard_input_schemas_have_no_raw_numeric_amount_fields() {
    let allowed: std::collections::HashSet<&str> = ALLOWED_NUMERIC_FIELD_NAMES
        .iter()
        .map(|(name, _reason)| *name)
        .collect();

    let mut findings = Vec::new();
    for tool in WalletServer::all_registered_tools() {
        let schema = serde_json::Value::Object((*tool.input_schema).clone());
        walk_schema_for_numeric_value_fields(&tool.name, &schema, &schema, &mut findings);
    }

    let unallowed: Vec<&NumericValueField> = findings
        .iter()
        .filter(|f| !allowed.contains(f.field_name.as_str()))
        .collect();

    let summary: Vec<String> = unallowed
        .iter()
        .map(|f| format!("{}.{} (type: {})", f.tool_name, f.field_name, f.json_type))
        .collect();

    assert!(
        unallowed.is_empty(),
        "the following INPUT schema properties look value-denominated \
         (name matches _stroops/amount/balance/limit/fee/budget/qty/spend/price) \
         but are typed as a raw JSON {{integer,number}} rather than a decimal \
         string: {summary:#?}\n\
         Either retype the field as a decimal string on the wire, or — if it is \
         genuinely a count/id/budget rather than a stroop amount — add its exact \
         field name to ALLOWED_NUMERIC_FIELD_NAMES with a one-line justification."
    );
}

/// Every registered tool declares a `value_kind`, and the classification map is
/// exactly the design's: the named `MovesValue` set moves value, ONLY the three
/// SEP-43 transaction/auth-entry sign tools are `OpaqueSign`, and every other
/// tool (reads, quotes, status, `get_*`, message sign/verify) is `ReadOnly`.
///
/// This locks the per-tool classification (design §2.3 MAJOR-4): a new
/// value-moving tool added without a `value_kind = "moves_value"` annotation
/// lands in the ReadOnly bucket and fails this test; the `OpaqueSign` set cannot
/// silently grow beyond the three audited sign tools.
#[test]
fn value_kind_classification_matches_design() {
    use stellar_agent_core::policy::ToolValueKind;

    let moves_value: HashSet<&str> = [
        "stellar_pay",
        "stellar_pay_commit",
        "stellar_create_account",
        "stellar_create_account_commit",
        "stellar_claim",
        "stellar_claim_commit",
        "stellar_trustline",
        "stellar_trustline_commit",
        "stellar_dex_trade",
        "stellar_defindex_vault_deposit",
        "stellar_defindex_vault_withdraw",
        "stellar_x402_authenticated_payment",
        "stellar_x402_create_payment",
        "stellar_mpp_charge_prepare",
        "stellar_mpp_charge_commit",
    ]
    .into_iter()
    .collect();

    let opaque_sign: HashSet<&str> = [
        "stellar_sep43_sign_transaction",
        "stellar_sep43_sign_and_submit_transaction",
        "stellar_sep43_sign_auth_entry",
    ]
    .into_iter()
    .collect();

    // Every registration is classified exactly as the design prescribes.
    for reg in inventory::iter::<McpToolRegistration>() {
        let expected = if moves_value.contains(reg.name) {
            ToolValueKind::MovesValue
        } else if opaque_sign.contains(reg.name) {
            ToolValueKind::OpaqueSign
        } else {
            ToolValueKind::ReadOnly
        };
        assert_eq!(
            reg.value_kind, expected,
            "tool '{}' has value_kind {:?} but the design classifies it as {:?}",
            reg.name, reg.value_kind, expected
        );
    }

    // Every named MovesValue / OpaqueSign tool is actually registered (guards a
    // rename that would otherwise silently drop a value-moving tool to ReadOnly
    // via the wildcard arm above).
    let registered = collect_registry_names();
    for name in moves_value.iter().chain(opaque_sign.iter()) {
        assert!(
            registered.contains(name),
            "expected value-classified tool '{name}' is not registered; \
             a rename must update this classification map"
        );
    }

    // No OpaqueSign tool exists outside the three audited sign tools.
    let opaque_registered: HashSet<&str> = inventory::iter::<McpToolRegistration>()
        .filter(|reg| reg.value_kind == ToolValueKind::OpaqueSign)
        .map(|reg| reg.name)
        .collect();
    assert_eq!(
        opaque_registered, opaque_sign,
        "the OpaqueSign set must be exactly the three SEP-43 sign tools"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit pre-flight companion test: every MovesValue commit/submit handler
// calls require_value_audit_writer
// ─────────────────────────────────────────────────────────────────────────────

/// `(tool_name, source_text, acquisition)` for every MCP tool that signs or
/// submits value-moving state and therefore MUST acquire the value-audit
/// writer (the fail-closed audit pre-flight) before doing so.
///
/// The acquisition is `require_value_audit_writer(` for a handler that
/// acquires the writer itself, `.submit_defi(` for swaps and vault operations,
/// `.ordinary_x402_payment(` for both x402 payment handlers (whose shared
/// `ordinary_x402_payment` acquires the writer before loading a signer), and
/// `.write_audit()` for the four classic
/// commit handlers, which acquire it through the server's `write_audit`:
/// that routes a mainnet write through the anchored audit readiness and every
/// other write through `require_value_audit_writer`, which
/// `write_audit_routes_both_branches_through_the_keyed_preflight` pins.
///
/// `include_str!` pulls each file in at compile time, so the scan reads the
/// shipped implementation. `vault.rs` appears twice (deposit and withdraw
/// share one file); both checks read the same content.
const MOVES_VALUE_COMMIT_HANDLER_SOURCES: &[(&str, &str, &str)] = &[
    (
        "stellar_pay_commit",
        include_str!("../../src/tools/pay.rs"),
        ".write_audit()",
    ),
    (
        "stellar_create_account_commit",
        include_str!("../../src/tools/pay.rs"),
        ".write_audit()",
    ),
    (
        "stellar_claim_commit",
        include_str!("../../src/tools/pay.rs"),
        ".write_audit()",
    ),
    (
        "stellar_trustline_commit",
        include_str!("../../src/tools/pay.rs"),
        ".write_audit()",
    ),
    (
        "stellar_dex_trade",
        include_str!("../../src/tools/dex_trade.rs"),
        ".submit_defi(",
    ),
    (
        "stellar_defindex_vault_deposit",
        include_str!("../../src/tools/vault.rs"),
        ".submit_defi(",
    ),
    (
        "stellar_defindex_vault_withdraw",
        include_str!("../../src/tools/vault.rs"),
        ".submit_defi(",
    ),
    (
        "stellar_x402_authenticated_payment",
        include_str!("../../src/tools/x402_authenticated_payment.rs"),
        ".ordinary_x402_payment(",
    ),
    (
        "stellar_x402_create_payment",
        include_str!("../../src/tools/x402_create_payment.rs"),
        ".ordinary_x402_payment(",
    ),
    (
        "stellar_mpp_charge_commit",
        include_str!("../../src/tools/mpp.rs"),
        "require_value_audit_writer(",
    ),
];

/// `MovesValue` tools NOT covered by [`MOVES_VALUE_COMMIT_HANDLER_SOURCES`],
/// with the reason each is exempt from the `require_value_audit_writer`
/// pre-flight. This list, together with the sources array above, is the
/// single authoritative statement of `MovesValue` audit-pre-flight coverage.
///
/// - `stellar_pay`, `stellar_create_account`, `stellar_claim`,
///   `stellar_trustline`, `stellar_mpp_charge_prepare`: the simulate-phase
///   half of a two-phase verb; each mints a nonce or a preview but never signs
///   or submits, so there is nothing to gate. The `_commit` sibling that does
///   sign is covered above; for `stellar_mpp_charge_prepare` that sibling is
///   `stellar_mpp_charge_commit`, whose acquisition after the approval read
///   drains the audit outbox before the signing key loads.
///
/// Two related but OUT-OF-SCOPE surfaces are intentionally absent from both
/// lists because they are not `MovesValue`-classified at all, so this test
/// never iterates them: `stellar_friendbot` (funds from the external testnet
/// faucet, not a keyring-signed value-moving action) and the SEP-43
/// sign-only pair (`stellar_sep43_sign_transaction` /
/// `stellar_sep43_sign_auth_entry`, classified `OpaqueSign` — signs a
/// value-capable payload with no audit row; tracked by a follow-up issue, not
/// this MovesValue-scoped test).
const MOVES_VALUE_SIMULATE_PHASE_EXEMPT: &[&str] = &[
    "stellar_pay",
    "stellar_create_account",
    "stellar_claim",
    "stellar_trustline",
    "stellar_mpp_charge_prepare",
];

/// Every `MovesValue`-classified tool either has its commit/submit handler
/// source scanned for direct or shared writer acquisition
/// ([`MOVES_VALUE_COMMIT_HANDLER_SOURCES`]) or is an explicitly documented
/// exemption ([`MOVES_VALUE_SIMULATE_PHASE_EXEMPT`]).
///
/// The cross-check against the live inventory registry (not just a hand-typed
/// set) means a new `MovesValue` tool added without wiring — or explicitly
/// exempting — the audit pre-flight fails this test immediately, rather than
/// silently shipping unaudited.
#[test]
fn every_moves_value_commit_handler_calls_require_value_audit_writer() {
    use stellar_agent_core::policy::ToolValueKind;

    let covered: HashSet<&str> = MOVES_VALUE_COMMIT_HANDLER_SOURCES
        .iter()
        .map(|(name, _, _)| *name)
        .collect();
    let exempt: HashSet<&str> = MOVES_VALUE_SIMULATE_PHASE_EXEMPT.iter().copied().collect();

    for reg in inventory::iter::<McpToolRegistration>() {
        if reg.value_kind != ToolValueKind::MovesValue {
            continue;
        }
        assert!(
            covered.contains(reg.name) || exempt.contains(reg.name),
            "MovesValue tool '{}' is neither in MOVES_VALUE_COMMIT_HANDLER_SOURCES nor \
             MOVES_VALUE_SIMULATE_PHASE_EXEMPT — a new value-moving commit/submit tool was \
             added without wiring (or explicitly exempting) the audit pre-flight",
            reg.name
        );
    }

    assert_calls_in_order(
        "submission_record.rs",
        include_str!("../../src/tools/submission_record.rs"),
        "pub(super) async fn submit_defi(",
        &[
            "require_value_audit_writer(",
            "enrolled_keyring_signer(",
            "build_recorder(",
            ".submit(",
        ],
    );
    assert_calls_in_order(
        "x402_create_payment.rs",
        include_str!("../../src/tools/x402_create_payment.rs"),
        "pub(super) async fn ordinary_x402_payment(",
        &[
            "require_value_audit_writer(",
            "lazy_signer_from_keyring(",
            "enrolled_keyring_signer(",
        ],
    );
    for (file, source, handler) in [
        (
            "x402_create_payment.rs",
            include_str!("../../src/tools/x402_create_payment.rs"),
            "async fn stellar_x402_create_payment(",
        ),
        (
            "x402_authenticated_payment.rs",
            include_str!("../../src/tools/x402_authenticated_payment.rs"),
            "async fn stellar_x402_authenticated_payment(",
        ),
    ] {
        assert_calls_in_order(
            file,
            source,
            handler,
            &[
                "write_entry_refusal(",
                "self.protected()",
                ".protected_x402_payment(",
                ".ordinary_x402_payment(",
            ],
        );
    }
    for (tool_name, source, acquisition) in MOVES_VALUE_COMMIT_HANDLER_SOURCES {
        assert!(
            production_half(source).contains(acquisition),
            "the source file implementing '{tool_name}' does not call {acquisition}: the \
             fail-closed audit pre-flight is missing"
        );
    }
}

/// The server's `write_audit`, which the classic commit paths call,
/// acquires the anchored audit readiness on a mainnet write and the keyed
/// `require_value_audit_writer` pre-flight on every other write.
#[test]
fn write_audit_routes_both_branches_through_the_keyed_preflight() {
    assert_calls_in_order(
        "common.rs",
        include_str!("../../src/tools/common.rs"),
        "pub(super) fn write_audit(",
        &["audit_readiness(", "require_value_audit_writer("],
    );
}

/// The toolset payment commit, `stellar_toolset_invoke/stellar_pay_commit`,
/// reaches the shared payment commit handler, whose writer order
/// [`every_approval_consumer_acquires_the_writer_between_the_approval_read_and_the_signer`]
/// checks: the invoke handler routes a signing action to the gated resolver,
/// the resolver hands a verified invocation to the gated commit route, that
/// route dispatches to the gated tool router with the payment context, and
/// the router's payment arm calls `stellar_pay_commit_impl` with it. That
/// handler runs every way of a payment through `commit_payment`, which reads the
/// approval through `protected_authority` or the testnet gate, acquires the
/// writer through `write_audit`, takes the grant lease, and only then signs
/// through `sign_and_submit_classic`, which consumes the nonce after its own
/// checks and before it resolves or signs.
#[test]
fn the_toolset_commit_reaches_the_handler_that_acquires_the_writer_before_the_signer() {
    let toolsets = include_str!("../../src/tools/toolsets.rs");
    assert_calls_in_order(
        "toolsets.rs",
        toolsets,
        "async fn stellar_toolset_invoke(",
        &[
            "if is_signing_action {",
            ".route_to_gated_resolver(&toolset_name, &action, &args, &toolsets_root, outer)",
        ],
    );
    assert_calls_in_order(
        "toolsets.rs",
        toolsets,
        "async fn route_to_gated_resolver(",
        &[
            "self.route_to_gated_commit(",
            "Some(envelope_xdr),",
            "Some(context),",
        ],
    );
    assert_calls_in_order(
        "toolsets.rs",
        toolsets,
        "async fn route_to_gated_commit(",
        &["self.route_to_gated_tool(tool_name, tool_args_value, context)"],
    );
    assert_calls_in_order(
        "toolsets.rs",
        toolsets,
        "async fn route_to_gated_tool(",
        &[
            "\"stellar_pay_commit\" =>",
            "self.stellar_pay_commit_impl(typed, context).await",
            "\"stellar_rule_create_commit\" =>",
        ],
    );
    assert_calls_in_order(
        "payment.rs",
        include_str!("../../../stellar-agent-network/src/payment.rs"),
        "pub async fn commit<",
        &[
            "build_canonical_provisional(",
            "authorize(",
            "finalize_canonical(",
            "execute(decision, candidate)",
        ],
    );
    let pay = include_str!("../../src/tools/pay.rs");
    assert_calls_in_order(
        "pay.rs",
        pay,
        "pub(super) async fn stellar_pay_commit_impl(",
        &["self.commit_on_chain(", "CommitAction::Pay("],
    );
    assert_calls_in_order(
        "claim.rs",
        include_str!("../../src/tools/claim.rs"),
        "async fn stellar_claim_commit(",
        &["self.commit_on_chain(", "CommitAction::Claim("],
    );
    assert_calls_in_order(
        "create_account.rs",
        include_str!("../../src/tools/create_account.rs"),
        "async fn stellar_create_account_commit(",
        &["self.commit_on_chain(", "CommitAction::Create("],
    );
    assert_calls_in_order(
        "trustline.rs",
        include_str!("../../src/tools/trustline.rs"),
        "async fn stellar_trustline_commit(",
        &["self.commit_on_chain(", "CommitAction::Trustline("],
    );
    assert_calls_in_order(
        "pay.rs",
        pay,
        "pub(super) async fn commit_on_chain(",
        &["self.commit_payment(testnet", "self.commit_payment(mainnet"],
    );
    assert_called_between(
        "pay.rs",
        pay,
        "async fn commit_payment<",
        ".write_audit()",
        "toolset_restriction(",
        "sign_and_submit_classic(",
    );
    assert_calls_in_order(
        "pay.rs",
        pay,
        "async fn commit_payment<",
        &[
            "async |(outcome, facts), candidate|",
            "submission_flow::audit_legs(",
            ".write_audit()",
            "classic_commit_entry(",
            "Nonce::from_base64(",
            "sign_and_submit_classic(",
            "commit_envelope_and_verify_nonce_with_candidate(",
            "decision = \"submitted\"",
        ],
    );
    assert_calls_in_order(
        "submission_record.rs",
        include_str!("../../src/tools/submission_record.rs"),
        "pub(super) async fn sign_and_submit_classic<",
        &[
            "audit.ok_or_else(",
            "let signer = server.protected_enrolled_signer(",
            "consume(request.restriction",
            "  server.protected_enrolled_signer(",
            "resolve_canonical_tx_sign(",
            "begin_canonical_attempt(",
            "resolve_tx_sign(",
            "enrolled_keyring_signer(",
            "consume(restriction",
            "attach_signature(",
        ],
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit-writer (path, key) discipline
// ─────────────────────────────────────────────────────────────────────────────

/// Walks every production source file in this crate and asserts the
/// `AuditWriterRegistry::get_or_open` discipline: real profile writers open
/// through `stellar_agent_network::audit_acquisition`, never directly in this
/// crate. The only permitted direct registry open is `tools/rules.rs`'s
/// reserved observability profile name, which cannot collide with an operator
/// profile's registration in the same process.
#[test]
fn every_audit_writer_open_registers_the_profile_keyed_pair() {
    fn walk(dir: &std::path::Path, hits: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                walk(&path, hits);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let source = std::fs::read_to_string(&path).expect("read source");
                if production_half(&source).contains("AuditWriterRegistry::get_or_open") {
                    hits.push((path.display().to_string(), source));
                }
            }
        }
    }

    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut hits = Vec::new();
    walk(&src, &mut hits);

    assert!(
        !hits.is_empty(),
        "expected the tools/rules.rs observability call site"
    );

    for (path, source) in &hits {
        let production = production_half(source);
        assert!(
            std::path::Path::new(path).ends_with("tools/rules.rs"),
            "{path}: unexpected AuditWriterRegistry::get_or_open call site; route profile \
             writers through tools/value_audit.rs and stellar_agent_network::audit_acquisition"
        );
        assert!(
            production.contains("RULES_OBSERVABILITY_PROFILE"),
            "{path}: rules.rs must register only the reserved observability profile"
        );
    }

    let value_audit = std::fs::read_to_string(src.join("tools/value_audit.rs"))
        .expect("read tools/value_audit.rs");
    let value_audit_prod = production_half(&value_audit);
    assert!(
        value_audit_prod.contains("audit_acquisition::"),
        "tools/value_audit.rs must delegate to stellar_agent_network::audit_acquisition"
    );
    assert!(
        !value_audit_prod.contains("AuditWriterRegistry::"),
        "tools/value_audit.rs must not touch AuditWriterRegistry directly"
    );
}

/// rule_create's audit-writer acquisition must route through the keyed
/// fail-closed pre-flight (require_value_audit_writer), never a
/// name-derived default path with no HMAC key: a divergent registration
/// bricks every later keyed open for the same profile name
/// (PathMismatch/HmacKeyMismatch) for the remainder of the process.
#[test]
fn rule_create_audit_writer_routes_through_the_keyed_preflight() {
    let production = production_half(include_str!("../../src/tools/rule_create.rs"));
    assert!(
        production.contains("require_value_audit_writer("),
        "rule_create must acquire its audit writer via require_value_audit_writer"
    );
    assert!(
        !production.contains("default_audit_log_path_for("),
        "rule_create must not derive a default audit path from the profile name"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Consent rows reach the log before a consumer loads its signing key
// ─────────────────────────────────────────────────────────────────────────────

/// Every MCP consumer of an approval acquires the keyed audit writer after it
/// reads the approval and before it loads the signing key. The acquisition
/// drains consent rows `stellar-agent approve` queued beside the server.
///
/// The four classic commit handlers read the approval, acquire the writer
/// through `write_audit`, and then call the shared `sign_and_submit_classic`,
/// which is the only place they load a signer. Inside the helper the mainnet
/// branch refuses without the acquired audit readiness before it resolves the
/// enrolled signer and builds the lazy seed handle, and the other branch loads
/// the enrollment helper after it. The protected x402 path of both payment
/// tools reads the approval, acquires the readiness, signs in for an
/// authenticated payment, and only then builds the lazy handle through
/// `lazy_signer_from_keyring`. It never calls `enrolled_keyring_signer`.
#[test]
fn every_approval_consumer_acquires_the_writer_between_the_approval_read_and_the_signer() {
    let pay = include_str!("../../src/tools/pay.rs");
    for (function, queue) in [
        ("async fn queue_toolset_payment(", "PaymentQueue::Toolset"),
        (
            "pub(super) async fn stellar_pay_impl(",
            "PaymentQueue::Direct",
        ),
    ] {
        assert_calls_in_order(
            "pay.rs",
            pay,
            function,
            &[queue, "payment_pending_approval("],
        );
    }
    assert_called_between(
        "rule_create.rs",
        include_str!("../../src/tools/rule_create.rs"),
        "async fn stellar_rule_create_commit_impl(",
        "coordinate_rule_creation::<RuleCommitError>(",
        "verify_rule_proposal_gate(",
        "enrolled_keyring_signer(",
    );
    assert_called_between(
        "rule_creation.rs",
        include_str!("../../../stellar-agent-smart-account/src/managers/rule_creation.rs"),
        "pub async fn coordinate_rule_creation<E>(",
        ".check_install_rule_local(",
        "store.record(",
        "store.consume(",
    );
    assert_called_between(
        "rule_creation.rs",
        include_str!("../../../stellar-agent-smart-account/src/managers/rule_creation.rs"),
        "pub async fn coordinate_rule_creation<E>(",
        "store.consume(",
        "drop(store)",
        ".install_rule(",
    );
    assert_called_between(
        "mpp.rs",
        include_str!("../../src/tools/mpp.rs"),
        "async fn stellar_mpp_charge_commit(",
        "verify_pending_approval(",
        "require_value_audit_writer(",
        "lazy_signer_from_keyring(",
    );
    assert_called_between(
        "rule_create.rs",
        include_str!("../../src/tools/rule_create.rs"),
        "async fn stellar_rule_create_commit_impl(",
        "verify_rule_proposal_gate(",
        "require_value_audit_writer(",
        "enrolled_keyring_signer(",
    );
    let pay = include_str!("../../src/tools/pay.rs");
    // The mainnet wrapper, then the testnet gate, read the approval
    // before the writer is acquired.
    for read in ["protected_authority(", "verify_attestation_gate("] {
        assert_called_between(
            "pay.rs",
            pay,
            "async fn commit_payment<",
            read,
            ".write_audit()",
            "sign_and_submit_classic(",
        );
    }
    // The commit handlers that share this path acquire no signer either.
    for (file, source, function) in [
        ("pay.rs", pay, "async fn commit_payment<"),
        (
            "claim.rs",
            include_str!("../../src/tools/claim.rs"),
            "async fn stellar_claim_commit(",
        ),
        (
            "create_account.rs",
            include_str!("../../src/tools/create_account.rs"),
            "async fn stellar_create_account_commit(",
        ),
        (
            "trustline.rs",
            include_str!("../../src/tools/trustline.rs"),
            "async fn stellar_trustline_commit(",
        ),
    ] {
        assert_not_called(
            file,
            source,
            function,
            &[
                "enrolled_keyring_signer(",
                "lazy_signer_from_keyring(",
                "protected_enrolled_signer(",
            ],
        );
    }
    assert_calls_in_order(
        "submission_record.rs",
        include_str!("../../src/tools/submission_record.rs"),
        "pub(super) async fn sign_and_submit_classic<",
        &[
            "audit.ok_or_else(",
            "protected_enrolled_signer(",
            "lazy_signer_from_keyring(",
            "enrolled_keyring_signer(",
        ],
    );
    let x402 = include_str!("../../src/tools/x402_create_payment.rs");
    let payment = "async fn checked_x402_payment<";
    assert_calls_in_order(
        "x402_create_payment.rs",
        x402,
        payment,
        &[
            "protected_authority(",
            "let audit = match audit_readiness(",
            ".x402_sign_in(",
            "let readiness = match audit_readiness(",
            "lazy_signer_from_keyring(",
            "create_payment_with_timeout(",
        ],
    );
    assert_not_called(
        "x402_create_payment.rs",
        x402,
        payment,
        &["enrolled_keyring_signer("],
    );
}

/// The mainnet authority wrapper verifies a presented proof through the
/// subject gate and derives every authority through `from_decision`.
#[test]
fn every_protected_authority_wrapper_calls_its_subject_gate() {
    let body = stellar_agent_test_support::source_order::function_body(
        "common.rs",
        include_str!("../../src/tools/common.rs"),
        "pub(super) async fn protected_authority<",
    );
    for call in ["verify_attestation_subject_gate(", "from_decision("] {
        assert!(
            body.contains(call),
            "common.rs: `protected_authority` must call `{call}`"
        );
    }
}

#[test]
fn classic_floor_adapters_delegate_to_one_observed_owner() {
    let body = stellar_agent_test_support::source_order::function_body(
        "common.rs",
        include_str!("../../src/tools/common.rs"),
        "pub(super) async fn classic_floor_source_requesting(",
    );
    assert!(body.contains("read_classic_floor(ClassicFloorRequest"));
    assert!(!body.contains("floor_rule_matches("));
    assert!(!body.contains("FloorSource::read_requesting("));
    // The criterion already refuses an unobserved source, so only the source
    // shows that the gate keeps the second check.
    let gate = stellar_agent_test_support::source_order::function_body(
        "common.rs",
        include_str!("../../src/tools/common.rs"),
        "async fn evaluate_with_descriptor(",
    );
    assert!(gate.contains("refuse_uncovered_floor("));
}
