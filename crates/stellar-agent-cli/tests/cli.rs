//! Offline integration tests for the Stellar agent CLI.

#[allow(
    dead_code,
    reason = "Process capture also serves unit tests in the CLI binary."
)]
#[path = "../src/common/test_support.rs"]
mod support;

#[path = "../src/common/approval_fixture.rs"]
mod approval_fixture;
#[cfg(all(unix, feature = "test-helpers"))]
#[path = "../src/common/remote_consent_fixture.rs"]
mod remote_consent_fixture;

#[path = "cli/unified_dispatch.rs"]
mod unified_dispatch;
#[path = "cli/unified_protocol.rs"]
mod unified_protocol;

#[path = "cli/advisory_no_network_deps.rs"]
mod advisory_no_network_deps;
#[path = "cli/approval_attestation_binding.rs"]
mod approval_attestation_binding;
#[path = "cli/approval_split_commit.rs"]
mod approval_split_commit;
#[path = "cli/audit_binding_cli.rs"]
mod audit_binding_cli;
#[path = "cli/audit_path_discipline.rs"]
mod audit_path_discipline;
#[path = "cli/audit_verify_codes.rs"]
mod audit_verify_codes;
#[path = "cli/balances_validation.rs"]
mod balances_validation;
#[path = "cli/classic_ledger.rs"]
mod classic_ledger;
#[path = "../src/common/classic_rows.rs"]
mod classic_rows;
#[path = "cli/consent_drain_source_order.rs"]
mod consent_drain_source_order;
#[path = "cli/cross_check_witness.rs"]
mod cross_check_witness;
#[cfg(all(unix, feature = "test-helpers"))]
#[path = "cli/dedicated_user.rs"]
mod dedicated_user;
#[path = "cli/endpoint_identity_ordering.rs"]
mod endpoint_identity_ordering;
#[path = "cli/fee_reserve_boundary.rs"]
mod fee_reserve_boundary;
#[path = "cli/fees_stats_endpoint_rules.rs"]
mod fees_stats_endpoint_rules;
#[path = "cli/fresh_v1_ceremony.rs"]
mod fresh_v1_ceremony;
#[path = "cli/friendbot_entry_discipline.rs"]
mod friendbot_entry_discipline;
#[path = "cli/friendbot_existing_account.rs"]
mod friendbot_existing_account;
#[path = "cli/halt_check_discipline.rs"]
mod halt_check_discipline;
#[path = "cli/keyring_classification_discipline.rs"]
mod keyring_classification_discipline;
#[path = "cli/mpp_authorize_preview_parity.rs"]
mod mpp_authorize_preview_parity;
#[path = "cli/mpp_first_run_vs_unavailable_state.rs"]
mod mpp_first_run_vs_unavailable_state;
#[path = "cli/multicall_policy.rs"]
mod multicall_policy;
#[path = "cli/output_failure_exit_code.rs"]
mod output_failure_exit_code;
#[path = "cli/owner_key_older_form_cli.rs"]
mod owner_key_older_form_cli;
#[path = "cli/pool_init_lifecycle.rs"]
mod pool_init_lifecycle;
#[path = "cli/presence.rs"]
mod presence;
#[cfg(target_os = "linux")]
#[path = "cli/process_hardening.rs"]
mod process_hardening;
#[path = "cli/profile_env_var_resolution.rs"]
mod profile_env_var_resolution;
#[path = "cli/profile_flag_discipline.rs"]
mod profile_flag_discipline;
#[path = "cli/profile_halt.rs"]
mod profile_halt;
#[path = "cli/profile_init_name_refusals.rs"]
mod profile_init_name_refusals;
#[path = "cli/profile_migrate_refusal_codes.rs"]
mod profile_migrate_refusal_codes;
#[path = "cli/profile_name_path_traversal_refused.rs"]
mod profile_name_path_traversal_refused;
#[path = "cli/profile_name_reconciliation.rs"]
mod profile_name_reconciliation;
#[path = "cli/profile_protections.rs"]
mod profile_protections;
#[path = "cli/profile_provenance_refusal.rs"]
mod profile_provenance_refusal;
#[path = "cli/profile_reconciliation_discipline.rs"]
mod profile_reconciliation_discipline;
#[path = "cli/profile_show_load_failure_codes.rs"]
mod profile_show_load_failure_codes;
#[path = "cli/profile_show_profile_flag_equivalence.rs"]
mod profile_show_profile_flag_equivalence;
#[path = "cli/protected_oracle_required.rs"]
mod protected_oracle_required;
#[path = "cli/reconcile_pass_discipline.rs"]
mod reconcile_pass_discipline;
#[path = "cli/rejected_input.rs"]
mod rejected_input;
#[path = "cli/rejected_input_events.rs"]
mod rejected_input_events;
#[path = "cli/rpc_credential_cli.rs"]
mod rpc_credential_cli;
#[path = "cli/rpc_error_text_redaction.rs"]
mod rpc_error_text_redaction;
#[path = "cli/smart_account_signer_free.rs"]
mod smart_account_signer_free;
#[path = "cli/source_scan.rs"]
mod source_scan;
#[path = "cli/staged_submit_probe_ordering.rs"]
mod staged_submit_probe_ordering;
#[path = "cli/toolset_resolution_discipline.rs"]
mod toolset_resolution_discipline;
#[path = "cli/trustline_held_reserve.rs"]
mod trustline_held_reserve;
#[path = "cli/tx_receipt_clear_integration.rs"]
mod tx_receipt_clear_integration;
#[path = "cli/usage_error_envelope.rs"]
mod usage_error_envelope;
#[path = "cli/v1_ceremony.rs"]
mod v1_ceremony;
#[path = "cli/version_marker.rs"]
mod version_marker;

#[path = "cli/profile_counterparty_key.rs"]
mod profile_counterparty_key;
#[path = "cli/profile_key_scope.rs"]
mod profile_key_scope;
#[path = "cli/profile_window_reset.rs"]
mod profile_window_reset;

#[path = "cli/tx_status_wire_guard.rs"]
mod tx_status_wire_guard;
#[path = "cli/value_verb_wire_guard.rs"]
mod value_verb_wire_guard;

#[path = "cli/proof_row_claims.rs"]
mod proof_row_claims;
#[path = "cli/proof_rows.rs"]
mod proof_rows;
