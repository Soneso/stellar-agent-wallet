//! Integration tests for the core crate.

#[path = "core/audit_log_alpha9_signer_set_fixture.rs"]
mod audit_log_alpha9_signer_set_fixture;
#[path = "core/ed25519_rfc8032_known_answers.rs"]
mod ed25519_rfc8032_known_answers;
#[path = "core/envelope_decode_authoritative_args.rs"]
mod envelope_decode_authoritative_args;
#[path = "core/panic_hook_message_bound.rs"]
mod panic_hook_message_bound;
#[path = "core/policy_compat_guards.rs"]
mod policy_compat_guards;
#[path = "core/policy_descriptor_equivalence.rs"]
mod policy_descriptor_equivalence;
#[path = "core/policy_fixtures_adversarial.rs"]
mod policy_fixtures_adversarial;
#[cfg(feature = "test-helpers")]
#[path = "core/policy_grammar.rs"]
mod policy_grammar;
#[cfg(feature = "test-helpers")]
#[path = "core/policy_v2.rs"]
mod policy_v2;
#[path = "core/profile_horizon_bound_test.rs"]
mod profile_horizon_bound_test;
#[path = "core/profile_scan_id_bound_test.rs"]
mod profile_scan_id_bound_test;
#[path = "core/rejected_input.rs"]
mod rejected_input;
#[path = "core/subscriber_install_path.rs"]
mod subscriber_install_path;
