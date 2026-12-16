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

/// Signs `policy_body` with `key` over the BLAKE3 digest of its canonical bytes
/// and appends a `[signature]` table for `owner_id`.
#[allow(clippy::expect_used, reason = "test fixture signing")]
fn sign_policy_toml(policy_body: &str, key: &ed25519_dalek::SigningKey, owner_id: &str) -> String {
    use ed25519_dalek::Signer as _;
    let canonical = stellar_agent_core::policy::v1::canonical::canonical_bytes(policy_body)
        .expect("canonical_bytes must succeed for well-formed policy body");
    let digest = stellar_agent_core::policy::v1::signature::digest(&canonical);
    let sig_hex = stellar_agent_core::hex::encode(&key.sign(&digest).to_bytes());
    format!("{policy_body}\n[signature]\nowner_id = \"{owner_id}\"\nsig = \"{sig_hex}\"\n")
}

/// Minimal valid version 2 profile TOML without optional bound overrides.
const MINIMAL_PROFILE_TOML_BASE: &str = r#"version = 2
chain_id = "stellar:testnet"

[mcp_signer_default]
service = "stellar-agent-signer"
account = "test"

[mcp_nonce_key_alias]
service = "stellar-agent-nonce"
account = "test"

[audit_log_hash_chain_key_id]
service = "stellar-agent-audit-test-profile"
account = "default"

[policy_owner_key_id]
service = "stellar-agent-owner-test-profile"
account = "default"

[attestation_key_id]
service = "stellar-agent-attestation-test-profile"
account = "default"

[counterparty_cache_key_id]
service = "stellar-agent-counterparty-test-profile"
account = "default"

[policy]
engine = "v1"
"#;

/// Returns [`MINIMAL_PROFILE_TOML_BASE`] with one top-level `field = value`
/// entry inserted before the first section header.
fn minimal_profile_toml_with_field(field: &str, value: u64) -> String {
    MINIMAL_PROFILE_TOML_BASE.replacen(
        "chain_id = \"stellar:testnet\"\n",
        &format!("chain_id = \"stellar:testnet\"\n{field} = {value}\n"),
        1,
    )
}

/// Writes `content` to a new `NamedTempFile` and returns `(file, path)`.
///
/// The caller holds `file` for the duration of the test, because dropping it
/// deletes the file.
#[allow(clippy::expect_used, reason = "test fixture file I/O")]
fn write_temp_toml(content: &str) -> (tempfile::NamedTempFile, std::path::PathBuf) {
    use std::io::Write as _;
    let mut file = tempfile::NamedTempFile::new().expect("tempfile::NamedTempFile must succeed");
    file.write_all(content.as_bytes())
        .expect("write_all must succeed");
    let path = file.path().to_owned();
    (file, path)
}
