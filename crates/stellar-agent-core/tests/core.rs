//! Integration tests for the core crate.

#[path = "core/audit_log_alpha9_signer_set_fixture.rs"]
mod audit_log_alpha9_signer_set_fixture;
#[path = "core/audit_log_v0_2_0_alpha2_pins_fixture.rs"]
mod audit_log_v0_2_0_alpha2_pins_fixture;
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

/// Copies `files` of the audit log fixture `name` into a fresh directory.
#[allow(clippy::unwrap_used, reason = "test fixture file I/O")]
fn audit_fixture_copy(name: &str, files: &[&str]) -> tempfile::TempDir {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name);
    let dir = tempfile::TempDir::new().unwrap();
    for file in files {
        std::fs::copy(source.join(file), dir.path().join(file)).unwrap();
    }
    dir
}

/// Asserts that every row of `files` in `dir` re-serializes to the bytes on
/// disk, which the audit chain hashes, and returns the number of rows.
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a row that does not parse fails the calling test"
)]
fn assert_rows_re_serialize_byte_identically(dir: &std::path::Path, files: &[&str]) -> usize {
    let mut rows = 0;
    for name in files {
        let text = std::fs::read_to_string(dir.join(name)).unwrap();
        for (index, line) in text.lines().enumerate() {
            let entry: stellar_agent_core::audit_log::entry::AuditEntry =
                serde_json::from_str(line)
                    .unwrap_or_else(|e| panic!("{name}:{} does not parse: {e}", index + 1));
            assert_eq!(
                serde_json::to_string(&entry).unwrap(),
                line,
                "{name}:{} re-serializes differently",
                index + 1
            );
            rows += 1;
        }
    }
    rows
}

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
