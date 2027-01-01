//! `stellar-agent smart-account register-multicall` subcommand.
//!
//! Registers a deployed multicall router contract address in the local
//! registry (`<canonical_data_root>/networks.toml`).
//!
//! # Flags
//!
//! | Flag | Required | Description |
//! |------|----------|-------------|
//! | `--network <N>` | yes | Network to register for. |
//! | `--address <C_STRKEY>` | yes | Deployed multicall router C-strkey. |
//! | `--wasm-sha256 <HEX>` | yes | 64-char hex SHA-256 of the router WASM. |
//!
//! # Binary-const trust-anchor check
//!
//! The CLI handler refuses `--wasm-sha256 <HEX>` if `<HEX> != MULTICALL_WASM_SHA256`
//! with a typed error before calling `MulticallRegistry::register`. This is a
//! defense-in-depth layer: even a filesystem-attacker who plants a config file with
//! a different SHA cannot induce registration of an untrusted router through the
//! normal `register-multicall` path.
//!
//! # Audit emission
//!
//! The audit writer opens best effort. With a writer open:
//!
//! - `SaMulticallRegistered` on success.
//! - `SaMulticallRegistrationRefused` on CLI-level SHA mismatch or registry-level
//!   drift refusal.
//!
//! # Idempotency
//!
//! `MulticallRegistry::register` is idempotent: re-registering the same address
//! with the same SHA is a no-op (returns `Ok(())`).

use clap::Args;
use stellar_agent_core::audit_log::entry::AuditEntry;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{IoSource, ValidationError, WalletError};
use stellar_agent_core::observability::{RedactedStrkey, redact_strkey_first5_last5};
use stellar_agent_smart_account::multicall::{
    MULTICALL_WASM_SHA256, MulticallRegistry, MulticallRegistryEntry,
    network_safename_from_passphrase,
};
use stellar_agent_smart_account::verifiers::default_networks_toml_path;
use uuid::Uuid;

use crate::commands::smart_account::common::{
    emit_multicall_registry_error, emit_sa_error, open_audit_writer, warn_multicall_audit_refusal,
};
use crate::commands::value_audit::write_row_logged;
use crate::common::network::{EndpointFlags, TargetNetwork, network_context_for_command};
use crate::common::profile_access::{load_profile_or_synthesize_testnet, profile_access_envelope};
use crate::common::render::render_json;
use crate::common::resolve_profile_name;

/// Hex characters of the `MULTICALL_WASM_SHA256` prefix the mismatch refusal
/// names first: four bytes, the wallet's short hash form.
const HASH_PREFIX_HEX_LEN: usize = 8;

// ─────────────────────────────────────────────────────────────────────────────
// CLI Args
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for `smart-account register-multicall`.
///
/// Registers the given multicall router contract address in the local registry.
#[non_exhaustive]
#[derive(Debug, Args)]
#[command(name = "register-multicall")]
pub(super) struct RegisterMulticallArgs {
    /// The network comes from the profile when absent.
    /// When supplied, this flag must equal the profile's chain.
    #[arg(long, value_name = "NETWORK")]
    network: Option<TargetNetwork>,

    /// Deployed multicall router contract C-strkey (56-char, starts with `C`).
    #[arg(long, value_name = "C_STRKEY")]
    address: String,

    /// SHA-256 of the vendored multicall WASM as 64-char lowercase hex.
    ///
    /// MUST equal the `MULTICALL_WASM_SHA256` binary constant compiled into
    /// this wallet binary. Any other value is refused at the CLI layer as a
    /// typo-defence and filesystem-attacker config-plant defence.
    #[arg(long, value_name = "HEX", value_parser = parse_wasm_sha256)]
    wasm_sha256: String,

    /// Profile name (used for audit-log path; default `"default"`).
    #[arg(long, value_name = "NAME")]
    pub(super) profile: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// run: main dispatch
// ─────────────────────────────────────────────────────────────────────────────

/// Runs the `smart-account register-multicall` subcommand.
///
/// Validates the `--wasm-sha256` against the binary const, then calls
/// `MulticallRegistry::register` and saves to disk. With an audit writer
/// open, emits a `SaMulticallRegistered` or `SaMulticallRegistrationRefused`
/// audit row.
///
/// Returns an exit code: `0` on success, `1` on any error.
///
/// # Errors
///
/// Never returns `Err`; all errors are captured into the envelope and exit code.
///
/// # Panics
///
/// Never panics.
pub(super) async fn run(args: &RegisterMulticallArgs) -> i32 {
    let resolved_profile = resolve_profile_name(args.profile.as_deref());
    let (profile, origin) = match load_profile_or_synthesize_testnet(&resolved_profile) {
        Ok(loaded) => loaded,
        Err(e) => {
            render_json(&profile_access_envelope(&e));
            return 1;
        }
    };
    let context = match network_context_for_command(
        &profile,
        &resolved_profile.name,
        EndpointFlags {
            network: args.network,
            rpc_url: None,
            secondary_rpc_url: None,
        },
    ) {
        Ok(context) => context,
        Err(e) => {
            render_json(&Envelope::<()>::err(&e));
            return 1;
        }
    };
    let network_passphrase = context.network_passphrase().to_owned();
    let address_redacted = redact_strkey_first5_last5(&args.address);
    let network_safename = network_safename_from_passphrase(&network_passphrase);
    let request_id = Uuid::new_v4().to_string();

    let audit_writer = open_audit_writer(&profile, origin, &resolved_profile.name)
        .inspect_err(warn_multicall_audit_refusal)
        .ok();
    // Writes the `SaMulticallRegistrationRefused` row for `reason` when a
    // writer is open.
    let write_refusal = |reason: &'static str| {
        if let Some((writer, _)) = &audit_writer {
            let refused = AuditEntry::new_sa_multicall_registration_refused(
                &network_safename,
                RedactedStrkey::from_already_redacted(&address_redacted),
                &args.wasm_sha256,
                None,
                reason,
                None::<String>,
                &request_id,
            );
            write_row_logged(
                writer,
                refused,
                "sa_multicall_registration_refused",
                &request_id,
            );
        }
    };

    // CLI-level binary-const check: refuse if --wasm-sha256 != MULTICALL_WASM_SHA256.
    if args.wasm_sha256 != MULTICALL_WASM_SHA256 {
        write_refusal("cli_sha256_check_failed");
        let err = WalletError::Validation(ValidationError::address_check(format!(
            "--wasm-sha256 does not match the MULTICALL_WASM_SHA256 binary constant \
                 ({}). This wallet binary expects SHA-256 = {}. \
                 Verify your wallet binary version is up-to-date with the deployed router.",
            &MULTICALL_WASM_SHA256[..HASH_PREFIX_HEX_LEN],
            MULTICALL_WASM_SHA256
        )));
        render_json(&Envelope::<()>::err(&err));
        return 1;
    }

    // Load the registry.
    let networks_toml_path = match default_networks_toml_path() {
        Ok(p) => p,
        Err(e) => return emit_multicall_registry_error(&e, IoSource::MulticallRegistryLoad),
    };
    let mut registry = match MulticallRegistry::load(&networks_toml_path) {
        Ok(r) => r,
        Err(e) => {
            return emit_multicall_registry_error(&e, IoSource::MulticallRegistryLoad);
        }
    };

    let entry = MulticallRegistryEntry {
        network_passphrase: network_passphrase.clone(),
        address: args.address.clone(),
        wasm_sha256: args.wasm_sha256.clone(),
    };

    // Call MulticallRegistry::register (validates sha256 again + drift guard).
    if let Err(e) = registry.register(entry) {
        write_refusal("registry_register_failed");
        return emit_sa_error(&e);
    }

    // Emit SaMulticallRegistered BEFORE saving to disk (audit-before-mutation
    // discipline). On emit failure, return early without saving.
    let audit_ok = if let Some((writer, _)) = &audit_writer {
        let success_entry = AuditEntry::new_sa_multicall_registered(
            &network_safename,
            RedactedStrkey::from_already_redacted(&address_redacted),
            &args.wasm_sha256,
            None::<String>,
            &request_id,
        );
        writer
            .lock()
            .ok()
            .and_then(|mut g| g.write_entry(success_entry).ok())
            .is_some()
    } else {
        // No audit writer; log and proceed (best effort: the registration path
        // is lower-risk than force-unregister).
        tracing::warn!(
            network_safename = %network_safename,
            "register-multicall: no audit writer; SaMulticallRegistered not emitted"
        );
        true
    };

    if !audit_ok {
        // Audit emission failed: return failure without saving to disk.
        tracing::error!(
            network_safename = %network_safename,
            "register-multicall: audit emit failed; registry file NOT written; \
             retry after resolving audit writer"
        );
        let err = WalletError::Validation(ValidationError::address_check(
            "register-multicall: audit emit failed; registry file NOT written; \
                    retry after resolving audit writer",
        ));
        render_json(&Envelope::<()>::err(&err));
        return 1;
    }

    // The registered row is written, or no writer is open. Now save to disk.
    if let Err(e) = registry.save() {
        return emit_multicall_registry_error(&e, IoSource::MulticallRegistrySave);
    }

    let output = serde_json::json!({
        "status": "registered",
        "network_safename": network_safename,
        "address_redacted": address_redacted,
        "wasm_sha256": args.wasm_sha256,
    });
    render_json(&Envelope::ok(output));
    0
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

fn parse_wasm_sha256(input: &str) -> Result<String, String> {
    if input.len() != 64 {
        return Err(format!(
            "--wasm-sha256 must be exactly 64 hex characters; got {}",
            input.len()
        ));
    }
    for (i, c) in input.char_indices() {
        if !c.is_ascii_hexdigit() {
            return Err(format!(
                "--wasm-sha256 must be 64 ASCII hex characters; got non-hex character at offset {i}"
            ));
        }
        if c.is_ascii_uppercase() {
            return Err(format!(
                "--wasm-sha256 must be 64 lowercase hex characters; got uppercase character at offset {i}"
            ));
        }
    }
    Ok(input.to_owned())
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "test-only")]
    use super::*;
    use stellar_agent_smart_account::multicall::MULTICALL_WASM_SHA256;

    #[test]
    fn network_safename_testnet() {
        let passphrase = "Test SDF Network ; September 2015";
        let safename = network_safename_from_passphrase(passphrase);
        assert_eq!(safename, "test-sdf-network---september-2015");
    }

    #[test]
    fn network_safename_mainnet() {
        let passphrase = "Public Global Stellar Network ; September 2015";
        let safename = network_safename_from_passphrase(passphrase);
        assert_eq!(safename, "public-global-stellar-network---september-2015");
    }

    #[test]
    fn wasm_sha256_const_length() {
        // MULTICALL_WASM_SHA256 must be exactly 64 lowercase hex characters.
        assert_eq!(
            MULTICALL_WASM_SHA256.len(),
            64,
            "MULTICALL_WASM_SHA256 must be 64 hex chars"
        );
        assert!(
            MULTICALL_WASM_SHA256.chars().all(|c| c.is_ascii_hexdigit()),
            "MULTICALL_WASM_SHA256 must be lowercase hex"
        );
    }

    #[test]
    fn parse_wasm_sha256_accepts_lowercase_hex() {
        let parsed =
            parse_wasm_sha256("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
                .unwrap();
        assert_eq!(
            parsed,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn parse_wasm_sha256_rejects_uppercase_hex() {
        let err =
            parse_wasm_sha256("ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
                .unwrap_err();
        assert!(
            err.contains("uppercase character at offset 0"),
            "error should identify uppercase by offset without echoing input: {err}"
        );
        assert!(!err.contains("ABCDEF"));
    }

    #[test]
    fn parse_wasm_sha256_rejects_non_hex() {
        let err =
            parse_wasm_sha256("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg")
                .unwrap_err();
        assert_eq!(
            err,
            "--wasm-sha256 must be 64 ASCII hex characters; got non-hex character at offset 63"
        );
    }

    #[test]
    fn parse_wasm_sha256_rejects_wrong_length() {
        let err = parse_wasm_sha256("abcdef").unwrap_err();
        assert!(
            err.contains("64 hex characters"),
            "error should describe length without echoing input: {err}"
        );
        assert!(!err.contains("abcdef"));
    }

    fn register_args(wasm_sha256: &str) -> RegisterMulticallArgs {
        RegisterMulticallArgs {
            network: Some(TargetNetwork::Testnet),
            address: format!("{}", stellar_strkey::Contract([7; 32])),
            wasm_sha256: wasm_sha256.to_owned(),
            profile: None,
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_digest_mismatch_warns_about_the_held_audit_writer() {
        let args = register_args(&"0".repeat(64));
        crate::commands::smart_account::common::assert_multicall_writer_warning(run(&args)).await;
    }

    /// The `refusal_reason` of every registration-refused row of the default
    /// profile's audit log.
    fn refusal_reasons() -> Vec<serde_json::Value> {
        let (profile, _) = load_profile_or_synthesize_testnet(&resolve_profile_name(None)).unwrap();
        crate::test_rpc::audit_rows(&profile, "sa_multicall_registration_refused")
            .into_iter()
            .map(|row| row["refusal_reason"].clone())
            .collect()
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_digest_mismatch_writes_the_cli_check_refusal_row() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("default");
        assert_eq!(run(&register_args(&"0".repeat(64))).await, 1);
        fixture.assert_refusal(
            Some("validation.address_invalid"),
            &["MULTICALL_WASM_SHA256"],
        );
        assert_eq!(refusal_reasons(), ["cli_sha256_check_failed"]);
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_drifted_registry_entry_writes_the_register_refusal_row() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("default");
        let path = fixture.sandbox.path().join("multicall-networks.toml");
        std::fs::write(
            &path,
            format!(
                "[multicall.test-sdf-network---september-2015]\n\
                 network_passphrase = \"Test SDF Network ; September 2015\"\n\
                 address = \"{}\"\nwasm_sha256 = \"{}\"\n",
                stellar_strkey::Contract([7; 32]),
                "0".repeat(64)
            ),
        )
        .unwrap();
        let _registry = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
            stellar_agent_smart_account::verifiers::STELLAR_AGENT_NETWORKS_TOML_ENV,
            Some(path.as_os_str()),
        );
        assert_eq!(run(&register_args(MULTICALL_WASM_SHA256)).await, 1);
        fixture.assert_refusal(None, &[]);
        assert_eq!(refusal_reasons(), ["registry_register_failed"]);
    }
}
