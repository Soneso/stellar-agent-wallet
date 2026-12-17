//! `stellar-agent smart-account timelock execute`: execute a ready timelock operation.
//!
//! Submits a `Timelock::execute` transaction to the OZ timelock contract.
//! Performs a pre-flight cross-RPC `get_operation_state` check (guards against
//! the ready-window race) before submitting, then cross-confirms the
//! `OperationExecuted` event.
//!
//! # Flags
//!
//! | Flag | Required | Description |
//! |------|----------|-------------|
//! | `--timelock <C_STRKEY>` | yes | Timelock contract C-strkey. |
//! | `--target <C_STRKEY>` | yes | Target contract C-strkey (must match scheduled). |
//! | `--function <NAME>` | yes | Function name (must match scheduled). |
//! | `--operation-id <HEX>` | yes | 64-char hex operation identifier. |
//! | `--salt <HEX>` | yes | 64-char hex salt used when scheduling. |
//! | `--rpc-url <URL>` | no | Primary Soroban RPC; the profile endpoint when absent; refused on mainnet. |
//! | `--secondary-rpc-url <URL>` | yes, unless the profile sets it | Ledger witness and cross-RPC validation, on a host other than the primary's; refused on mainnet. |
//! | `--network {testnet\|mainnet}` | no | Must equal the profile's chain when given. |
//! | `--signer-secret-env <VAR>` | no | Env var holding the executor S-strkey. |
//! | `--profile <NAME>` | no | Profile name. |
//!
//! # JSON envelope
//!
//! ```json
//! {
//!   "operation_id_redacted": "abcdef12...34567890",
//!   "tx_hash_redacted": "aabb1122...ccdd3344",
//!   "timelock_contract_redacted": "CTLCK...ABCDE",
//!   "request_id": "…"
//! }
//! ```
//!
//! # Ready-window race
//!
//! `execute()` validates the operation is `Ready` via dual-RPC
//! `get_operation_state` BEFORE submitting. Fail-CLOSED if not `Ready`.
//! This avoids wasted network round-trips and operator timing-pattern leakage.
//!
//! The execution is also cross-confirmed against the emitted on-chain event
//! before the command returns success.

use clap::Args;
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::WalletError;
use stellar_agent_core::observability::redact_strkey_first5_last5;
use tracing::info;
use uuid::Uuid;

use super::{SigningEntry, signing_entry};
use crate::commands::smart_account::common::{SignerSourceFlags, WriteEntry, emit_sa_error};
use crate::common::network::{EndpointFlags, EndpointUrlFlag, TargetNetwork};
use crate::common::render::render_json;

/// Arguments for `smart-account timelock execute`.
#[derive(Debug, Args)]
#[non_exhaustive]
#[command(
    override_usage = "stellar-agent smart-account timelock execute \
        --timelock <C_STRKEY> --target <C_STRKEY> --function <NAME> \
        --operation-id <HEX> --salt <HEX> \
        [--rpc-url <URL>] [--network {testnet|mainnet}] \
        [--signer-secret-env <VAR> | --sign-with-ledger]",
    after_help = "Executes a ready timelock operation. The signer must hold \
                  EXECUTOR_ROLE (or open-execution mode must be enabled). \
                  The --target, --function, --operation-id, and --salt must \
                  exactly match the scheduled operation — OZ derives the \
                  operation_id from these fields. Pre-flight dual-RPC state \
                  check prevents submission against a not-yet-ready operation."
)]
pub struct ExecuteArgs {
    /// Timelock contract C-strkey.
    #[arg(long, value_name = "C_STRKEY", required = true)]
    pub timelock: String,

    /// Target contract C-strkey (must match the value used in `schedule`).
    #[arg(long, value_name = "C_STRKEY", required = true)]
    pub target: String,

    /// Function name (must match the value used in `schedule`).
    #[arg(long, value_name = "NAME", required = true)]
    pub function: String,

    /// 64-char lowercase hex operation identifier.
    ///
    /// Returned by `timelock schedule` as `operation_id_full_hex`.
    #[arg(long, value_name = "HEX", required = true)]
    pub operation_id: String,

    /// 64-char lowercase hex salt used when the operation was scheduled.
    ///
    /// Required by OZ `Timelock::execute` to reconstruct the operation_id
    /// for on-chain validation.
    #[arg(long, value_name = "HEX", required = true)]
    pub salt: String,

    /// The RPC endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// On mainnet, this flag is refused, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub rpc_url: Option<String>,

    /// The secondary endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// On mainnet, this flag is refused, including equal values.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub secondary_rpc_url: Option<String>,

    /// The network comes from the profile when absent.
    /// When supplied, this flag must equal the profile's chain.
    #[arg(long, value_name = "NETWORK")]
    pub network: Option<TargetNetwork>,

    /// Profile name for audit-log lookup.
    #[arg(long, value_name = "NAME")]
    pub profile: Option<String>,

    /// Signer source flags (executor key).
    #[command(flatten)]
    pub signer_source: SignerSourceFlags,
}

/// JSON envelope for a successful `execute` invocation.
#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
#[non_exhaustive]
pub struct ExecuteResult {
    /// Redacted operation identifier (first-8-last-8 hex).
    pub operation_id_redacted: String,
    /// Redacted transaction hash (first-8-last-8 hex).
    pub tx_hash_redacted: String,
    /// Redacted timelock contract address.
    pub timelock_contract_redacted: String,
    /// Per-request correlation identifier.
    pub request_id: String,
}

/// Runs `smart-account timelock execute`.
///
/// Returns exit code `0` on success, `1` on any error.
///
/// # Errors
///
/// Never returns `Err`; errors are captured into the exit code.
///
/// # Panics
///
/// Never panics.
pub async fn run(args: &ExecuteArgs) -> i32 {
    let request_id = Uuid::new_v4().to_string();
    // The operation id, then the salt, decode before any network or key
    // access.
    let decode = |hex: &str, flag: &str| {
        stellar_agent_core::hex::decode_hex32(hex).map_err(|_| {
            WalletError::Validation(stellar_agent_core::error::ValidationError::address_check(
                format!("{flag} must be a 64-char lowercase hex string"),
            ))
        })
    };
    let (
        SigningEntry {
            entry:
                WriteEntry {
                    resolved,
                    profile,
                    origin,
                    context,
                },
            audit_writer,
            secondary_rpc_url,
            signer,
        },
        (op_bytes, salt_bytes),
    ) = match signing_entry(
        args.profile.as_deref(),
        EndpointFlags {
            network: args.network,
            rpc_url: args.rpc_url.as_deref(),
            secondary_rpc_url: args.secondary_rpc_url.as_deref(),
        },
        &args.signer_source,
        &request_id,
        || {
            Ok((
                decode(&args.operation_id, "--operation-id")?,
                decode(&args.salt, "--salt")?,
            ))
        },
    )
    .await
    {
        Ok(setup) => setup,
        Err(code) => return code,
    };
    let profile_name = resolved.name;

    tracing::debug!(
        rpc_url = %stellar_agent_core::redact::redact_url_authority(&context.rpc_url),
        "execute rpc_url"
    );

    let timelock_redacted = redact_strkey_first5_last5(&args.timelock);

    info!(
        network = %context.chain_id,
        request_id = %request_id,
        "smart-account timelock execute: submitting"
    );

    // Build the caller-supplied operation_id for the pre-check and validation.
    let user_supplied_op_id =
        stellar_agent_smart_account::timelock::TimelockOperationId::from_bytes(op_bytes);

    let now_ms = match stellar_agent_core::timefmt::now_unix_ms() {
        Ok(now) => now,
        Err(e) => {
            render_json(&Envelope::<()>::err_raw(
                "wallet.clock_error",
                e.to_string(),
            ));
            return 1;
        }
    };
    // Settle open reservations before this operation records or signs a submission.
    if let Ok(reconcile_client) = stellar_agent_network::StellarRpcClient::new(&context.rpc_url) {
        crate::commands::submission_record::reconcile_open_reservations(
            &profile,
            &profile_name,
            origin,
            &reconcile_client,
            crate::commands::submission_record::settlement_oracle(&profile).as_ref(),
            now_ms,
            None,
        )
        .await;
    }
    let chain_id = profile.chain_id.caip2_str();
    let recorder = match crate::commands::submission_record::build_recorder(
        crate::commands::submission_record::SubmitRecord {
            unvalued: Some(stellar_agent_core::policy::v1::OpaqueReason::UnvaluedContractCall),
            policy_decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
            profile: &profile,
            profile_name: profile_name.clone(),
            verb: "timelock execute",
            tool: "stellar_smart_account_timelock_execute",
            chain_id,
            effects: None,
            audit: Some(std::sync::Arc::clone(&audit_writer)),
            now_ms,
        },
    ) {
        Ok(recorder) => recorder,
        Err(e) => {
            render_json(&crate::commands::submission_record::error_envelope(
                &e,
                "",
                "timelock execute",
            ));
            return 1;
        }
    };

    let tx_hash = match stellar_agent_smart_account::timelock::execute(
        stellar_agent_smart_account::timelock::TimelockExecuteArgs::builder()
            .timelock_contract_strkey(&args.timelock)
            .target_strkey(&args.target)
            .function(&args.function)
            // No target-function args at CLI level.
            .salt(salt_bytes)
            .signer(signer.as_ref())
            .primary_rpc_url(&context.rpc_url)
            .secondary_rpc_url(&secondary_rpc_url)
            .network_passphrase(context.network_passphrase())
            .audit_writer(&audit_writer)
            .request_id(&request_id)
            .expected_operation_id(&user_supplied_op_id)
            .submission_recorder(&recorder)
            .build(),
    )
    .await
    {
        Ok(h) => h,
        // Route through emit_sa_error to apply redact_path_in_message before emission.
        Err(e) => return emit_sa_error(&e),
    };

    // Redact tx hash (first-8-last-8); a hash shorter than 16 characters
    // stays whole.
    let tx_hash_redacted = if tx_hash.len() >= 16 {
        stellar_agent_core::hex::redact_hex_first8_last8(&tx_hash)
    } else {
        tx_hash.clone()
    };

    let operation_id_redacted = user_supplied_op_id.redacted();

    info!(
        operation_id = %operation_id_redacted,
        tx_hash = %tx_hash_redacted,
        request_id = %request_id,
        "smart-account timelock execute: confirmed on-chain"
    );

    let result = ExecuteResult {
        operation_id_redacted,
        tx_hash_redacted,
        timelock_contract_redacted: timelock_redacted,
        request_id,
    };
    let envelope = Envelope::ok(result);
    render_json(&envelope);
    0
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, reason = "test-only")]
    #![allow(clippy::panic, reason = "test-only: panics are correct failure mode")]

    use super::*;

    // ── Mainnet structural pre-reject ──────────────────────────────────────────

    /// A mainnet profile exits 1 before any request reaches its endpoint.
    /// The binary tests in `tests/cli/profile_env_var_resolution.rs` pin the
    /// refusal's wire code.
    #[tokio::test]
    #[serial_test::serial]
    async fn execute_mainnet_profile_reaches_no_endpoint() {
        let guard_rpc =
            stellar_agent_test_support::ConnectionCounter::start().expect("connection counter");
        let (_guard_dir, _guard_home, _guard_env) =
            crate::common::profile_access::test_fixtures::mainnet_guard_fixture(
                &guard_rpc.https_uri(),
            );
        use crate::common::network::TargetNetwork;
        let args = ExecuteArgs {
            timelock: "CTESTAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACN7ALK".to_owned(),
            target: "CTESTAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACN7ALK".to_owned(),
            function: "upgrade".to_owned(),
            operation_id: "b".repeat(64),
            salt: "c".repeat(64),
            rpc_url: None,
            secondary_rpc_url: None,
            network: Some(TargetNetwork::Mainnet),
            profile: Some("guard-mainnet".into()),
            signer_source: SignerSourceFlags {
                signer_secret_env: None,
                sign_with_ledger: false,
                account_index: None,
            },
        };
        let exit_code = run(&args).await;
        assert_eq!(exit_code, 1, "a mainnet execute must exit 1");
        assert_eq!(
            guard_rpc.accepted().expect("connection count"),
            0,
            "no connection may reach the profile's endpoint"
        );
    }

    /// `--network mainnet` with no profile exits 1 before any request reaches
    /// the endpoint `--rpc-url` names. The binary tests pin the wire code.
    #[tokio::test]
    #[serial_test::serial]
    async fn execute_mainnet_flag_without_profile_reaches_no_endpoint() {
        let guard_rpc = wiremock::MockServer::start().await;
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        let _guard_env = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        use crate::common::network::TargetNetwork;
        let args = ExecuteArgs {
            timelock: "CTESTAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACN7ALK".to_owned(),
            target: "CTESTAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACN7ALK".to_owned(),
            function: "upgrade".to_owned(),
            operation_id: "b".repeat(64),
            salt: "c".repeat(64),
            rpc_url: Some(guard_rpc.uri()),
            secondary_rpc_url: None,
            network: Some(TargetNetwork::Mainnet),
            profile: None,
            signer_source: SignerSourceFlags {
                signer_secret_env: None,
                sign_with_ledger: false,
                account_index: None,
            },
        };
        let exit_code = run(&args).await;
        assert_eq!(exit_code, 1, "a mainnet execute must exit 1");
        assert!(
            guard_rpc
                .received_requests()
                .await
                .expect("requests")
                .is_empty()
        );
    }

    /// Testnet `execute` arguments against the fixture's endpoint, with no
    /// signer source.
    fn refusing_args(
        fixture: &crate::common::refusal_fixture::RefusalFixture,
        operation_id: String,
        secondary_rpc_url: Option<String>,
    ) -> ExecuteArgs {
        ExecuteArgs {
            timelock: "CTESTAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACN7ALK".to_owned(),
            target: "CTESTAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACN7ALK".to_owned(),
            function: "upgrade".to_owned(),
            operation_id,
            salt: "c".repeat(64),
            rpc_url: Some(fixture.rpc.https_uri()),
            secondary_rpc_url,
            network: Some(crate::common::network::TargetNetwork::Testnet),
            profile: None,
            signer_source: SignerSourceFlags {
                signer_secret_env: None,
                sign_with_ledger: false,
                account_index: None,
            },
        }
    }

    /// An `--operation-id` that is not hex refuses before the signer and any
    /// endpoint contact.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_malformed_operation_id_refuses_before_the_signer() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let args = refusing_args(&fixture, "z".repeat(64), None);
        assert_eq!(run(&args).await, 1);
        fixture.assert_refusal(
            Some("validation.address_invalid"),
            &["--operation-id must be a 64-char lowercase hex string"],
        );
    }

    /// A signing verb without a secondary endpoint refuses before the signer
    /// and any endpoint contact.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_missing_secondary_endpoint_refuses_before_the_signer() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("default");
        let args = refusing_args(&fixture, "b".repeat(64), None);
        assert_eq!(run(&args).await, 1);
        fixture.assert_refusal(
            Some("smart_account.ledger_witness_unavailable"),
            &["no secondary RPC endpoint is configured"],
        );
    }

    /// A signing verb with no signer source refuses at signer resolution,
    /// before any endpoint contact.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_missing_signer_source_refuses_before_endpoint_contact() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("default");
        let secondary = "https://127.0.0.2:9".to_owned();
        let args = refusing_args(&fixture, "b".repeat(64), Some(secondary));
        assert_eq!(run(&args).await, 1);
        fixture.assert_refusal(Some("validation.signer_source_required"), &[]);
    }

    #[test]
    fn execute_result_json_round_trip() {
        let result = ExecuteResult {
            operation_id_redacted: "abcdef12...34567890".to_owned(),
            tx_hash_redacted: "aabb1122...ccdd3344".to_owned(),
            timelock_contract_redacted: "CTLCK...ABCDE".to_owned(),
            request_id: "req-id-002".to_owned(),
        };
        let json = serde_json::to_string(&result).unwrap();
        let back: ExecuteResult = serde_json::from_str(&json).unwrap();
        assert_eq!(back.tx_hash_redacted, "aabb1122...ccdd3344");
        assert_eq!(back.request_id, "req-id-002");
    }
}
