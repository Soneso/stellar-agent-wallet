//! `stellar-agent smart-account timelock schedule`: schedule a timelock operation.
//!
//! Builds and submits a `Timelock::schedule` transaction to the OZ timelock contract,
//! then cross-confirms the emitted `OperationScheduled` event before returning.
//!
//! # Flags
//!
//! | Flag | Required | Description |
//! |------|----------|-------------|
//! | `--timelock <C_STRKEY>` | yes | Timelock contract C-strkey. |
//! | `--target <C_STRKEY>` | yes | Target contract C-strkey for the scheduled call. |
//! | `--function <NAME>` | yes | Function name on the target contract. |
//! | `--delay-ledgers <N>` | yes | Minimum delay in ledgers before execution. |
//! | `--rpc-url <URL>` | no | Primary Soroban RPC; the profile endpoint when absent. |
//! | `--secondary-rpc-url <URL>` | yes, unless the profile sets it | Ledger witness and cross-RPC validation, on a host other than the primary's. |
//! | `--network {testnet\|mainnet}` | no | Must equal the profile's chain when given. |
//! | `--signer-secret-env <VAR>` | no | Env var holding the proposer S-strkey. |
//! | `--profile <NAME>` | no | Profile name. |
//!
//! # JSON envelope
//!
//! ```json
//! {
//!   "operation_id": "abcdef12...34567890",
//!   "operation_id_full_hex": "abcdef1234567890…",
//!   "salt": "1122334455667788…aabbccddeeff0011",
//!   "delay_ledgers": 1440,
//!   "timelock_contract_redacted": "CTLCK...ABCDE",
//!   "target_redacted": "CTARG...12345",
//!   "function": "upgrade",
//!   "request_id": "…"
//! }
//! ```
//!
//! Once a signed request has left the wallet, an error carries
//! `operation_id_full_hex` and `salt` in `details`.
//!
//! Enforces proposer authorisation, derives a non-deterministic operation salt,
//! and cross-confirms the emitted on-chain event before returning success.

use clap::Args;
use serde::Serialize;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::observability::redact_strkey_first5_last5;
use tracing::info;
use uuid::Uuid;

use super::{SigningEntry, signing_entry};
use crate::commands::smart_account::common::{
    SignerSourceFlags, WriteEntry, schedule_error_envelope,
};
use crate::common::network::{EndpointFlags, EndpointUrlFlag, TargetNetwork};
use crate::common::render::render_json;

/// Arguments for `smart-account timelock schedule`.
#[derive(Debug, Args)]
#[non_exhaustive]
#[command(
    override_usage = "stellar-agent smart-account timelock schedule \
        --timelock <C_STRKEY> --target <C_STRKEY> --function <NAME> \
        --delay-ledgers <N> [--rpc-url <URL>] [--network {testnet|mainnet}] \
        [--signer-secret-env <VAR> | --sign-with-ledger]",
    after_help = "Schedules a timelock operation. The proposer signer must hold the \
                  PROPOSER_ROLE on the timelock contract. \
                  The operation salt is derived non-deterministically \
                  (sha256(request_id || timestamp_nanos)) and is returned in the \
                  JSON output as `salt`. Record it — it is required by the matching \
                  `execute` and `cancel` calls and cannot be recomputed later."
)]
pub(super) struct ScheduleArgs {
    /// Timelock contract C-strkey.
    #[arg(long, value_name = "C_STRKEY", required = true)]
    timelock: String,

    /// Target contract C-strkey for the scheduled operation.
    #[arg(long, value_name = "C_STRKEY", required = true)]
    target: String,

    /// Function name on the target contract to call on execute.
    #[arg(long, value_name = "NAME", required = true)]
    function: String,

    /// Minimum delay in ledgers before the operation can be executed.
    ///
    /// OZ timelock minimum delay is configured at contract deployment time.
    /// This value must be >= the contract's `min_delay`.
    #[arg(long, value_name = "N", required = true)]
    delay_ledgers: u32,

    /// The RPC endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    rpc_url: Option<String>,

    /// The secondary endpoint comes from the profile when absent.
    /// On testnet, this flag overrides the profile endpoint.
    /// URL credentials are refused.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    secondary_rpc_url: Option<String>,

    /// The network comes from the profile when absent.
    /// When supplied, this flag must equal the profile's chain.
    #[arg(long, value_name = "NETWORK")]
    network: Option<TargetNetwork>,

    /// Profile name for audit-log lookup.
    #[arg(long, value_name = "NAME")]
    pub(super) profile: Option<String>,

    /// Signer source flags (proposer key).
    #[command(flatten)]
    signer_source: SignerSourceFlags,
}

/// JSON envelope for a successful `schedule` invocation.
#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
#[non_exhaustive]
struct ScheduleResult {
    /// Redacted operation identifier (first-8-last-8 hex).
    operation_id: String,
    /// Full 64-char lowercase hex operation identifier.
    ///
    /// Required for the corresponding `cancel` or `execute` calls.
    operation_id_full_hex: String,
    /// 64-char lowercase hex salt required by the matching `execute` or `cancel`.
    ///
    /// The salt is derived non-deterministically at schedule time and is not
    /// stored on-chain; record it now, as it cannot be recomputed later.
    salt: String,
    /// Minimum ledger delay before the operation can be executed.
    delay_ledgers: u32,
    /// Redacted timelock contract address.
    timelock_contract_redacted: String,
    /// Redacted target contract address.
    target_redacted: String,
    /// Function name on the target contract.
    function: String,
    /// Per-request correlation identifier.
    request_id: String,
}

/// Runs `smart-account timelock schedule`.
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
pub(super) async fn run(args: &ScheduleArgs) -> i32 {
    let request_id = Uuid::new_v4().to_string();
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
        (),
    ) = match signing_entry(
        args.profile.as_deref(),
        EndpointFlags {
            network: args.network,
            rpc_url: args.rpc_url.as_deref(),
            secondary_rpc_url: args.secondary_rpc_url.as_deref(),
        },
        &args.signer_source,
        &request_id,
        || Ok(()),
    )
    .await
    {
        Ok(setup) => setup,
        Err(code) => return code,
    };
    let profile_name = resolved.name;

    tracing::debug!(
        rpc_url = %stellar_agent_core::redact::redact_url_authority(&context.rpc_url),
        "schedule rpc_url"
    );

    let timelock_redacted = redact_strkey_first5_last5(&args.timelock);
    let target_redacted = redact_strkey_first5_last5(&args.target);

    // The contract checks the delay after this event, so the event omits it.
    info!(
        network = %context.chain_id,
        request_id = %request_id,
        "smart-account timelock schedule: submitting"
    );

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
            verb: "timelock schedule",
            tool: "stellar_smart_account_timelock_schedule",
            chain_id,
            effects: None,
            audit: Some(std::sync::Arc::clone(&audit_writer)),
            request_id: request_id.clone(),
            now_ms,
            sac_payment: None,
        },
    ) {
        Ok(recorder) => recorder,
        Err(e) => {
            render_json(&crate::commands::submission_record::error_envelope(
                &e,
                "",
                "timelock schedule",
            ));
            return 1;
        }
    };

    let outcome = match stellar_agent_smart_account::timelock::schedule_upgrade(
        stellar_agent_smart_account::timelock::TimelockScheduleArgs::builder()
            .submission_recorder(&recorder)
            .timelock_contract_strkey(&args.timelock)
            .target_strkey(&args.target)
            .function(&args.function)
            // The CLI passes no target-function args.
            .delay_ledgers(args.delay_ledgers)
            .signer(signer.as_ref())
            .primary_rpc_url(&context.rpc_url)
            .secondary_rpc_url(&secondary_rpc_url)
            .network_passphrase(context.network_passphrase())
            .audit_writer(&audit_writer)
            .request_id(&request_id)
            .build(),
    )
    .await
    {
        Ok(o) => o,
        Err(e) => {
            render_json(&schedule_error_envelope(&e));
            return 1;
        }
    };

    info!(
        operation_id = %outcome.operation_id.redacted(),
        request_id = %request_id,
        "smart-account timelock schedule: confirmed on-chain"
    );

    let salt_hex = stellar_agent_core::hex::encode(&outcome.salt);

    let result = ScheduleResult {
        operation_id: outcome.operation_id.redacted(),
        operation_id_full_hex: outcome.operation_id.to_hex(),
        salt: salt_hex,
        delay_ledgers: args.delay_ledgers,
        timelock_contract_redacted: timelock_redacted,
        target_redacted,
        function: args.function.clone(),
        request_id,
    };
    let envelope = Envelope::ok(result);
    render_json(&envelope);
    0
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]
    #![allow(
        clippy::expect_used,
        reason = "test-only: expects are correct failure mode"
    )]
    #![allow(clippy::panic, reason = "test-only: panics are correct failure mode")]

    use super::*;

    // ── Mainnet structural pre-reject ──────────────────────────────────────────

    /// A mainnet profile exits 1 before any request reaches its endpoint.
    /// The binary tests in `tests/cli/profile_env_var_resolution.rs` pin the
    /// refusal's wire code.
    #[tokio::test]
    #[serial_test::serial]
    async fn schedule_mainnet_profile_reaches_no_endpoint() {
        let guard_rpc =
            stellar_agent_test_support::ConnectionCounter::start().expect("connection counter");
        let (_guard_dir, _guard_home, _guard_env) =
            crate::common::profile_access::test_fixtures::mainnet_guard_fixture(
                &guard_rpc.https_uri(),
            );
        use crate::common::network::TargetNetwork;
        let args = ScheduleArgs {
            timelock: "CTESTAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACN7ALK".to_owned(),
            target: "CTESTAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACN7ALK".to_owned(),
            function: "upgrade".to_owned(),
            delay_ledgers: 1_440,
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
        assert_eq!(exit_code, 1, "a mainnet schedule must exit 1");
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
    async fn schedule_mainnet_flag_without_profile_reaches_no_endpoint() {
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
        let args = ScheduleArgs {
            timelock: "CTESTAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACN7ALK".to_owned(),
            target: "CTESTAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACN7ALK".to_owned(),
            function: "upgrade".to_owned(),
            delay_ledgers: 1_440,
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
        assert_eq!(exit_code, 1, "a mainnet schedule must exit 1");
        assert!(
            guard_rpc
                .received_requests()
                .await
                .expect("requests")
                .is_empty()
        );
    }

    /// An error after the signature reports the operation ID and the salt
    /// beside its own details, for an ordinary error and for an unknown
    /// outcome, and its message holds neither.
    #[test]
    fn an_error_after_the_signature_reports_the_operation_in_details() {
        use stellar_agent_smart_account::error::TimelockScheduleFailureReason;
        use stellar_agent_smart_account::timelock::{
            ScheduledTimelockOperation, TimelockOperationId, TimelockScheduleError,
        };
        use stellar_agent_smart_account::{SaError, SubmissionUnresolvedKind};
        let (operation_id, salt) = ("a1".repeat(32), "b2".repeat(32));
        for (error, code, mut details) in [
            (
                SaError::TimelockScheduleFailed {
                    failure_reason: TimelockScheduleFailureReason::EventConfirmationMissing,
                    redacted_reason: "event not found".to_owned(),
                    request_id: "req-id-000".to_owned(),
                },
                "sa.timelock_schedule_failed",
                serde_json::json!({}),
            ),
            (
                SaError::SubmissionUnresolved {
                    kind: SubmissionUnresolvedKind::Timeout,
                    message: "the transaction was not confirmed in time".to_owned(),
                    tx_hash: Some("c3".repeat(32)),
                    envelope_hash: Some("d4".repeat(32)),
                    timeout_seconds: Some(60),
                },
                "submission.tx_timeout",
                serde_json::json!({
                    "tx_hash": "c3".repeat(32),
                    "envelope_hash": "d4".repeat(32),
                    "timeout_seconds": 60,
                    "outcome": "unknown",
                    "reconcile_with": "stellar-agent tx status",
                }),
            ),
        ] {
            let envelope = schedule_error_envelope(&TimelockScheduleError {
                error: error.after_signed_request(Some(1_100)),
                operation: Some(ScheduledTimelockOperation {
                    operation_id: TimelockOperationId::from_bytes([0xa1; 32]),
                    salt: [0xb2; 32],
                }),
            });
            let error = envelope.error.unwrap();
            assert_eq!(error.code, code);
            details["signature_expiration_ledger"] = 1_100.into();
            details["operation_id_full_hex"] = operation_id.clone().into();
            details["salt"] = salt.clone().into();
            assert_eq!(error.details, Some(details), "{code}");
            assert!(!error.message.contains(&operation_id), "{code}");
            assert!(!error.message.contains(&salt), "{code}");
        }
    }

    #[test]
    fn schedule_result_json_round_trip() {
        let result = ScheduleResult {
            operation_id: "abcdef12...34567890".to_owned(),
            operation_id_full_hex: "a".repeat(64),
            salt: "b".repeat(64),
            delay_ledgers: 1_440,
            timelock_contract_redacted: "CTLCK...ABCDE".to_owned(),
            target_redacted: "CTARG...12345".to_owned(),
            function: "upgrade".to_owned(),
            request_id: "req-id-000".to_owned(),
        };
        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains("\"delay_ledgers\":1440"));
        assert!(json.contains("\"function\":\"upgrade\""));
        assert!(json.contains("\"salt\":\"bbbbbbbb"));
        let back: ScheduleResult = serde_json::from_str(&json).unwrap();
        assert_eq!(back.delay_ledgers, 1_440);
        assert_eq!(back.function, "upgrade");
        assert_eq!(
            back.salt.len(),
            64,
            "salt must round-trip as 64-char hex string"
        );
    }
}
