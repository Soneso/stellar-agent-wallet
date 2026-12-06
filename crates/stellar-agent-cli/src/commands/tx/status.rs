//! `stellar-agent tx status <HASH>` — reconcile one submitted transaction
//! against the chain.
//!
//! # What it is for
//!
//! A value verb records its submission before the transaction is sent, so a
//! submission whose confirmation never arrived leaves a receipt behind. It
//! also leaves a spending-window reservation when the policy produced window
//! entries for the submission. Those hold the operator's caps and the
//! wallet's duplicate check. This verb asks the endpoint what became of the
//! transaction. It records a reported success on the receipt and classifies
//! a missing transaction against the endpoint's retention. Accounting expiry
//! ends the reservation independently of any answer.
//!
//! It is also the answer to `submission.tx_timeout`: rebuilding and
//! re-submitting the same intent is never the answer, because the sequence the
//! transaction consumes may already be spent by it.
//!
//! # What it changes
//!
//! The endpoint answers below are those of an ordinary testnet exposure. A
//! mainnet subject and a protected testnet target follow the recovery results
//! below, and a testnet hold the exposure classification keeps settles on no
//! endpoint answer; accounting expiry applies to every hold.
//!
//! - `SUCCESS` is recorded on the receipt as a report, unless the receipt of
//!   an untimed hold already records another network answer, which it keeps.
//!   The reservation keeps counting through the transaction's accounting
//!   horizon. No submitted row is written, and the pending row stays open.
//! - A reported failure or missing transaction does not release possible
//!   spending. `FAILED`, and `NOT_FOUND` with a consumed sequence or a ledger
//!   close time past the time bound, keep the reservation, preserve the
//!   existing receipt status, and owe no `value_action_failed` row.
//! - The accounting horizon is the later of the signed time bound and the
//!   first local success observation, plus each affected window's duration.
//!   Once it has passed on this host's clock, the reservation ends with the
//!   outcome unknown, and no failed row is owed. A `pending` or `ambiguous`
//!   receipt is marked ambiguous with `release_code`
//!   `submission.accounting_expired`; a receipt with another status keeps its
//!   status and code. Every projected receipt carries the decision
//!   identifier. The expiry owes one `submission_accounting_expired` audit event,
//!   which this verb delivers from the verified window state. An absent
//!   receipt is rebuilt from the committed expiry.
//! - The receipt is display data. `record` carries
//!   `settlement_evidence: "unavailable"`, and no receipt status writes an
//!   audit row.
//! - When the submission ledger predates the endpoint's retention floor,
//!   `NOT_FOUND` proves nothing, so the reservation stands. A `pending` or
//!   `ambiguous` receipt is marked ambiguous and keeps any release evidence
//!   it already carries; `tx receipt clear` resolves it. The receipt of an
//!   untimed hold keeps a recorded network answer. Any other receipt refuses
//!   the transition, which the verb logs as a receipt write failure. An
//!   absent receipt leaves an authenticated hold marked `operator_required`
//!   unless the hold records a reported success.
//!
//! No step sends the transaction again.
//!
//! # Settlement readiness
//!
//! The selectors resolve first; settlement readiness is checked only for a
//! selected transaction hash. A target with protected opening requirements,
//! every mainnet target and a testnet target whose retained operation opened
//! protected, runs the steps above only after the enablement verifies, with
//! clients built from the profile whose primary and oracle hosts the signed
//! policy binds. When the signed policy has a `[mainnet]` table and the
//! enablement does not verify, the verb refuses with
//! `profile.mainnet_enablement_invalid` before any client is built. When the
//! owner key or the signed policy does not load and the installation holds an
//! enablement nonce, or its nonce entry is unreadable, the verb refuses with
//! that load's code before any client is built. A profile without an
//! enablement record, because its verified policy has no `[mainnet]` table
//! or its installation holds no enablement nonce, runs no reconciliation,
//! recovery or release, and `--retry-recovery` has no effect. A protected
//! testnet target under a profile whose current requirements are standard
//! runs none of them either, without the check, and its stored provenance
//! stays as it opened. Every wallet-owned mainnet transaction and every
//! protected testnet target without a checked decision reports `UNKNOWN`
//! with no primary fallback; any other hash uses the primary endpoint's
//! lookup.
//!
//! # Recovery results
//!
//! For a managed mainnet attempt, `recovery` carries each attempt's typed
//! result (`Included`, `NeverApplicable` or `NeedsEvidence`), its retry
//! class, earliest retry time and next action, plus any refusal code. A
//! protected Testnet target with a retained attempt carries the same object
//! from its cached results; a compacted tombstone carries no `recovery` object.
//! Paired Testnet recovery stays deferred, so an attempt without a checked
//! decision stays `NeedsEvidence` with its stored reason, and
//! `--retry-recovery` starts no run.
//! Recovery runs from maxTime + 6 s, the reported earliest retry time;
//! before it the verb sends no recovery request. An inclusion decision needs
//! the primary and the oracle to report the same inclusion. It ends the hold
//! and writes
//! one `operation_transition` audit row with the evidence digest and both
//! ledgers. A disagreement decides nothing and keeps the hold.
//! `--retry-recovery` starts one new bounded evidence run for a stopped
//! attempt, also before its retry time or after `RetriesExhausted`. That run
//! resets the attempt's run count to one, so at most 15 automatic runs
//! follow. It refuses a live lease, an earlier clock and unusable metadata.
//! It collects evidence only: it never resubmits and authorizes no
//! successor.
//!
//! # Selectors
//!
//! `HASH`, `--business-id`, or both select the submission. Neither refuses
//! with `validation.usage_error`. On either network the selectors resolve
//! from the authenticated window before settlement readiness and recovery:
//! both must name one operation, an unknown business id refuses with
//! `operation.unknown`, and a business id alone targets the operation's
//! latest exposed classic hash, or reads no network when it has none.
//! `operation` projects the stored state, attempts, last transition, bucket
//! hold, awaiting approval and result, or is null for a hash no operation
//! exposed. A selected tombstone with protected provenance and no checked
//! decision reports `UNKNOWN` with no request.
//!
//! # Concurrency
//!
//! Mainnet recovery, the checked receipt repair of a mainnet or protected
//! testnet target, and the delivery of an unacknowledged accounting audit
//! event each need the audit writer's exclusive lock, and the verb acquires
//! the writer only for them. While another process, such as an MCP server,
//! holds that profile's writer, the verb still reconciles, reports and exits
//! 0. It skips recovery, reports `recovery.refusal.code`
//! `audit.chain_key_unavailable` and keeps the hold. An owed event stays
//! owed, and the refusal is logged at WARN with `audit.writer_locked`. Stop
//! that server and run the verb again to settle and deliver. The server
//! acquires its writer when needed, including for V1 reservation
//! reconciliation during simulation. The registry normally retains it until
//! exit. A replaced-file
//! refusal during acquisition marks it for eviction; a later acquisition
//! drops it once callers release it.
//!
//! # Exit codes
//!
//! - 0 when the lookup completes, whatever the chain reported.
//! - 1 when the profile, the record, or the endpoint could not be reached.

use clap::Args;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::WalletError;
use stellar_agent_network::policy_state::{PersistedWindowStore, StatusSelectors};
use stellar_agent_network::submission_flow::presentation::present_status;
use stellar_agent_network::submission_flow::{self, StatusFailure, StatusRequest, is_tx_hash};

use crate::common::profile_access::load_profile_or_synthesize_testnet;
use crate::common::render::render_json;
use crate::common::resolve_profile_name;

/// Arguments for the `tx status` subcommand.
#[derive(Debug, Args)]
#[non_exhaustive]
pub struct StatusArgs {
    /// Transaction hash to reconcile, 64 lowercase hex characters.
    ///
    /// This is the `details.tx_hash` a `submission.tx_timeout` response
    /// carries. Optional when `--business-id` is given.
    #[arg(value_name = "HASH")]
    pub tx_hash: Option<String>,

    /// Business id of the retained operation to report, on either network.
    /// With HASH, both must name the same operation. An unknown id refuses
    /// with `operation.unknown`.
    #[arg(long = "business-id", value_name = "ID")]
    pub business_id: Option<String>,

    /// Profile whose submission records and spending window are reconciled.
    #[arg(long, value_name = "NAME")]
    pub profile: Option<String>,

    /// Output format.
    #[arg(long, value_parser = OutputFormat::parse, default_value = "json")]
    pub output: OutputFormat,

    /// Start one new bounded recovery run for this hash's stopped mainnet
    /// attempt, also before its retry time or after its runs are exhausted.
    /// The run collects evidence only and never sends a transaction. It has
    /// no effect on testnet.
    #[arg(long)]
    pub retry_recovery: bool,
}

/// Runs `tx status`.
///
/// Returns an exit code: `0` on success, `1` on any error.
pub async fn run(args: &StatusArgs) -> i32 {
    if args
        .tx_hash
        .as_deref()
        .is_some_and(|hash| !is_tx_hash(hash))
    {
        render_json(&Envelope::<()>::err_raw(
            "validation.address_invalid",
            "HASH must be 64 lowercase hex characters",
        ));
        return 1;
    }
    let selectors =
        match StatusSelectors::parse(args.tx_hash.as_deref(), args.business_id.as_deref()) {
            Ok(selectors) => selectors,
            Err(e) => {
                render_json(&Envelope::<()>::err(&e));
                return 1;
            }
        };

    let resolved = resolve_profile_name(args.profile.as_deref());
    // The same origin rule the value verbs use. A zero-config operator's
    // submission is recorded on a synthesized profile, and the verb that
    // settles it has to be runnable on that same profile: refusing here would
    // leave a dropped submission holding its sequence with nothing able to
    // free it.
    let (profile, origin) = match load_profile_or_synthesize_testnet(&resolved) {
        Ok(p) => p,
        Err(e) => {
            render_json(&Envelope::<()>::err_raw(e.code(), e.message()));
            return 1;
        }
    };
    if let Err(e) = stellar_agent_network::keyring::init_platform_keyring_store() {
        render_json(&Envelope::<()>::err(&e));
        return 1;
    }

    // The target is selected from the authenticated window first, on either
    // network; an unknown or mismatched selector and a target without an
    // exposed hash never reach settlement readiness or a client.
    let window = PersistedWindowStore::for_profile(&resolved.name);
    let target = match submission_flow::select_status(&profile, &window, &selectors) {
        Ok(target) => target,
        Err(error) => {
            render_json(&status_error_envelope(error));
            return 1;
        }
    };
    let data = match target.tx_hash.as_deref() {
        Some(tx_hash) => {
            let settle = match settlement_readiness(&resolved, &profile, &window, &target) {
                Ok(settle) => settle,
                Err(refusal) => {
                    render_json(&refusal);
                    return 1;
                }
            };
            match hash_status(
                args,
                tx_hash,
                &profile,
                &resolved.name,
                origin,
                &window,
                settle,
            )
            .await
            {
                Ok(data) => Some(data),
                Err(code) => return code,
            }
        }
        None => None,
    };
    match submission_flow::operation_projection(&profile, &window, &target) {
        Ok(operation) => {
            render_json(&Envelope::ok(present_status::<false>(
                target.tx_hash.as_deref().zip(data.as_ref()),
                selectors.business_id,
                operation,
            )));
            0
        }
        Err(error) => {
            render_json(&status_error_envelope(error));
            1
        }
    }
}

/// Whether the lookup of the selected `target` may settle.
///
/// A target whose opening requirements are standard settles, as ordinary
/// testnet does. Protected requirements, a mainnet profile's and a protected
/// testnet target's, settle only on a verified enablement, whose record
/// binds the primary and oracle hosts the clients are built from. A profile
/// whose current requirements are not protected cannot pass that check, so
/// its protected target is looked up without settlement and without the
/// check. A profile without an enablement record answers without settlement.
///
/// # Errors
///
/// The window's read refusal for invalid stored provenance, and the
/// refusals of [`crate::commands::policy_engine::settlement_enablement`].
fn settlement_readiness(
    resolved: &stellar_agent_core::profile::name::ResolvedProfileName,
    profile: &stellar_agent_core::profile::schema::Profile,
    window: &PersistedWindowStore,
    target: &stellar_agent_network::policy_state::StatusTarget,
) -> Result<bool, Envelope<()>> {
    let requirements = submission_flow::status_requirements(profile, window, target)
        .map_err(|error| status_error_envelope(StatusFailure::WindowUnreadable(error)))?;
    if !requirements.is_protected() {
        return Ok(true);
    }
    if !profile.protection_requirements().is_protected() {
        return Ok(false);
    }
    crate::commands::policy_engine::settlement_enablement(
        "tx status",
        resolved,
        profile,
        window.path(),
    )
    .map(|record| record.is_some())
}

/// Reconciles `tx_hash` into the shared outcome, or renders the refusal and
/// returns its exit code. Without `settle` the lookup runs no
/// reconciliation, recovery stage, or release.
async fn hash_status(
    args: &StatusArgs,
    tx_hash: &str,
    profile: &stellar_agent_core::profile::schema::Profile,
    profile_name: &str,
    origin: stellar_agent_core::profile::loader::ProfileOrigin,
    window: &PersistedWindowStore,
    settle: bool,
) -> Result<submission_flow::StatusOutcome, i32> {
    let context = crate::common::network::profile_network_context(profile);
    let client = match context.primary_client() {
        Ok(c) => c,
        Err(e) => {
            // An unreadable window file refuses before a client failure, as
            // the window is read first.
            if let Err(error) = window.pending_reservations(profile) {
                render_json(&status_error_envelope(StatusFailure::WindowUnreadable(
                    error,
                )));
            } else {
                render_json(&Envelope::<()>::err(&e));
            }
            return Err(1);
        }
    };

    let writer = || {
        crate::commands::submission_record::accounting_audit_writer(profile, profile_name, origin)
    };
    let approval_dir = stellar_agent_core::profile::schema::default_approval_dir;
    let outcome = if settle {
        let oracle = crate::commands::submission_record::settlement_oracle_in(profile, &context);
        let request = status_request(
            args,
            tx_hash,
            profile,
            profile_name,
            window,
            &client,
            oracle.as_ref(),
        );
        submission_flow::transaction_status(request, approval_dir, writer).await
    } else {
        let request = status_request(args, tx_hash, profile, profile_name, window, &client, None);
        submission_flow::transaction_status_unsettled(request, approval_dir, writer).await
    }
    .map_err(|error| {
        render_json(&status_error_envelope(error));
        1
    })?;
    Ok(outcome)
}

fn status_request<'a>(
    args: &'a StatusArgs,
    tx_hash: &'a str,
    profile: &'a stellar_agent_core::profile::schema::Profile,
    profile_name: &'a str,
    window: &'a PersistedWindowStore,
    client: &'a stellar_agent_network::StellarRpcClient,
    oracle: Option<&'a stellar_agent_network::StellarRpcClient>,
) -> StatusRequest<'a> {
    StatusRequest {
        profile,
        profile_name,
        tx_hash,
        window,
        client,
        oracle,
        retry_recovery: args.retry_recovery,
    }
}

#[cfg(test)]
pub(super) fn destination_shapes() -> Vec<stellar_agent_core::profile::receipt::PaymentDestinations>
{
    use stellar_agent_core::profile::receipt::{OperationDestination, PaymentDestinations};
    let g = format!("{}", stellar_strkey::ed25519::PublicKey([7; 32]));
    let m = format!(
        "{}",
        stellar_strkey::ed25519::MuxedAccount {
            ed25519: [7; 32],
            id: u64::MAX
        }
    );
    vec![
        PaymentDestinations::None,
        PaymentDestinations::Single(format!(
            "{}",
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: [7; 32],
                id: 0
            }
        )),
        PaymentDestinations::Single(m.clone()),
        PaymentDestinations::Single(format!("{}", stellar_strkey::Contract([8; 32]))),
        PaymentDestinations::PerOperation(vec![
            OperationDestination {
                operation: 0,
                destination: g,
            },
            OperationDestination {
                operation: 2,
                destination: m,
            },
        ]),
    ]
}

fn status_error_envelope(error: StatusFailure) -> Envelope<()> {
    match error {
        StatusFailure::WindowUnreadable(e) => Envelope::err_raw(
            e.submission_code(),
            format!("the spending-window file could not be read: {e}"),
        ),
        StatusFailure::ReceiptStoreOpen { detail } => {
            Envelope::err_raw("submission.record_unavailable", detail)
        }
        StatusFailure::ApprovalDirUnavailable(e) => {
            Envelope::err_raw("submission.record_unavailable", e.to_string())
        }
        StatusFailure::ReceiptStoreRead(e) => Envelope::err_raw(
            "submission.record_unavailable",
            format!("the submission receipt store could not be read: {e}"),
        ),
        StatusFailure::ClockUnavailable(e) => {
            Envelope::err_raw("wallet.clock_error", e.to_string())
        }
        StatusFailure::ReconcileRefused(e) => Envelope::err_raw(e.submission_code(), e.to_string()),
        StatusFailure::RepairRefused(e) => Envelope::err(&e),
        StatusFailure::ChainQueryFailed(e) => Envelope::err(&WalletError::Network(e)),
        StatusFailure::SelectorRefused(e) => Envelope::err(&e),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, reason = "test assertions")]

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn receipt_presentation_preserves_public_fields() {
        use crate::common::selection_fixture::{SEQUENCE, SOURCE, TestnetFixture};
        use stellar_agent_core::profile::receipt::{CheckedReceiptProjection, ReceiptStatus};
        for (status, label, failure) in [
            (ReceiptStatus::Pending, "pending", None),
            (ReceiptStatus::Success, "success", None),
            (
                ReceiptStatus::Failed {
                    code: "ledger.op_failed".to_owned(),
                },
                "failed",
                Some("ledger.op_failed"),
            ),
            (ReceiptStatus::Ambiguous, "ambiguous", None),
            (ReceiptStatus::Reorged, "reorged", None),
            (
                ReceiptStatus::ClearedByOperator,
                "cleared_by_operator",
                None,
            ),
        ] {
            let mut fixture = TestnetFixture::new("receipt-public-fields", true).await;
            let seeded = fixture.seed_exposed("receipt-facts", 0x71, 0);
            fixture
                .receipts()
                .replace_checked(&CheckedReceiptProjection::new(
                    seeded.envelope_hash.clone(),
                    seeded.tx_hash.clone(),
                    SOURCE.to_owned(),
                    SEQUENCE,
                    0,
                    1000,
                    status,
                    Some(99),
                    None,
                    "display-locator".to_owned(),
                ))
                .expect("stored display fixture");
            for protected in [true, false, true] {
                fixture.set_protected(protected);
                let server = fixture.mcp_server().expect("server");
                let (code, cli) = fixture
                    .cli_status(Some(&seeded.tx_hash), Some("receipt-facts"), false)
                    .await;
                let (failed, mcp) = fixture
                    .mcp_status(&server, Some(&seeded.tx_hash), Some("receipt-facts"), false)
                    .await;
                assert_eq!(code, 0, "{cli}");
                assert!(!failed, "{mcp}");
                for value in [&cli["data"]["record"], &mcp["data"]["record"]] {
                    assert_eq!(value["envelope_hash"], seeded.envelope_hash);
                    assert_eq!(value["status"], label);
                    assert_eq!(value["failure_code"], serde_json::json!(failure));
                    assert_eq!(value["ledger"], 99);
                    assert_eq!(value["source_redacted"], "GAQAA...QSTVY");
                    assert_eq!(value["sequence"], SEQUENCE);
                    assert_eq!(value["submitted"], true);
                    assert_eq!(value["reservation_open"], false);
                    assert_eq!(value["settlement_evidence"], "unavailable");
                    assert_eq!(value["settlement_decision_id"], "display-locator");
                    assert_eq!(
                        value["release_code"],
                        if label == "ambiguous" {
                            serde_json::json!("accounting.released_on_evidence")
                        } else {
                            serde_json::Value::Null
                        }
                    );
                }
            }
            assert!(fixture.requests().await.is_empty());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn receipt_destinations_match_cli_and_mcp() {
        use crate::common::selection_fixture::{SEQUENCE, SOURCE, TestnetFixture};
        use stellar_agent_core::profile::receipt::DestinationFields;
        for protected in [false, true] {
            for (index, destinations) in super::destination_shapes().into_iter().enumerate() {
                let mut fixture = TestnetFixture::new(
                    &format!("destination-parity-{protected}-{index}"),
                    protected,
                )
                .await;
                let seeded = fixture.seed_exposed("destination-facts", 0x72, 0);
                fixture
                    .receipts()
                    .try_begin_to(
                        &seeded.envelope_hash,
                        &seeded.tx_hash,
                        SOURCE,
                        SEQUENCE,
                        0,
                        1000,
                        &destinations,
                    )
                    .expect("receipt");
                let expected = serde_json::json!(DestinationFields(destinations));
                for current in if protected {
                    vec![true, false, true]
                } else {
                    vec![false]
                } {
                    fixture.set_protected(current);
                    let server = fixture.mcp_server().expect("server");
                    let (code, cli) = fixture.cli_status(Some(&seeded.tx_hash), None, false).await;
                    let (failed, mcp) = fixture
                        .mcp_status(&server, Some(&seeded.tx_hash), None, false)
                        .await;
                    assert_eq!(code, 0, "{cli}");
                    assert!(!failed, "{mcp}");
                    for value in [&cli["data"]["record"], &mcp["data"]["record"]] {
                        for key in ["destination", "destinations"] {
                            assert_eq!(value.get(key), expected.get(key), "{key}: {value}");
                        }
                    }
                }
                if !protected {
                    fixture.seed_hold(&seeded, 0);
                    let (code, cleared) = fixture.clear(&seeded.envelope_hash, true, true).await;
                    assert_eq!(code, 0, "{cleared}");
                    for key in ["destination", "destinations"] {
                        assert_eq!(cleared["data"].get(key), expected.get(key));
                    }
                    let server = fixture.mcp_server().expect("server");
                    let (failed, after) = fixture
                        .mcp_status(&server, Some(&seeded.tx_hash), None, false)
                        .await;
                    assert!(!failed, "{after}");
                    assert_eq!(after["data"]["record"]["status"], "cleared_by_operator");
                    for key in ["destination", "destinations"] {
                        assert_eq!(after["data"]["record"].get(key), expected.get(key));
                    }
                }
                assert!(
                    !fixture
                        .requests()
                        .await
                        .iter()
                        .any(|method| method == "sendTransaction")
                );
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn status_summary_preserves_selected_facts() {
        use crate::common::selection_fixture::TestnetFixture;
        let fixture = TestnetFixture::new("summary-facts", true).await;
        let seeded = fixture.seed_exposed("selected", 0x73, 0);
        fixture.seed_receipt(&seeded);
        fixture.seed_hold(&seeded, 0);
        fixture.open_unexposed("unexposed");
        let server = fixture.mcp_server().expect("server");
        for (hash, id) in [
            (Some(seeded.tx_hash.as_str()), None),
            (None, Some("selected")),
            (Some(seeded.tx_hash.as_str()), Some("selected")),
        ] {
            let (code, cli) = fixture.cli_status(hash, id, false).await;
            let (failed, mcp) = fixture.mcp_status(&server, hash, id, false).await;
            assert_eq!(code, 0, "{cli}");
            assert!(!failed, "{mcp}");
            for value in [&cli["data"], &mcp["data"]] {
                assert_eq!(value["tx_hash"], seeded.tx_hash);
                assert_eq!(value["chain_status"], "UNKNOWN");
                assert_eq!(value["record"]["reservation_open"], true);
                assert_eq!(
                    value["reservation"],
                    serde_json::json!({"envelope_hash": seeded.envelope_hash, "operator_required": false})
                );
                assert_eq!(
                    value.get("business_id"),
                    id.map(|_| serde_json::json!("selected")).as_ref()
                );
            }
        }
        let (code, cli) = fixture.cli_status(None, Some("unexposed"), false).await;
        let (failed, mcp) = fixture
            .mcp_status(&server, None, Some("unexposed"), false)
            .await;
        assert_eq!(code, 0, "{cli}");
        assert!(!failed, "{mcp}");
        for key in ["tx_hash", "chain_status", "ledger", "record", "reservation"] {
            assert!(cli["data"].get(key).is_none(), "CLI {key}: {cli}");
            assert_eq!(
                mcp["data"].get(key),
                Some(&serde_json::Value::Null),
                "MCP {key}: {mcp}"
            );
        }
        assert_eq!(cli["data"]["operation"], mcp["data"]["operation"]);
        assert!(fixture.requests().await.is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn status_wire_absence_is_surface_specific() {
        use crate::common::selection_fixture::TestnetFixture;
        let fixture = TestnetFixture::new("wire-absence", true).await;
        let seeded = fixture.seed_exposed("wire", 0x74, 0);
        fixture.seed_receipt(&seeded);
        let server = fixture.mcp_server().expect("server");
        let (code, cli) = fixture.cli_status(Some(&seeded.tx_hash), None, false).await;
        let (failed, mcp) = fixture
            .mcp_status(&server, Some(&seeded.tx_hash), None, false)
            .await;
        assert_eq!(code, 0, "{cli}");
        assert!(!failed, "{mcp}");
        for key in [
            "failure_code",
            "ledger",
            "release_code",
            "settlement_decision_id",
        ] {
            assert!(cli["data"]["record"].get(key).is_none(), "CLI {key}: {cli}");
            assert_eq!(
                mcp["data"]["record"].get(key),
                Some(&serde_json::Value::Null),
                "MCP {key}: {mcp}"
            );
        }
        for value in [&cli["data"], &mcp["data"]] {
            assert!(value.get("business_id").is_none());
            assert!(value.get("progress").is_none());
            assert!(value["operation"].get("provenance").is_none());
            assert_eq!(
                value["operation"].get("approval"),
                Some(&serde_json::Value::Null)
            );
            assert_eq!(
                value["operation"].get("result"),
                Some(&serde_json::Value::Null)
            );
            for key in ["destination", "destinations"] {
                assert!(value["record"].get(key).is_none());
            }
        }
    }

    const HASH: &str = "abababababababababababababababababababababababababababababababab";

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn status_presentation_preserves_shared_projections() {
        use crate::common::selection_fixture::TestnetFixture;
        use stellar_agent_network::policy_state::OperationStatus;
        let fixture = TestnetFixture::new("presentation-projections", true).await;
        let seeded = fixture.seed_tombstone("compacted", 0x75);
        let expected = OperationStatus::new(&fixture.window(), &fixture.profile)
            .projection(&seeded.operation_id.expect("operation"))
            .expect("projection")
            .expect("stored projection");
        let server = fixture.mcp_server().expect("server");
        for id in [None, Some("compacted")] {
            let (code, cli) = fixture.cli_status(Some(&seeded.tx_hash), id, true).await;
            let (failed, mcp) = fixture
                .mcp_status(&server, Some(&seeded.tx_hash), id, true)
                .await;
            assert_eq!(code, 0, "{cli}");
            assert!(!failed, "{mcp}");
            assert!(cli["data"].get("ledger").is_none());
            assert_eq!(mcp["data"].get("ledger"), Some(&serde_json::Value::Null));
            for value in [&cli["data"], &mcp["data"]] {
                assert_eq!(value["operation"], serde_json::json!(expected));
                assert_eq!(value["operation"]["compacted"], true);
                assert_eq!(value["operation"]["state"], "cancelled");
                assert_eq!(value["chain_status"], "UNKNOWN");
                assert!(value.get("recovery").is_none());
                assert!(value.get("progress").is_none());
                assert!(value["operation"].get("provenance").is_none());
                assert_eq!(
                    value["operation"].get("last_transition"),
                    Some(&serde_json::Value::Null)
                );
            }
        }
        assert!(fixture.requests().await.is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn presentation_preserves_status_and_clear_effect_traces() {
        use crate::common::selection_fixture::TestnetFixture;
        use stellar_agent_network::submission_flow::settlement_selections_for_test as selections;
        for protected in [false, true] {
            let fixture =
                TestnetFixture::new(&format!("presentation-effects-{protected}"), protected).await;
            let seeded = fixture.seed_exposed("effects", 0x76, 0);
            fixture.open_unexposed("unexposed-effects");
            let server = fixture.mcp_server().expect("server");
            let window = fixture.window_bytes();
            drop(
                crate::commands::value_audit::require_value_audit_writer(
                    &fixture.profile,
                    &fixture.name,
                )
                .expect("writer"),
            );
            let rows = fixture.audit_rows();
            for retry in [false, true] {
                let before = selections();
                let (code, cli) = fixture.cli_status(Some(&seeded.tx_hash), None, retry).await;
                assert_eq!((code, selections() - before), (0, 2), "{cli}");
                let before = selections();
                let (failed, mcp) = fixture
                    .mcp_status(&server, Some(&seeded.tx_hash), None, retry)
                    .await;
                assert_eq!((failed, selections() - before), (false, 2), "{mcp}");
            }
            let before = selections();
            for id in [Some("unexposed-effects"), Some("unknown"), None] {
                let (code, cli) = fixture.cli_status(None, id, false).await;
                let (failed, mcp) = fixture.mcp_status(&server, None, id, false).await;
                assert_eq!(code == 0, id == Some("unexposed-effects"), "{cli}");
                assert_eq!(failed, id != Some("unexposed-effects"), "{mcp}");
            }
            assert_eq!(
                selections(),
                before,
                "no-hash and refused selectors never select settlement"
            );
            assert_eq!(
                fixture.requests().await,
                if protected {
                    vec![]
                } else {
                    vec!["getTransaction"; 4]
                }
            );
            assert_eq!(fixture.window_bytes(), window);
            assert_eq!(fixture.audit_rows(), rows);
            assert!(fixture.receipts().all().expect("receipts").is_empty());
        }

        let fixture = TestnetFixture::new("presentation-readiness", true).await;
        let seeded = fixture.seed_exposed("readiness-effects", 0x7a, 0);
        fixture.seed_receipt(&seeded);
        fixture.break_enablement();
        drop(
            crate::commands::value_audit::require_value_audit_writer(
                &fixture.profile,
                &fixture.name,
            )
            .expect("writer"),
        );
        let window = fixture.window_bytes();
        let receipts = serde_json::to_value(fixture.receipts().all().expect("receipts"))
            .expect("receipt values");
        let rows = fixture.audit_rows();
        let before = selections();
        let ((code, refused), built) = crate::test_rpc::clients_built_by(fixture.cli_status(
            Some(&seeded.tx_hash),
            None,
            true,
        ))
        .await;
        assert_eq!((code, built, selections() - before), (1, 0, 1), "{refused}");
        assert_eq!(refused["error"]["code"], "policy.engine_unavailable");
        assert!(fixture.requests().await.is_empty());
        assert_eq!(fixture.window_bytes(), window);
        assert_eq!(
            serde_json::to_value(fixture.receipts().all().expect("receipts")).expect("values"),
            receipts
        );
        assert_eq!(fixture.audit_rows(), rows);
        drop(fixture);

        let fixture = TestnetFixture::new("presentation-clear-effects", false).await;
        let seeded = fixture.seed_exposed("clear-effects", 0x7b, 0);
        fixture.seed_receipt(&seeded);
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::body_partial_json(
                serde_json::json!({"method": "getTransaction"}),
            ))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({"status": "NOT_FOUND", "latestLedger": 1006, "oldestLedger": 1}),
            ))
            .with_priority(1)
            .mount(&fixture.server)
            .await;
        drop(
            crate::commands::value_audit::require_value_audit_writer(
                &fixture.profile,
                &fixture.name,
            )
            .expect("writer"),
        );
        let rows = fixture.audit_rows();
        let (code, cleared) = fixture.clear(&seeded.envelope_hash, true, true).await;
        assert_eq!(code, 0, "{cleared}");
        assert_eq!(
            fixture.requests().await,
            [
                "getTransaction",
                "getTransaction",
                "getHealth",
                "getLedgers",
                "getLedgerEntries",
                "getTransaction",
            ]
        );
        let kinds = std::fs::read_to_string(&fixture.profile.audit_log_path)
            .expect("audit")
            .lines()
            .skip(rows)
            .map(|line| {
                serde_json::from_str::<Value>(line).expect("row")["kind"]
                    .as_str()
                    .expect("kind")
                    .to_owned()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            kinds,
            ["submission_receipt_cleared", "operation_transition"]
        );
        assert_eq!(fixture.receipts().all().expect("receipts").len(), 1);
        assert_eq!(
            fixture
                .receipts()
                .get(&seeded.envelope_hash)
                .expect("store")
                .expect("receipt")
                .status,
            stellar_agent_core::profile::receipt::ReceiptStatus::ClearedByOperator
        );
        let window = fixture.window_bytes();
        let receipts = serde_json::to_value(fixture.receipts().all().expect("receipts"))
            .expect("receipt values");
        let rows = fixture.audit_rows();
        let (code, repeated) = fixture.clear(&seeded.envelope_hash, true, true).await;
        assert_eq!(code, 1, "{repeated}");
        assert_eq!(repeated["error"]["code"], "submission.not_clearable");
        let server = fixture.mcp_server().expect("server");
        let (failed, after) = fixture
            .mcp_status(&server, Some(&seeded.tx_hash), None, false)
            .await;
        assert!(!failed, "{after}");
        assert_eq!(after["data"]["record"]["status"], "cleared_by_operator");
        assert_eq!(after["data"]["operation"]["state"], "cancelled");
        assert_eq!(
            fixture.requests().await,
            [
                "getTransaction",
                "getTransaction",
                "getHealth",
                "getLedgers",
                "getLedgerEntries",
                "getTransaction",
                "getTransaction",
            ]
        );
        assert_eq!(fixture.window_bytes(), window);
        assert_eq!(
            serde_json::to_value(fixture.receipts().all().expect("receipts")).expect("values"),
            receipts
        );
        assert_eq!(fixture.audit_rows(), rows);
    }

    #[test]
    fn status_progress_refusal_contract() {
        use stellar_agent_network::policy_state::WindowStoreError;
        use stellar_agent_network::submission_flow::StatusFailure;
        for error in [
            WindowStoreError::ChainMismatch,
            WindowStoreError::Invalid {
                detail: "unreadable: 状態".to_owned(),
            },
        ] {
            let code = error.submission_code();
            let value = serde_json::to_value(super::status_error_envelope(
                StatusFailure::WindowUnreadable(error),
            ))
            .expect("envelope");
            assert_eq!(
                value["error"]["code"], code,
                "typed progress read code crosses CLI"
            );
            assert!(value.get("progress").is_none());
        }
    }

    fn parse(extra: &[&str]) -> Result<super::StatusArgs, clap::Error> {
        use clap::Parser as _;
        let argv = ["stellar-agent", "tx", "status", HASH].iter().chain(extra);
        let crate::Commands::Tx(tx) = crate::Cli::try_parse_from(argv)?.command else {
            panic!("tx command")
        };
        let crate::commands::tx::TxSubcommand::Status(args) = tx.subcommand else {
            panic!("status subcommand")
        };
        Ok(args)
    }

    /// The real parser defaults the flag to false and forwards it into the
    /// library request; the payload is the shared recovery projection.
    #[test]
    #[serial_test::serial]
    fn status_recovery_result_and_retry_flag() {
        use stellar_agent_network::policy_state::{
            PersistedWindowStore, RecoveryRefusal, RecoveryReport,
        };
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let profile = stellar_agent_core::profile::schema::Profile::builder_testnet(
            "svc", "acct", "n-svc", "n-acct",
        )
        .with_noop_engine()
        .build();
        let window = PersistedWindowStore::for_profile("status-flag");
        let client =
            stellar_agent_network::StellarRpcClient::new("http://127.0.0.1:1").expect("client");
        for (extra, expected) in [(&[][..], false), (&["--retry-recovery"][..], true)] {
            let args = parse(extra).expect("parse");
            assert_eq!(args.retry_recovery, expected);
            let request = super::status_request(&args, HASH, &profile, "p", &window, &client, None);
            assert_eq!(request.retry_recovery, expected);
        }
        assert!(parse(&["--retry-recovery=true"]).is_err());
        let mut recovery = RecoveryReport::default();
        let outcome = |recovery| stellar_agent_network::submission_flow::StatusOutcome {
            recovery,
            progress: None,
            chain_status: "UNKNOWN".to_owned(),
            ledger: None,
            record: None,
            reservation: None,
            reservation_open: false,
        };
        let value = serde_json::to_value(super::present_status::<false>(
            Some((HASH, &outcome(recovery.clone()))),
            None,
            None,
        ))
        .expect("payload");
        assert!(value.get("recovery").is_none(), "unmanaged: {value}");
        recovery.refusal = Some(RecoveryRefusal {
            code: "submission.record_unavailable",
            state_unavailable: true,
        });
        let value = serde_json::to_value(super::present_status::<false>(
            Some((HASH, &outcome(recovery.clone()))),
            None,
            None,
        ))
        .expect("payload");
        assert_eq!(value["chain_status"], "UNKNOWN");
        assert_eq!(value["recovery"], recovery.status_json().expect("refusal"));
        assert_eq!(
            value["recovery"]["refusal"],
            serde_json::json!({"code": "submission.record_unavailable", "state_unavailable": true})
        );
    }

    /// The policy rule that allows `stellar_transaction_status` on mainnet.
    #[cfg(feature = "mainnet-write")]
    const STATUS_RULE: &str = "[[rules]]\nmatch = { tool = \"stellar_transaction_status\", \
                               chain = \"stellar:mainnet\" }\ncriteria = []\ndecision = \"allow\"\n";

    /// The real `tx status` handler and the real MCP tool on one managed
    /// mainnet attempt that recovery stopped: the default replays the stop
    /// with no request, the explicit flag starts one bounded run, nothing is
    /// sent, the MCP gate refuses another chain, and both surfaces render the
    /// same recovery object.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn status_handlers_forward_retry_on_a_managed_attempt() {
        use crate::commands::pay::tests::mainnet_full as pay;
        use crate::common::mainnet_write_fixture::{
            AGENT_SEED, DESTINATION, ISSUER, ORACLE_HOST, PRIMARY_HOST, Spec, pay_rule,
        };
        use crate::test_rpc::{ClassicRpc, last_rendered};
        use stellar_agent_core::envelope::OutputFormat;

        let agent = stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
        let endpoints = [
            ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]),
            ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]),
        ];
        let fixture = Spec::new("status-retry-handlers")
            .rules(vec![
                pay_rule("require_approval", ""),
                STATUS_RULE.to_owned(),
            ])
            .primary(endpoints[0].clone())
            .oracle(endpoints[1].clone())
            .build()
            .await;
        let paid = pay::run(&fixture, &pay::mainnet_args(&fixture)).await;
        assert_eq!(paid.code, 0, "{}", paid.envelope);
        let tx_hash = paid.envelope["data"]["tx_hash"]
            .as_str()
            .expect("hash")
            .to_owned();
        let record = |fixture: &crate::common::mainnet_write_fixture::MainnetFixture| {
            fixture.window_body()["operations"]["records"][0].clone()
        };
        assert_eq!(record(&fixture)["state"], "sent_outcome_unknown");
        let max_time =
            record(&fixture)["attempts"][0]["exposure"]["identity"]["classic"]["max_time"]
                .as_u64()
                .expect("max time");
        let due_ms = (max_time + 6) * 1_000;
        let system_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let _clock = stellar_agent_network::clock::set_now_ms_for_test(due_ms + 1_000);
        for endpoint in &endpoints {
            endpoint.close_health_ahead(due_ms / 1_000 + 1 - system_secs);
        }
        let cli = |retry_recovery| {
            let tx_hash = tx_hash.clone();
            async move {
                crate::common::render::take_rendered_for_test();
                let code = super::run(&super::StatusArgs {
                    tx_hash: Some(tx_hash),
                    business_id: None,
                    profile: Some(fixture.name.to_owned()),
                    output: OutputFormat::Json,
                    retry_recovery,
                })
                .await;
                (code, last_rendered())
            }
        };
        let server =
            stellar_agent_mcp::server::WalletServer::new_with_selection_and_routes_for_test(
                fixture.profile(),
                stellar_agent_core::profile::name::ProfileNameSource::Flag,
                &stellar_agent_core::profile::schema::default_profile_dir().expect("profile dir"),
                &[
                    (PRIMARY_HOST, &fixture.primary.uri()),
                    (ORACLE_HOST, &fixture.oracle.uri()),
                ],
            )
            .expect("server");
        let mcp = |chain_id: &str, retry_recovery| {
            let args = stellar_agent_mcp::server::StellarTransactionStatusArgs {
                chain_id: chain_id.to_owned(),
                tx_hash: Some(tx_hash.clone()),
                business_id: None,
                retry_recovery,
            };
            let server = &server;
            async move {
                server
                    .call_stellar_transaction_status(args)
                    .await
                    .map(|result| {
                        let text = result.content[0].as_text().expect("text").text.clone();
                        serde_json::from_str::<serde_json::Value>(&text).expect("envelope")
                    })
            }
        };
        let run_of = |fixture: &crate::common::mainnet_write_fixture::MainnetFixture| {
            record(fixture)["attempts"][0]["recovery_run"].clone()
        };

        // The first status at the due time runs recovery once and stops it.
        let (code, first) = cli(false).await;
        assert_eq!(code, 0, "{first}");
        let stopped = run_of(&fixture);
        assert_eq!(stopped["phase"], "stopped", "{stopped}");
        assert_eq!(stopped["automatic_runs"], 1, "{stopped}");
        let methods = fixture.primary_methods().await.len();
        let sends = fixture.sent_envelopes().await.len();

        // The default replays the stop on both surfaces without a request.
        let (code, cli_default) = cli(false).await;
        assert_eq!(code, 0, "{cli_default}");
        let mcp_default = mcp("stellar:mainnet", false).await.expect("tool result");
        assert_eq!(mcp_default["ok"], true, "{mcp_default}");
        assert_eq!(fixture.primary_methods().await.len(), methods);
        assert_eq!(run_of(&fixture), stopped);
        let recovery = &cli_default["data"]["recovery"];
        assert_eq!(
            recovery["attempts"][0]["tx_hash"],
            tx_hash.as_str(),
            "{recovery}"
        );
        assert_eq!(recovery["attempts"][0]["reservations"], 1, "{recovery}");
        assert_eq!(recovery["attempts"][0]["next_action"], "Wait", "{recovery}");
        assert_eq!(*recovery, mcp_default["data"]["recovery"]);
        assert_eq!(cli_default["data"]["chain_status"], "UNKNOWN");
        assert_eq!(mcp_default["data"]["chain_status"], "UNKNOWN");

        // The MCP gate refuses another chain before any recovery work.
        let gated = mcp("stellar:testnet", true)
            .await
            .expect_err("the gate refuses");
        assert!(gated.message.contains("chain_id mismatch"), "{gated:?}");
        assert_eq!(fixture.primary_methods().await.len(), methods);
        assert_eq!(run_of(&fixture), stopped);

        // The explicit flag starts one bounded run on each surface.
        for surface in ["cli", "mcp"] {
            let before = fixture.primary_methods().await;
            let explicit = if surface == "cli" {
                let (code, envelope) = cli(true).await;
                assert_eq!(code, 0, "{envelope}");
                envelope
            } else {
                mcp("stellar:mainnet", true).await.expect("tool result")
            };
            let sent = fixture.primary_methods().await[before.len()..].to_vec();
            let count = |name: &str| sent.iter().filter(|method| *method == name).count();
            assert_eq!(count("getTransaction"), 1, "{surface}: {sent:?} {explicit}");
            assert!(sent.len() <= 2 + 24, "{surface}: {sent:?}");
            let run = run_of(&fixture);
            assert_eq!(
                (&run["automatic_runs"], &run["consecutive_stops"]),
                (&serde_json::json!(1), &serde_json::json!(1)),
                "{surface}: {run}"
            );
            let recovery = &explicit["data"]["recovery"];
            assert_eq!(
                recovery["attempts"][0]["reservations"], 1,
                "{surface}: {recovery}"
            );
            assert_eq!(
                recovery["refusal"]["code"], "recovery.needs_evidence",
                "{surface}: {recovery}"
            );
        }
        assert_eq!(
            fixture.sent_envelopes().await.len(),
            sends,
            "no transaction is sent"
        );
    }

    /// Runs `tx status` and `stellar_transaction_status` with the same
    /// selectors and returns the CLI exit code with its envelope, then the
    /// MCP error flag with its envelope.
    #[cfg(feature = "mainnet-write")]
    async fn both_surfaces(
        fixture: &crate::common::mainnet_write_fixture::MainnetFixture,
        tx_hash: Option<&str>,
        business_id: Option<&str>,
    ) -> ((i32, serde_json::Value), (bool, serde_json::Value)) {
        use crate::common::mainnet_write_fixture::{ORACLE_HOST, PRIMARY_HOST};
        crate::common::render::take_rendered_for_test();
        let code = super::run(&super::StatusArgs {
            tx_hash: tx_hash.map(str::to_owned),
            business_id: business_id.map(str::to_owned),
            profile: Some(fixture.name.to_owned()),
            output: stellar_agent_core::envelope::OutputFormat::Json,
            retry_recovery: false,
        })
        .await;
        let cli = (code, crate::test_rpc::last_rendered());
        let server =
            stellar_agent_mcp::server::WalletServer::new_with_selection_and_routes_for_test(
                fixture.profile(),
                stellar_agent_core::profile::name::ProfileNameSource::Flag,
                &stellar_agent_core::profile::schema::default_profile_dir().expect("profile dir"),
                &[
                    (PRIMARY_HOST, &fixture.primary.uri()),
                    (ORACLE_HOST, &fixture.oracle.uri()),
                ],
            )
            .expect("server");
        let result = server
            .call_stellar_transaction_status(
                stellar_agent_mcp::server::StellarTransactionStatusArgs {
                    chain_id: fixture.profile().chain_id.to_string(),
                    tx_hash: tx_hash.map(str::to_owned),
                    business_id: business_id.map(str::to_owned),
                    retry_recovery: false,
                },
            )
            .await
            .expect("tool result");
        let text = &result.content[0].as_text().expect("text").text;
        let mcp = (
            result.is_error == Some(true),
            serde_json::from_str(text).expect("envelope"),
        );
        (cli, mcp)
    }

    /// Runs `tx status` and `stellar_transaction_status` on a testnet
    /// fixture with the same selectors and returns the CLI exit code with
    /// its envelope, then the MCP error flag with its envelope.
    async fn testnet_surfaces(
        fixture: &crate::common::selection_fixture::TestnetFixture,
        tx_hash: Option<&str>,
        business_id: Option<&str>,
    ) -> ((i32, serde_json::Value), (bool, serde_json::Value)) {
        let cli = fixture.cli_status(tx_hash, business_id, false).await;
        let server = fixture.mcp_server().expect("server");
        let mcp = fixture
            .mcp_status(&server, tx_hash, business_id, false)
            .await;
        (cli, mcp)
    }

    /// A tombstone the library compacted from a protected testnet operation
    /// answers `UNKNOWN` from its stored projection on both surfaces, by its
    /// hash alone and with its business id, with no primary request and no
    /// recovery object: under its protected profile, whose lookup runs
    /// without an enablement, and after the profile is switched to standard.
    /// The control is a tombstone with stored standard provenance, which
    /// keeps one `getTransaction` per surface.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn protected_tombstone_status_sends_no_primary_request() {
        use crate::common::selection_fixture::TestnetFixture;
        for protected in [true, false] {
            let mut fixture =
                TestnetFixture::new(&format!("tombstone-status-{protected}"), protected).await;
            let tombstone = fixture.seed_tombstone("tombstone-order", 0x3c);
            let switches: &[bool] = if protected { &[true, false] } else { &[false] };
            for &current in switches {
                fixture.set_protected(current);
                for business_id in [None, Some("tombstone-order")] {
                    let before = fixture.requests().await;
                    let ((code, cli), (failed, mcp)) =
                        testnet_surfaces(&fixture, Some(&tombstone.tx_hash), business_id).await;
                    assert_eq!((code, failed), (0, false), "{cli} {mcp}");
                    let sent = fixture.requests().await[before.len()..].to_vec();
                    let lookups = sent.iter().filter(|m| *m == "getTransaction").count();
                    for view in [&cli["data"], &mcp["data"]] {
                        assert_eq!(view["operation"]["compacted"], true, "{view}");
                        assert_eq!(view["operation"]["state"], "cancelled", "{view}");
                        if protected {
                            assert_eq!(view["chain_status"], "UNKNOWN", "{view}");
                            assert!(view.get("ledger").is_none_or(Value::is_null), "{view}");
                            assert!(view.get("recovery").is_none(), "{view}");
                        }
                    }
                    if protected {
                        assert_eq!(sent, Vec::<String>::new(), "current={current}");
                    } else {
                        assert_eq!(lookups, 2, "one lookup per surface: {sent:?}");
                    }
                }
            }
        }
    }

    use serde_json::Value;

    /// On testnet the selectors resolve from the retained operations as on
    /// mainnet: an unknown business id refuses with `operation.unknown`
    /// alone and beside a hash, with no request; a retained id projects its
    /// operation and agrees with its hash; a hash no operation exposed keeps
    /// its lookup and adds `operation: null`; both surfaces refuse the same
    /// malformed or missing selectors with the same code.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn status_selector_matrix_testnet() {
        let fixture = crate::common::selection_fixture::TestnetFixture::new(
            "status-selectors-testnet",
            false,
        )
        .await;
        let seeded = fixture.seed_exposed("Order-8", 0x18, 0);
        let hash = "ab".repeat(32);
        for (tx_hash, business_id) in [(None, Some("Order-7")), (Some(&*hash), Some("Order-7"))] {
            let before = fixture.requests().await.len();
            let ((code, cli), (failed, mcp)) =
                testnet_surfaces(&fixture, tx_hash, business_id).await;
            assert_eq!(
                (code, &cli["error"]["code"]),
                (1, &serde_json::json!("operation.unknown")),
                "{cli}"
            );
            assert_eq!(
                (failed, &mcp["error"]["code"]),
                (true, &serde_json::json!("operation.unknown")),
                "{mcp}"
            );
            assert_eq!(fixture.requests().await.len(), before, "no request");
        }

        for (tx_hash, business_id, expected) in [
            (None, None, "validation.usage_error"),
            (None, Some("has space"), "validation.business_id_invalid"),
            (
                None,
                Some("\u{0}\u{1F600}"),
                "validation.business_id_invalid",
            ),
            (Some(&*"AB".repeat(32)), None, "validation.address_invalid"),
            (Some(&*hash), Some("Order-8"), "validation.usage_error"),
        ] {
            let ((code, cli), (failed, mcp)) =
                testnet_surfaces(&fixture, tx_hash, business_id).await;
            assert_eq!(
                (code, &cli["error"]["code"]),
                (1, &serde_json::json!(expected))
            );
            assert_eq!(
                (failed, &mcp["error"]["code"]),
                (true, &serde_json::json!(expected))
            );
        }

        for (tx_hash, business_id) in [
            (None, Some("Order-8")),
            (Some(seeded.tx_hash.as_str()), Some("Order-8")),
            (Some(seeded.tx_hash.as_str()), None),
        ] {
            let ((code, cli), (failed, mcp)) =
                testnet_surfaces(&fixture, tx_hash, business_id).await;
            assert_eq!((code, failed), (0, false), "{cli} {mcp}");
            for view in [&cli["data"], &mcp["data"]] {
                assert_eq!(view["tx_hash"], seeded.tx_hash.as_str(), "{view}");
                assert_eq!(view["operation"]["business_id"], "Order-8", "{view}");
                assert_eq!(view["operation"]["state"], "sent_outcome_unknown", "{view}");
                assert!(view["operation"].get("provenance").is_none(), "{view}");
            }
        }

        let ((code, cli), (failed, mcp)) = testnet_surfaces(&fixture, Some(&hash), None).await;
        assert_eq!((code, failed), (0, false), "{cli} {mcp}");
        for view in [&cli["data"], &mcp["data"]] {
            assert_eq!(view["tx_hash"], hash.as_str(), "{view}");
            assert!(
                view["chain_status"].is_string(),
                "the hash lookup ran: {view}"
            );
            assert_eq!(
                view.get("operation"),
                Some(&serde_json::Value::Null),
                "{view}"
            );
        }
    }

    impl crate::common::selection_fixture::TestnetFixture {
        /// Opens an operation under `business_id` through the library and
        /// begins no attempt, so it retains no exposed hash.
        fn open_unexposed(&self, business_id: &str) {
            use stellar_agent_network::policy_state::{
                BusinessId, IntentSlot, OpenOutcome, OpenRequest, OperationKind, OperationRecorder,
                OperationTool,
            };
            let window = self.window();
            let mut writer = stellar_agent_core::audit_log::AuditWriter::open(
                self.root().join(format!("{business_id}.open.jsonl")),
                None,
            )
            .expect("writer");
            let mut recorder = OperationRecorder::new(&window, &self.profile, &mut writer, "open");
            match recorder
                .open(&OpenRequest {
                    business_id: Some(BusinessId::parse(business_id).expect("business id")),
                    tool: OperationTool::CliPay,
                    kind: OperationKind::Pay,
                    envelope_xdr: Some("AAAASTORED".to_owned()),
                    intent: IntentSlot::Canonical {
                        intent_digest: [0x6e; 32],
                        intent: serde_json::json!({ "op": "pay" }),
                    },
                    prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
                    rule_ttl_ms: None,
                })
                .expect("open")
            {
                OpenOutcome::New(_) => {}
                other => panic!("a fresh business id opens a new operation: {other:?}"),
            }
        }

        /// [`Self::seed_exposed`] at source sequence `sequence`, so several
        /// retained operations of one source can coexist; with `tombstone`
        /// the operation is cancelled with its hash as its result and
        /// compacted by the library.
        fn seed_at(
            &self,
            business_id: &str,
            n: u8,
            sequence: i64,
            tombstone: bool,
        ) -> crate::common::selection_fixture::Seeded {
            use crate::common::selection_fixture::{SOURCE, Seeded};
            use stellar_agent_core::policy::pin::{self, Pin, PinScope};
            use stellar_agent_core::policy::state_lock::WindowStoreLock;
            use stellar_agent_network::policy_state::{
                AttemptAuthorization, AttemptEnvelope, AttemptRequest, BusinessId, ClearForm,
                DomainBinding, ExposureIdentity, IntentSlot, MintAuthority, MintRequest,
                OpenOutcome, OpenRequest, OperationKind, OperationLink, OperationRecorder,
                OperationResult, OperationState, OperationTool, PolicyAuthorityBinding,
                TransitionEvidence,
            };
            let tx_hash = [n; 32];
            let envelope = [n ^ 0xff; 32];
            let window = self.window();
            std::fs::create_dir_all(window.path().parent().expect("policy directory"))
                .expect("policy directory");
            let scope = PinScope::for_profile(window.path(), &self.profile);
            {
                let lock = WindowStoreLock::acquire_for(
                    window.path(),
                    &self.profile.policy_window_state_key_id,
                )
                .expect("window lock");
                pin::write_for_test(&lock, &scope, &Pin::new(1, [7; 32], [9; 32]).expect("pin"))
                    .expect("write pin");
            }
            let mut writer = stellar_agent_core::audit_log::AuditWriter::open(
                self.root().join(format!("{business_id}.seed.jsonl")),
                None,
            )
            .expect("writer");
            let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("clock");
            let handle = match OperationRecorder::new(&window, &self.profile, &mut writer, "open")
                .open(&OpenRequest {
                    business_id: Some(BusinessId::parse(business_id).expect("business id")),
                    tool: OperationTool::CliPay,
                    kind: OperationKind::Pay,
                    envelope_xdr: Some("AAAASTORED".to_owned()),
                    intent: IntentSlot::Canonical {
                        intent_digest: tx_hash,
                        intent: serde_json::json!({ "op": "pay" }),
                    },
                    prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
                    rule_ttl_ms: None,
                })
                .expect("open")
            {
                OpenOutcome::New(handle) => handle,
                other => panic!("a fresh business id opens a new operation: {other:?}"),
            };
            let mint = MintRequest {
                pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
                intent_digest: Some(tx_hash),
                predecessor: None,
                approval_operation: None,
                chain: self.profile.chain_id,
                consumer: stellar_agent_network::mainnet::MainnetConsumer::CliPay,
                binding: DomainBinding::Transaction {
                    unsigned_envelope_sha256: envelope,
                    tx_hash,
                    source: SOURCE.to_owned(),
                    sequence,
                    max_time: None,
                },
                policy_sequence: 1,
                policy_digest: [7; 32],
                authority: MintAuthority::Policy(PolicyAuthorityBinding {
                    policy_digest: [7; 32],
                    policy_sequence: 1,
                    rule_index: 0,
                    evaluated_at_ms: now_ms,
                    governing_until_ms: now_ms + 600_000,
                    scope: stellar_agent_core::mainnet::decision::AuthorityScope::Classic,
                }),
                chain_deadline_ms: None,
                restriction_end_ms: None,
                authorization_ttl_ms: 60_000,
                bindings: stellar_agent_network::mainnet::digest::BindingFacts {
                    endpoint: None,
                    signer: [2; 32],
                    policy: [3; 32],
                    enablement: [4; 32],
                    witness: None,
                    reservation: None,
                    authority: [7; 32],
                    audit: [8; 32],
                    restriction: None,
                },
                holds: vec![],
                parent: None,
                operation: Some(OperationLink {
                    operation_id: handle.id(),
                    attempt_index: 1,
                }),
                floor: None,
                native_reservation: None,
            };
            let started = OperationRecorder::new(&window, &self.profile, &mut writer, "begin")
                .begin_attempt(
                    &handle,
                    &AttemptRequest {
                        envelope: Some(AttemptEnvelope {
                            xdr: "AAAAENVELOPE".to_owned(),
                            unsigned_envelope_sha256: envelope,
                        }),
                        authorization: AttemptAuthorization::Mint(Box::new(mint.clone())),
                        send_by_ms: u64::MAX,
                    },
                )
                .expect("begin");
            window
                .claim_minted_for_test(
                    &self.profile,
                    &mint,
                    started.minted.as_ref().expect("minted"),
                )
                .expect("claim");
            let mut recorder =
                OperationRecorder::new(&window, &self.profile, &mut writer, "expose");
            recorder
                .expose(
                    handle.id(),
                    started.attempt_index,
                    &ExposureIdentity::Classic {
                        envelope_sha256: envelope,
                        tx_hash,
                        sequence,
                        max_time: 0,
                        receipt: stellar_agent_core::hex::encode(&envelope),
                    },
                    Some(1_000),
                )
                .expect("expose");
            recorder
                .transition(
                    handle.id(),
                    Some(started.attempt_index),
                    OperationState::SentOutcomeUnknown,
                    &TransitionEvidence::default(),
                )
                .expect("unknown");
            if tombstone {
                recorder
                    .transition(
                        handle.id(),
                        Some(started.attempt_index),
                        OperationState::Cancelled,
                        &TransitionEvidence {
                            clear: Some(ClearForm::Untimed),
                            result: Some(OperationResult {
                                tx_hash: Some(tx_hash),
                                ..OperationResult::default()
                            }),
                            ..TransitionEvidence::default()
                        },
                    )
                    .expect("cancel");
            }
            drop(recorder);
            let entry = scope.pin_entry_ref();
            keyring_core::Entry::new(&entry.service, &entry.account)
                .expect("pin entry")
                .delete_credential()
                .expect("remove pin");
            if tombstone {
                self.compact(n);
            }
            Seeded {
                operation_id: Some(handle.id()),
                tx_hash: stellar_agent_core::hex::encode(&tx_hash),
                envelope_hash: stellar_agent_core::hex::encode(&envelope),
                max_time: 0,
            }
        }

        /// The verified window body: the file after its HMAC tag.
        fn window_body(&self) -> Value {
            serde_json::from_slice(&self.window_bytes()[32..]).expect("window body")
        }

        /// The stored provenance of every retained record and tombstone.
        fn stored_provenance(&self) -> Vec<Value> {
            let body = self.window_body();
            ["records", "tombstones"]
                .iter()
                .flat_map(|section| {
                    body["operations"][section]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                })
                .map(|entry| entry["provenance"].clone())
                .collect()
        }

        /// Records an enablement nonce for the profile while its owner key
        /// and signed policy do not load, so its protected settlement
        /// readiness refuses.
        fn break_enablement(&self) {
            let coordinate = stellar_agent_core::profile::schema::mainnet_enablement_entry_ref(
                &self.profile.policy_window_state_key_id,
            );
            keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                .expect("nonce entry")
                .set_password("fixture-nonce")
                .expect("write nonce");
        }

        /// Whether the window still holds the reservation `envelope_hash`.
        fn holds(&self, envelope_hash: &str) -> bool {
            self.window()
                .pending_reservations(&self.profile)
                .expect("window")
                .iter()
                .any(|hold| hold.id == envelope_hash)
        }
    }

    /// Selectors resolve before settlement readiness on both surfaces. On a
    /// protected testnet profile whose enablement nonce exists while its
    /// owner key does not load, so that readiness refuses: missing, malformed,
    /// unknown and mismatched selectors give their selector codes, and a
    /// business id without an exposed hash, a live record or a tombstone,
    /// projects locally; none builds a client, sends a request or writes an
    /// audit row. A protected target with a hash then reaches readiness, whose
    /// refusal the CLI reports before any client while MCP defers its
    /// settlement and answers from cached results; a hash no operation
    /// exposed keeps its primary lookup on both surfaces.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn status_target_precedes_settlement_readiness() {
        use crate::common::selection_fixture::TestnetFixture;
        use crate::test_rpc::clients_built_by;
        let mut fixture = TestnetFixture::new("status-target-first", true).await;
        let exposed = fixture.seed_at("protected-order", 0x21, 101, false);
        let tombstone = fixture.seed_at("compacted-order", 0x22, 102, true);
        fixture.open_unexposed("prepared-order");
        fixture.break_enablement();
        let server = fixture.mcp_server().expect("server");
        let unmanaged = "ab".repeat(32);
        let malformed = "AB".repeat(32);
        let audit = fixture.audit_rows();

        // Selector refusals and local projections: no client, no request.
        for (tx_hash, business_id, expected) in [
            (None, None, Some("validation.usage_error")),
            (
                Some(malformed.as_str()),
                None,
                Some("validation.address_invalid"),
            ),
            (
                None,
                Some("has space"),
                Some("validation.business_id_invalid"),
            ),
            (None, Some("never-opened"), Some("operation.unknown")),
            (
                Some(unmanaged.as_str()),
                Some("never-opened"),
                Some("operation.unknown"),
            ),
            (
                Some(exposed.tx_hash.as_str()),
                Some("compacted-order"),
                Some("validation.usage_error"),
            ),
            (None, Some("prepared-order"), None),
            (None, Some("compacted-order"), None),
        ] {
            let before = fixture.requests().await.len();
            let ((code, cli), built) =
                clients_built_by(fixture.cli_status(tx_hash, business_id, false)).await;
            let ((failed, mcp), mcp_built) =
                clients_built_by(fixture.mcp_status(&server, tx_hash, business_id, false)).await;
            let case = format!("{tx_hash:?} {business_id:?}");
            assert_eq!((built, mcp_built), (0, 0), "{case}: no client is built");
            assert_eq!(fixture.requests().await.len(), before, "{case}: no request");
            match expected {
                Some(code_expected) => {
                    assert_eq!(
                        (code, &cli["error"]["code"]),
                        (1, &serde_json::json!(code_expected)),
                        "{case}: {cli}"
                    );
                    assert_eq!(
                        (failed, &mcp["error"]["code"]),
                        (true, &serde_json::json!(code_expected)),
                        "{case}: {mcp}"
                    );
                }
                None => {
                    assert_eq!((code, failed), (0, false), "{case}: {cli} {mcp}");
                    assert!(cli["data"].get("tx_hash").is_none(), "{case}: {cli}");
                    assert!(cli["data"].get("chain_status").is_none(), "{case}: {cli}");
                    assert!(mcp["data"]["tx_hash"].is_null(), "{case}: {mcp}");
                    assert!(mcp["data"]["chain_status"].is_null(), "{case}: {mcp}");
                    assert_eq!(cli["data"]["operation"], mcp["data"]["operation"], "{case}");
                    assert_eq!(
                        cli["data"]["operation"]["compacted"],
                        business_id == Some("compacted-order"),
                        "{case}: {cli}"
                    );
                }
            }
        }
        assert_eq!(fixture.audit_rows(), audit, "no audit row is written");
        assert!(tombstone.operation_id.is_some());

        // A protected target with a hash reaches readiness: the CLI refuses
        // with the load's code before any client; MCP defers settlement.
        for (tx_hash, business_id) in [
            (None, Some("protected-order")),
            (Some(exposed.tx_hash.as_str()), None),
            (Some(exposed.tx_hash.as_str()), Some("protected-order")),
        ] {
            let before = fixture.requests().await.len();
            let ((code, cli), built) =
                clients_built_by(fixture.cli_status(tx_hash, business_id, false)).await;
            assert_eq!((code, built), (1, 0), "{cli}");
            assert_eq!(cli["error"]["code"], "policy.engine_unavailable", "{cli}");
            let (failed, mcp) = fixture
                .mcp_status(&server, tx_hash, business_id, false)
                .await;
            assert!(!failed, "{mcp}");
            assert_eq!(mcp["data"]["tx_hash"], exposed.tx_hash.as_str(), "{mcp}");
            assert_eq!(mcp["data"]["chain_status"], "UNKNOWN", "{mcp}");
            assert_eq!(fixture.requests().await.len(), before, "no request");
        }

        // A hash no retained operation exposed keeps its primary lookup.
        let before = fixture.requests().await.len();
        let ((code, cli), (failed, mcp)) = testnet_surfaces(&fixture, Some(&unmanaged), None).await;
        assert_eq!((code, failed), (0, false), "{cli} {mcp}");
        for view in [&cli["data"], &mcp["data"]] {
            assert_eq!(view["operation"], Value::Null, "{view}");
            assert!(view["chain_status"].is_string(), "{view}");
        }
        let sent = fixture.requests().await[before..].to_vec();
        assert_eq!(
            sent.iter().filter(|m| *m == "getTransaction").count(),
            2,
            "one lookup per surface: {sent:?}"
        );

        // Switched to standard, the profile cannot pass the protected check,
        // so its protected target is looked up without settlement and without
        // the check: the nonce that refused above refuses nothing now.
        fixture.set_protected(false);
        let before = fixture.requests().await.len();
        let (code, cli) = fixture
            .cli_status(Some(&exposed.tx_hash), None, false)
            .await;
        assert_eq!(code, 0, "{cli}");
        assert_eq!(cli["data"]["chain_status"], "UNKNOWN", "{cli}");
        assert_eq!(fixture.requests().await.len(), before, "no request");
    }

    /// A retained operation keeps its stored opening provenance and its
    /// projection when the profile is switched protected -> standard ->
    /// protected, and standard -> protected -> standard. By business id,
    /// hash and both, with and without a receipt, and for a tombstone, both
    /// surfaces report the same operation each time, the JSON carries no
    /// provenance, the stored provenance is unchanged and nothing is sent. A
    /// protected-origin hash answers UNKNOWN with no request in every state.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn retained_status_survives_disable_reenable() {
        use crate::common::selection_fixture::TestnetFixture;
        for origin in [true, false] {
            let mut fixture =
                TestnetFixture::new(&format!("status-retained-{origin}"), origin).await;
            let with_receipt = fixture.seed_at("receipted-order", 0x31, 201, false);
            let without_receipt = fixture.seed_at("unreceipted-order", 0x32, 202, false);
            let tombstone = fixture.seed_at("retained-tombstone", 0x33, 203, true);
            fixture.seed_receipt(&with_receipt);
            let provenance = fixture.stored_provenance();
            let mut projections: std::collections::BTreeMap<String, Value> =
                std::collections::BTreeMap::new();
            for current in [origin, !origin, origin] {
                fixture.set_protected(current);
                let server = fixture.mcp_server().expect("server");
                for (tx_hash, business_id, name) in [
                    (None, Some("receipted-order"), "receipted-order"),
                    (Some(with_receipt.tx_hash.as_str()), None, "receipted-order"),
                    (
                        Some(with_receipt.tx_hash.as_str()),
                        Some("receipted-order"),
                        "receipted-order",
                    ),
                    (
                        Some(without_receipt.tx_hash.as_str()),
                        None,
                        "unreceipted-order",
                    ),
                    (None, Some("unreceipted-order"), "unreceipted-order"),
                    (Some(tombstone.tx_hash.as_str()), None, "retained-tombstone"),
                    (None, Some("retained-tombstone"), "retained-tombstone"),
                ] {
                    let before = fixture.requests().await.len();
                    let (code, cli) = fixture.cli_status(tx_hash, business_id, false).await;
                    let (failed, mcp) = fixture
                        .mcp_status(&server, tx_hash, business_id, false)
                        .await;
                    let case =
                        format!("origin={origin} current={current} {tx_hash:?} {business_id:?}");
                    assert_eq!((code, failed), (0, false), "{case}: {cli} {mcp}");
                    for view in [&cli["data"], &mcp["data"]] {
                        let operation = &view["operation"];
                        assert!(operation.get("provenance").is_none(), "{case}: {view}");
                        assert_eq!(operation["business_id"], name, "{case}: {view}");
                        let stored = projections
                            .entry(name.to_owned())
                            .or_insert_with(|| operation.clone());
                        assert_eq!(operation, stored, "{case}: identical projection");
                    }
                    if origin && tx_hash.is_some() {
                        assert_eq!(cli["data"]["chain_status"], "UNKNOWN", "{case}: {cli}");
                        assert_eq!(mcp["data"]["chain_status"], "UNKNOWN", "{case}: {mcp}");
                        assert_eq!(fixture.requests().await.len(), before, "{case}: no request");
                    }
                }
            }
            assert_eq!(fixture.stored_provenance(), provenance, "origin={origin}");
            assert!(
                !fixture
                    .requests()
                    .await
                    .iter()
                    .any(|m| m == "sendTransaction"),
                "nothing is sent"
            );
        }
    }

    /// A protected testnet operation with its receipt and authenticated hold
    /// is never reconciled on a primary-only answer: whether the primary
    /// would report SUCCESS, FAILED or NOT_FOUND, under its protected profile
    /// and after a switch to standard, CLI and MCP status send it no request,
    /// report UNKNOWN with the attempt's NeedsEvidence result, keep the hold
    /// and the pending receipt, and `retry_recovery` starts no run. The
    /// ordinary control asks the primary about a standard operation's hash.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn protected_status_never_uses_primary_receipt_reconciliation() {
        use crate::common::selection_fixture::{PRIMARY_HOST, TestnetFixture};
        use wiremock::matchers::{body_partial_json, method};
        use wiremock::{Mock, MockServer};
        {
            let control = TestnetFixture::new("status-primary-control", false).await;
            let ordinary = control.seed_exposed("ordinary-order", 0x41, 0);
            let ((code, cli), (failed, mcp)) =
                testnet_surfaces(&control, Some(&ordinary.tx_hash), None).await;
            assert_eq!((code, failed), (0, false), "{cli} {mcp}");
            let asked = control.requests().await;
            assert_eq!(
                asked.iter().filter(|m| *m == "getTransaction").count(),
                2,
                "the ordinary hash asks the primary on each surface: {asked:?}"
            );
        }
        let mut fixture = TestnetFixture::new("status-primary-protected", true).await;
        let seeded = fixture.seed_exposed("protected-held", 0x42, 0);
        fixture.seed_receipt(&seeded);
        fixture.seed_hold(&seeded, 600_000);
        for status in ["SUCCESS", "FAILED", "NOT_FOUND"] {
            let primary = MockServer::start().await;
            Mock::given(method("POST"))
                .and(body_partial_json(
                    serde_json::json!({ "method": "getTransaction" }),
                ))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                    serde_json::json!({
                        "status": status,
                        "txHash": seeded.tx_hash,
                        "ledger": 1005,
                        "createdAt": "1700000000",
                        "latestLedger": 1006,
                        "oldestLedger": 1,
                    }),
                ))
                .mount(&primary)
                .await;
            let _routes =
                crate::common::mainnet_write::set_test_routes(&[(PRIMARY_HOST, &primary.uri())]);
            for current in [true, false] {
                fixture.set_protected(current);
                let mut profile = fixture.profile.clone();
                profile.rpc_url = primary.uri();
                let server = stellar_agent_mcp::server::WalletServer::new(profile).expect("server");
                for retry in [false, true] {
                    let (code, cli) = fixture.cli_status(Some(&seeded.tx_hash), None, retry).await;
                    let (failed, mcp) = fixture
                        .mcp_status(&server, Some(&seeded.tx_hash), None, retry)
                        .await;
                    let case = format!("{status} current={current} retry={retry}");
                    assert_eq!((code, failed), (0, false), "{case}: {cli} {mcp}");
                    for view in [&cli["data"], &mcp["data"]] {
                        assert_eq!(view["chain_status"], "UNKNOWN", "{case}: {view}");
                        assert_eq!(
                            view["recovery"]["attempts"][0]["result"], "NeedsEvidence",
                            "{case}: {view}"
                        );
                        assert_eq!(view["record"]["status"], "pending", "{case}: {view}");
                        assert_eq!(view["record"]["reservation_open"], true, "{case}: {view}");
                        assert_eq!(
                            view["reservation"]["envelope_hash"],
                            seeded.envelope_hash.as_str(),
                            "{case}: {view}"
                        );
                    }
                    assert!(
                        fixture.holds(&seeded.envelope_hash),
                        "{case}: the hold stays"
                    );
                    let record = &fixture.window_body()["operations"]["records"][0];
                    assert_eq!(record["state"], "sent_outcome_unknown", "{case}");
                    assert!(
                        record["attempts"][0].get("recovery_run").is_none(),
                        "{case}: no recovery run: {record}"
                    );
                }
            }
            assert_eq!(
                crate::test_rpc::methods(&primary).await,
                Vec::<String>::new(),
                "{status}: the primary is never asked"
            );
        }
        assert_eq!(
            fixture
                .receipts()
                .get(&seeded.envelope_hash)
                .expect("receipt")
                .expect("present")
                .status,
            stellar_agent_core::profile::receipt::ReceiptStatus::Pending
        );
    }

    /// Both status adapters and the dispatch pass delegate to the one
    /// security selection: a CLI and an MCP lookup of a hash each make
    /// exactly two selections (readiness and lookup), a business id without
    /// an exposed hash makes none, and the CLI dispatch pass makes one. The
    /// projection keeps its member set, and nothing is signed or sent.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn both_status_adapters_use_one_security_selection() {
        use crate::common::selection_fixture::TestnetFixture;
        use stellar_agent_network::submission_flow::settlement_selections_for_test as selections;
        let fixture = TestnetFixture::new("status-one-selection", false).await;
        let seeded = fixture.seed_exposed("selected-order", 0x51, 0);
        fixture.open_unexposed("unexposed-order");
        let server = fixture.mcp_server().expect("server");

        let before = selections();
        let (code, cli) = fixture.cli_status(Some(&seeded.tx_hash), None, false).await;
        assert_eq!((code, selections() - before), (0, 2), "{cli}");
        let before = selections();
        let (failed, mcp) = fixture
            .mcp_status(&server, Some(&seeded.tx_hash), None, false)
            .await;
        assert_eq!((failed, selections() - before), (false, 2), "{mcp}");
        let before = selections();
        let (code, unexposed) = fixture
            .cli_status(None, Some("unexposed-order"), false)
            .await;
        let (failed, _) = fixture
            .mcp_status(&server, None, Some("unexposed-order"), false)
            .await;
        assert_eq!(
            (code, failed, selections() - before),
            (0, false, 0),
            "{unexposed}"
        );

        let client =
            stellar_agent_network::StellarRpcClient::new(&fixture.server.uri()).expect("client");
        let before = selections();
        crate::commands::submission_record::reconcile_open_reservations(
            &fixture.profile,
            &fixture.name,
            stellar_agent_core::profile::loader::ProfileOrigin::Persisted,
            &client,
            None,
            stellar_agent_core::timefmt::now_unix_ms().expect("clock"),
            Some("selected-order"),
        )
        .await;
        assert_eq!(selections() - before, 1, "the dispatch pass selects once");

        let members = |view: &Value| {
            view["operation"]
                .as_object()
                .map(|object| object.keys().cloned().collect::<Vec<_>>())
                .unwrap_or_default()
        };
        let expected = [
            "approval",
            "attempts",
            "business_id",
            "compacted",
            "hold",
            "last_transition",
            "result",
            "state",
        ];
        for view in [&cli["data"], &mcp["data"], &unexposed["data"]] {
            assert_eq!(members(view), expected, "{view}");
        }
        assert_eq!(cli["data"]["operation"], mcp["data"]["operation"]);
        assert!(
            !fixture
                .requests()
                .await
                .iter()
                .any(|m| m == "sendTransaction"),
            "nothing is sent"
        );
    }

    /// On mainnet the selectors resolve before recovery. A business id
    /// alone, both selectors, and the hash alone report the same stored
    /// operation on both surfaces; the managed attempt's chain status comes
    /// from cached recovery evidence with no request. A mismatched hash and
    /// an unknown business id refuse typed; an unrecorded hash keeps its
    /// lookup and reports `operation: null`.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn status_selector_matrix_mainnet() {
        use crate::commands::pay::tests::mainnet_full as pay;
        use crate::common::mainnet_write_fixture::{
            AGENT_SEED, DESTINATION, ISSUER, Spec, pay_rule,
        };
        use crate::test_rpc::ClassicRpc;
        let agent = stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
        let fixture = Spec::new("status-selectors-mainnet")
            .rules(vec![
                pay_rule("require_approval", ""),
                STATUS_RULE.to_owned(),
            ])
            .primary(ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]))
            .oracle(ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]))
            .build()
            .await;
        let args = pay::mainnet_args(&fixture);
        let business_id = args.business_id.clone().expect("business id");
        let paid = pay::run(&fixture, &args).await;
        assert_eq!(paid.code, 0, "{}", paid.envelope);
        let tx_hash = paid.envelope["data"]["tx_hash"]
            .as_str()
            .expect("hash")
            .to_owned();
        let methods = fixture.primary_methods().await.len();
        let mut operations = Vec::new();
        for (hash, id) in [
            (None, Some(business_id.as_str())),
            (Some(tx_hash.as_str()), Some(business_id.as_str())),
            (Some(tx_hash.as_str()), None),
        ] {
            let ((code, cli), (failed, mcp)) = both_surfaces(&fixture, hash, id).await;
            assert_eq!((code, failed), (0, false), "{cli} {mcp}");
            assert_eq!(cli["data"]["operation"], mcp["data"]["operation"], "parity");
            for view in [&cli["data"], &mcp["data"]] {
                assert_eq!(view["tx_hash"], tx_hash.as_str(), "{view}");
                assert_eq!(view["chain_status"], "UNKNOWN", "cached evidence: {view}");
                assert_eq!(view.get("business_id").and_then(|v| v.as_str()), id);
                assert!(
                    view["operation"].is_object() && view["operation"].get("provenance").is_none(),
                    "status JSON carries no provenance member: {view}"
                );
            }
            operations.push(cli["data"]["operation"].clone());
        }
        assert_eq!(
            fixture.primary_methods().await.len(),
            methods,
            "a managed attempt sends no lookup for its hash"
        );
        let operation = &operations[0];
        assert!(operations.iter().all(|other| other == operation));
        assert_eq!(operation["business_id"], business_id.as_str());
        assert_eq!(operation["state"], "sent_outcome_unknown");
        assert_eq!(operation["compacted"], false);
        assert_eq!(operation["attempts"][0]["tx_hash"], tx_hash.as_str());
        assert_eq!(
            operation["attempts"][0]["auth_entry_sha256"],
            serde_json::Value::Null
        );
        assert_eq!(
            operation["hold"],
            serde_json::json!({"held": false}),
            "a criteria-free rule holds no bucket: {operation}"
        );

        let other = "cd".repeat(32);
        for (hash, id, expected) in [
            (
                Some(other.as_str()),
                Some(business_id.as_str()),
                "validation.usage_error",
            ),
            (None, Some("never-opened"), "operation.unknown"),
        ] {
            let ((code, cli), (failed, mcp)) = both_surfaces(&fixture, hash, id).await;
            assert_eq!(
                (code, &cli["error"]["code"]),
                (1, &serde_json::json!(expected))
            );
            assert_eq!(
                (failed, &mcp["error"]["code"]),
                (true, &serde_json::json!(expected))
            );
        }
        assert_eq!(
            fixture.primary_methods().await.len(),
            methods,
            "refusals read no network"
        );

        // Adjacent wallet-owned non-operation receipt must report UNKNOWN
        // without a primary lookup, while the genuinely unrecorded hash next
        // to it keeps its primary lookup.
        let orphan_tx = "ef".repeat(32);
        let orphan_env = "fe".repeat(32);
        let receipts =
            stellar_agent_core::profile::receipt::ReceiptStore::open(fixture.name).expect("store");
        receipts
            .begin_submission(
                stellar_agent_core::profile::receipt::PairExclusionPolicy::Ordinary,
                &orphan_env,
                &orphan_tx,
                &agent,
                102,
                0,
                1_000,
            )
            .expect("seed orphan receipt");
        receipts.mark_submitted(&orphan_env).expect("mark orphan");
        let ((code, cli), (failed, mcp)) = both_surfaces(&fixture, Some(&orphan_tx), None).await;
        assert_eq!((code, failed), (0, false), "{cli} {mcp}");
        for view in [&cli["data"], &mcp["data"]] {
            assert_eq!(view["tx_hash"], orphan_tx.as_str(), "{view}");
            assert_eq!(view["chain_status"], "UNKNOWN", "{view}");
            assert!(view["ledger"].is_null(), "{view}");
            assert_eq!(
                view.get("operation"),
                Some(&serde_json::Value::Null),
                "{view}"
            );
        }
        assert_eq!(
            fixture.primary_methods().await.len(),
            methods,
            "wallet-owned orphan receipt sends no primary lookup"
        );

        let ((code, cli), (failed, mcp)) = both_surfaces(&fixture, Some(&other), None).await;
        assert_eq!((code, failed), (0, false), "{cli} {mcp}");
        for view in [&cli["data"], &mcp["data"]] {
            assert_eq!(
                view.get("operation"),
                Some(&serde_json::Value::Null),
                "{view}"
            );
            assert_eq!(view["chain_status"], "SUCCESS", "{view}");
        }
        let sent = fixture.primary_methods().await[methods..].to_vec();
        assert_eq!(
            sent.iter()
                .filter(|method| *method == "getTransaction")
                .count(),
            2,
            "an unrecorded hash keeps one lookup per surface: {sent:?}"
        );
    }

    /// The envelope hash of the hold the settlement tests seed.
    #[cfg(feature = "mainnet-write")]
    const SEEDED_HOLD: &str = "a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7";
    /// The transaction hash of the hold the settlement tests seed.
    #[cfg(feature = "mainnet-write")]
    const SEEDED_TX: &str = "b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8";

    /// A mainnet fixture whose policy allows the status tool, with an
    /// expired hold seeded, and `pre_enable` applied when `enabled` is false.
    #[cfg(feature = "mainnet-write")]
    async fn settlement_fixture(
        name: &'static str,
        enabled: bool,
    ) -> crate::common::mainnet_write_fixture::MainnetFixture {
        use crate::common::mainnet_write_fixture::{
            AGENT_SEED, DESTINATION, ISSUER, Spec, pay_rule,
        };
        use crate::test_rpc::ClassicRpc;
        let agent = stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
        let mut spec = Spec::new(name)
            .rules(vec![
                pay_rule("require_approval", ""),
                STATUS_RULE.to_owned(),
            ])
            .primary(ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]))
            .oracle(ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER]));
        if !enabled {
            spec = spec.pre_enable();
        }
        let fixture = spec.build().await;
        fixture.seed_expired_hold(SEEDED_HOLD, SEEDED_TX);
        fixture
    }

    /// The envelope hash of the second hold the restored half seeds.
    #[cfg(feature = "mainnet-write")]
    const SECOND_HOLD: &str = "c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9";
    /// The transaction hash of the second hold.
    #[cfg(feature = "mainnet-write")]
    const SECOND_TX: &str = "d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0";

    /// Whether the stored window still holds the seeded reservation.
    #[cfg(feature = "mainnet-write")]
    fn holds_seeded(fixture: &crate::common::mainnet_write_fixture::MainnetFixture) -> bool {
        holds(fixture, SEEDED_HOLD)
    }

    /// Whether the stored window still holds the reservation `id`.
    #[cfg(feature = "mainnet-write")]
    fn holds(fixture: &crate::common::mainnet_write_fixture::MainnetFixture, id: &str) -> bool {
        super::PersistedWindowStore::for_profile(fixture.name)
            .pending_reservations(&fixture.profile())
            .expect("window")
            .iter()
            .any(|hold| hold.id == id)
    }

    /// The startup MCP server of `fixture`, routed to its endpoints.
    #[cfg(feature = "mainnet-write")]
    fn status_server(
        fixture: &crate::common::mainnet_write_fixture::MainnetFixture,
    ) -> stellar_agent_mcp::server::WalletServer {
        use crate::common::mainnet_write_fixture::{ORACLE_HOST, PRIMARY_HOST};
        stellar_agent_mcp::server::WalletServer::new_with_selection_and_routes_for_test(
            fixture.profile(),
            stellar_agent_core::profile::name::ProfileNameSource::Flag,
            &stellar_agent_core::profile::schema::default_profile_dir().expect("profile dir"),
            &[
                (PRIMARY_HOST, &fixture.primary.uri()),
                (ORACLE_HOST, &fixture.oracle.uri()),
            ],
        )
        .expect("server")
    }

    /// Runs `tx status` on the seeded hold.
    #[cfg(feature = "mainnet-write")]
    async fn cli_status(
        fixture: &crate::common::mainnet_write_fixture::MainnetFixture,
    ) -> (i32, serde_json::Value) {
        cli_status_of(fixture, SEEDED_TX).await
    }

    /// Runs `tx status` on `tx_hash`.
    #[cfg(feature = "mainnet-write")]
    async fn cli_status_of(
        fixture: &crate::common::mainnet_write_fixture::MainnetFixture,
        tx_hash: &str,
    ) -> (i32, serde_json::Value) {
        crate::common::render::take_rendered_for_test();
        let code = super::run(&super::StatusArgs {
            tx_hash: Some(tx_hash.to_owned()),
            business_id: None,
            profile: Some(fixture.name.to_owned()),
            output: stellar_agent_core::envelope::OutputFormat::Json,
            retry_recovery: false,
        })
        .await;
        (code, crate::test_rpc::last_rendered())
    }

    /// Calls `stellar_transaction_status` on `tx_hash` and returns the error
    /// flag with the envelope.
    #[cfg(feature = "mainnet-write")]
    async fn mcp_status(
        server: &stellar_agent_mcp::server::WalletServer,
        tx_hash: &str,
    ) -> (bool, serde_json::Value) {
        let result = server
            .call_stellar_transaction_status(
                stellar_agent_mcp::server::StellarTransactionStatusArgs {
                    chain_id: "stellar:mainnet".to_owned(),
                    tx_hash: Some(tx_hash.to_owned()),
                    business_id: None,
                    retry_recovery: false,
                },
            )
            .await
            .expect("tool result");
        let text = &result.content[0].as_text().expect("text").text;
        (
            result.is_error == Some(true),
            serde_json::from_str(text).expect("envelope"),
        )
    }

    /// After the enablement, a stored `oracle_provider_url` moved to another
    /// host, and separately a moved `rpc_url`, refuse `tx status` with the
    /// enablement refusal and the running server's status tool with the
    /// freshness refusal. Neither endpoint receives a request, the expired
    /// hold stays, and no outcome row is written. With the URL put back,
    /// both surfaces settle the hold.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn status_refuses_a_moved_endpoint_before_any_settlement() {
        use crate::common::mainnet_write_fixture::{ORACLE_HOST, PRIMARY_HOST};
        for (name, binding) in [
            ("status-moved-oracle", "on_disk_oracle_host"),
            ("status-moved-primary", "on_disk_host"),
        ] {
            let fixture = settlement_fixture(name, true).await;
            let server = status_server(&fixture);
            let moved = |fixture: &crate::common::mainnet_write_fixture::MainnetFixture,
                         moved: bool| {
                match (binding, moved) {
                    ("on_disk_host", true) => {
                        fixture.set_stored_rpc_url("https://moved-primary.example.invalid");
                    }
                    ("on_disk_host", false) => {
                        fixture.set_stored_rpc_url(&format!("https://{PRIMARY_HOST}"));
                    }
                    (_, true) => {
                        fixture.set_stored_oracle_url("https://moved-oracle.example.invalid");
                    }
                    (_, false) => fixture.set_stored_oracle_url(&format!("https://{ORACLE_HOST}")),
                }
            };
            moved(&fixture, true);
            let primary = fixture.primary_methods().await.len();
            let oracle = fixture.oracle_methods().await.len();
            let audit = fixture.audit_row_count();

            let (code, cli) = cli_status(&fixture).await;
            assert_eq!(code, 1, "{binding}: {cli}");
            assert_eq!(
                cli["error"]["code"], "profile.mainnet_enablement_invalid",
                "{binding}: {cli}"
            );
            let message = cli["error"]["message"].as_str().expect("message");
            assert!(message.ends_with(binding), "{message}");
            let (failed, mcp) = mcp_status(&server, SEEDED_TX).await;
            assert!(failed, "{binding}: {mcp}");
            assert_eq!(
                mcp["error"]["code"], "network.mainnet_write_forbidden",
                "{binding}: {mcp}"
            );

            assert_eq!(fixture.primary_methods().await.len(), primary, "{binding}");
            assert_eq!(fixture.oracle_methods().await.len(), oracle, "{binding}");
            assert!(holds_seeded(&fixture), "{binding}: the hold stays");
            assert_eq!(
                fixture.audit_row_count(),
                audit,
                "{binding}: no outcome row"
            );

            moved(&fixture, false);
            let (code, cli) = cli_status(&fixture).await;
            assert_eq!(code, 0, "{binding} restored: {cli}");
            assert!(
                !holds_seeded(&fixture),
                "{binding} restored: the CLI lookup settles"
            );
            fixture.seed_expired_hold(SECOND_HOLD, SECOND_TX);
            let (failed, mcp) = mcp_status(&server, SECOND_TX).await;
            assert!(!failed, "{binding} restored: {mcp}");
            assert!(
                !holds(&fixture, SECOND_HOLD),
                "{binding} restored: the MCP lookup settles"
            );
        }
    }

    /// A mainnet profile whose signed policy has no `[mainnet]` table holds
    /// no enablement record: `tx status` and the status tool run no
    /// settlement step. The expired hold stays pending, the oracle is not
    /// asked, no outcome row is written, and both interfaces report UNKNOWN
    /// without a primary transaction lookup.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn status_without_an_enablement_record_settles_nothing() {
        let fixture = settlement_fixture("status-no-record", false).await;
        let server = status_server(&fixture);
        let oracle = fixture.oracle_methods().await.len();
        let audit = fixture.audit_row_count();

        let (code, cli) = cli_status(&fixture).await;
        let (failed, mcp) = mcp_status(&server, SEEDED_TX).await;

        assert_eq!(code, 0, "{cli}");
        assert!(!failed, "{mcp}");
        for view in [&cli["data"], &mcp["data"]] {
            assert_eq!(view["tx_hash"], SEEDED_TX, "{view}");
            assert_eq!(view["record"]["status"], "pending", "{view}");
            assert_eq!(view["record"]["reservation_open"], true, "{view}");
            assert_eq!(view["chain_status"], "UNKNOWN", "{view}");
            assert!(view["ledger"].is_null(), "{view}");
        }
        assert!(holds_seeded(&fixture), "the hold stays pending");
        assert_eq!(
            fixture.oracle_methods().await.len(),
            oracle,
            "no oracle request"
        );
        assert_eq!(fixture.audit_row_count(), audit, "no outcome row");
        let asked = fixture.primary_methods().await;
        assert!(
            !asked.iter().any(|method| method == "getTransaction"),
            "wallet-owned status performs no primary lookup: {asked:?}"
        );
    }

    /// Breaks the owner key of `fixture` when `owner_removed` is set, and
    /// otherwise flips one digit of its policy signature.
    #[cfg(feature = "mainnet-write")]
    fn break_policy_load(
        fixture: &crate::common::mainnet_write_fixture::MainnetFixture,
        owner_removed: bool,
    ) {
        if owner_removed {
            fixture.delete_keyring_entry(&fixture.profile().policy_owner_key_id);
        } else {
            fixture.tamper_policy_signature();
        }
    }

    /// On an enabled profile, a signed policy that no longer verifies, and
    /// separately a missing owner key, refuse an exposed-hash `tx status` with
    /// that load's own code (and MCP with its freshness refusal) before any
    /// settlement request. Because authenticated target selection precedes
    /// readiness on both surfaces, an unknown business id (alone or beside
    /// `SEEDED_TX`) still returns `operation.unknown`, and a retained no-hash
    /// operation still returns its local projection on both CLI and MCP.
    /// Neither endpoint receives a request, the expired hold stays, and no
    /// outcome row is written.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn status_refuses_an_unloadable_policy_or_owner_key_with_its_load_code() {
        use stellar_agent_network::policy_state::{
            BusinessId, IntentSlot, OpenOutcome, OpenRequest, OperationKind, OperationRecorder,
            OperationTool,
        };
        for (name, owner_removed, load_code) in [
            (
                "status-tampered-policy",
                false,
                "policy.owner_signature_invalid",
            ),
            ("status-no-owner", true, "policy.engine_unavailable"),
        ] {
            let fixture = settlement_fixture(name, true).await;
            let server = status_server(&fixture);
            let profile = fixture.profile();
            let window = super::PersistedWindowStore::for_profile(fixture.name);
            let writer =
                crate::commands::value_audit::require_value_audit_writer(&profile, fixture.name)
                    .expect("writer");
            {
                let mut guard = writer.lock().expect("writer lock");
                let mut recorder =
                    OperationRecorder::new(&window, &profile, &mut *guard, "open-no-hash");
                let opened = recorder
                    .open(&OpenRequest {
                        business_id: Some(
                            BusinessId::parse("mainnet-no-hash").expect("business id"),
                        ),
                        tool: OperationTool::CliPay,
                        kind: OperationKind::Pay,
                        envelope_xdr: Some("AAAASTORED".to_owned()),
                        intent: IntentSlot::Canonical {
                            intent_digest: [0x44; 32],
                            intent: serde_json::json!({ "op": "pay" }),
                        },
                        prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
                        rule_ttl_ms: None,
                    })
                    .expect("open no-hash mainnet op");
                assert!(matches!(opened, OpenOutcome::New(_)), "{name}: {opened:?}");
            }
            drop(writer);
            break_policy_load(&fixture, owner_removed);
            let primary = fixture.primary_methods().await.len();
            let oracle = fixture.oracle_methods().await.len();
            let audit = fixture.audit_row_count();

            // Unknown business_id alone and beside SEEDED_TX refuse with
            // `operation.unknown` on both CLI and MCP before readiness.
            for tx_hash in [None, Some(SEEDED_TX)] {
                crate::common::render::take_rendered_for_test();
                let cli_code = super::run(&super::StatusArgs {
                    tx_hash: tx_hash.map(str::to_owned),
                    business_id: Some("mainnet-unknown".to_owned()),
                    profile: Some(fixture.name.to_owned()),
                    output: stellar_agent_core::envelope::OutputFormat::Json,
                    retry_recovery: false,
                })
                .await;
                let cli_unknown = crate::test_rpc::last_rendered();
                assert_eq!(cli_code, 1, "{name} {tx_hash:?}: {cli_unknown}");
                assert_eq!(
                    cli_unknown["error"]["code"], "operation.unknown",
                    "{name} {tx_hash:?}: {cli_unknown}"
                );

                let mcp_result = server
                    .call_stellar_transaction_status(
                        stellar_agent_mcp::server::StellarTransactionStatusArgs {
                            chain_id: "stellar:mainnet".to_owned(),
                            tx_hash: tx_hash.map(str::to_owned),
                            business_id: Some("mainnet-unknown".to_owned()),
                            retry_recovery: false,
                        },
                    )
                    .await
                    .expect("mcp unknown result");
                let mcp_unknown: serde_json::Value =
                    serde_json::from_str(&mcp_result.content[0].as_text().expect("text").text)
                        .expect("envelope");
                assert_eq!(
                    mcp_result.is_error,
                    Some(true),
                    "{name} {tx_hash:?}: {mcp_unknown}"
                );
                assert_eq!(
                    mcp_unknown["error"]["code"], "operation.unknown",
                    "{name} {tx_hash:?}: {mcp_unknown}"
                );
            }

            // A stored Mainnet operation with no exposed hash projects locally
            // on both CLI and MCP before readiness.
            crate::common::render::take_rendered_for_test();
            let cli_no_hash_code = super::run(&super::StatusArgs {
                tx_hash: None,
                business_id: Some("mainnet-no-hash".to_owned()),
                profile: Some(fixture.name.to_owned()),
                output: stellar_agent_core::envelope::OutputFormat::Json,
                retry_recovery: false,
            })
            .await;
            let cli_no_hash = crate::test_rpc::last_rendered();
            assert_eq!(cli_no_hash_code, 0, "{name}: {cli_no_hash}");

            let mcp_no_hash_res = server
                .call_stellar_transaction_status(
                    stellar_agent_mcp::server::StellarTransactionStatusArgs {
                        chain_id: "stellar:mainnet".to_owned(),
                        tx_hash: None,
                        business_id: Some("mainnet-no-hash".to_owned()),
                        retry_recovery: false,
                    },
                )
                .await
                .expect("mcp no-hash result");
            let mcp_no_hash: serde_json::Value =
                serde_json::from_str(&mcp_no_hash_res.content[0].as_text().expect("text").text)
                    .expect("envelope");
            assert_ne!(
                mcp_no_hash_res.is_error,
                Some(true),
                "{name}: {mcp_no_hash}"
            );
            for view in [&cli_no_hash["data"], &mcp_no_hash["data"]] {
                assert_eq!(
                    view["operation"]["business_id"], "mainnet-no-hash",
                    "{name}: {view}"
                );
                assert!(view["tx_hash"].is_null(), "{name}: {view}");
                assert!(view["chain_status"].is_null(), "{name}: {view}");
            }

            // Exposed-hash lookup refuses at readiness on both CLI and MCP.
            let (code, cli) = cli_status(&fixture).await;
            assert_eq!(code, 1, "{name}: {cli}");
            assert_eq!(cli["error"]["code"], load_code, "{name}: {cli}");
            let (mcp_failed, mcp) = mcp_status(&server, SEEDED_TX).await;
            assert!(mcp_failed, "{name}: {mcp}");
            assert_eq!(
                mcp["error"]["code"], "network.mainnet_write_forbidden",
                "{name}: {mcp}"
            );

            assert_eq!(fixture.primary_methods().await.len(), primary, "{name}");
            assert_eq!(fixture.oracle_methods().await.len(), oracle, "{name}");
            assert!(holds_seeded(&fixture), "{name}: the hold stays");
            assert_eq!(fixture.audit_row_count(), audit, "{name}: no outcome row");
        }
    }

    /// On an installation that holds no enablement nonce, a signed policy
    /// that no longer verifies, and separately a missing owner key, leave the
    /// profile without an enablement record: `tx status` answers from the
    /// stored state as UNKNOWN, without a primary lookup, and settles nothing.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn status_of_an_unloadable_policy_without_an_enablement_nonce_settles_nothing() {
        for (name, owner_removed) in [
            ("status-no-nonce-tampered", false),
            ("status-no-nonce-no-owner", true),
        ] {
            let fixture = settlement_fixture(name, false).await;
            let server = status_server(&fixture);
            break_policy_load(&fixture, owner_removed);
            let oracle = fixture.oracle_methods().await.len();
            let audit = fixture.audit_row_count();

            let (code, cli) = cli_status(&fixture).await;

            assert_eq!(code, 0, "{name}: {cli}");
            let (failed, mcp) = mcp_status(&server, SEEDED_TX).await;
            assert!(!failed, "{mcp}");
            for view in [&cli["data"], &mcp["data"]] {
                assert_eq!(view["chain_status"], "UNKNOWN", "{view}");
                assert!(view["ledger"].is_null(), "{view}");
            }
            assert_eq!(cli["data"]["record"]["status"], "pending", "{name}: {cli}");
            assert!(holds_seeded(&fixture), "{name}: the hold stays pending");
            assert_eq!(fixture.oracle_methods().await.len(), oracle, "{name}");
            assert_eq!(fixture.audit_row_count(), audit, "{name}: no outcome row");
            let asked = fixture.primary_methods().await;
            assert!(
                !asked.iter().any(|method| method == "getTransaction"),
                "{name}: wallet-owned status performs no primary lookup: {asked:?}"
            );
        }
    }

    /// An unreadable enablement nonce entry does not show that the
    /// installation was never enabled: a signed policy that no longer
    /// verifies refuses `tx status` with that load's code before any client
    /// is built, and the expired hold stays.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn status_of_an_unloadable_policy_with_an_unreadable_nonce_refuses() {
        let fixture = settlement_fixture("status-unreadable-nonce", false).await;
        break_policy_load(&fixture, false);
        let nonce = stellar_agent_core::profile::schema::mainnet_enablement_entry_ref(
            &fixture.profile().policy_window_state_key_id,
        );
        stellar_agent_test_support::keyring_mock::inject_error(
            &nonce.service,
            &nonce.account,
            keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("locked"))),
        )
        .expect("inject");
        let primary = fixture.primary_methods().await.len();
        let oracle = fixture.oracle_methods().await.len();
        let audit = fixture.audit_row_count();

        let (code, cli) = cli_status(&fixture).await;

        assert_eq!(code, 1, "{cli}");
        assert_eq!(
            cli["error"]["code"], "policy.owner_signature_invalid",
            "{cli}"
        );
        assert_eq!(fixture.primary_methods().await.len(), primary);
        assert_eq!(fixture.oracle_methods().await.len(), oracle);
        assert!(holds_seeded(&fixture), "the hold stays");
        assert_eq!(fixture.audit_row_count(), audit, "no outcome row");
    }

    /// A testnet fixture whose policy allows the status tool, with an expired
    /// hold seeded under `SEEDED_HOLD`.
    #[cfg(feature = "mainnet-write")]
    async fn testnet_settlement_fixture(
        name: &'static str,
    ) -> crate::common::mainnet_write_fixture::MainnetFixture {
        use crate::common::mainnet_write_fixture::{
            AGENT_SEED, DESTINATION, ISSUER, Spec, pay_rule,
        };
        use crate::test_rpc::ClassicRpc;
        let agent = stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
        let fixture = Spec::new(name)
            .testnet()
            .rules(vec![
                pay_rule("require_approval", ""),
                STATUS_RULE.to_owned(),
            ])
            .primary(ClassicRpc::testnet(&[&agent, DESTINATION, ISSUER]))
            .build()
            .await;
        fixture.seed_expired_hold(SEEDED_HOLD, SEEDED_TX);
        fixture
    }

    /// On testnet `tx status` needs no enablement: its reconciliation ends
    /// the expired hold.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn testnet_status_settles_without_an_enablement() {
        let fixture = testnet_settlement_fixture("status-testnet-cli").await;

        let (code, cli) = cli_status(&fixture).await;

        assert_eq!(code, 0, "{cli}");
        assert!(!holds_seeded(&fixture), "the reconciliation ends the hold");
    }

    /// On testnet the status tool needs no enablement: its reconciliation
    /// ends the expired hold.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn testnet_status_tool_settles_without_an_enablement() {
        let fixture = testnet_settlement_fixture("status-testnet-mcp").await;
        let server = status_server(&fixture);

        let result = server
            .call_stellar_transaction_status(
                stellar_agent_mcp::server::StellarTransactionStatusArgs {
                    chain_id: "stellar:testnet".to_owned(),
                    tx_hash: Some(SEEDED_TX.to_owned()),
                    business_id: None,
                    retry_recovery: false,
                },
            )
            .await
            .expect("tool result");

        assert_ne!(result.is_error, Some(true), "{result:?}");
        assert!(!holds_seeded(&fixture), "the reconciliation ends the hold");
    }

    #[test]
    fn status_help_names_recovery_retry() {
        let help = parse(&["--help"]).expect_err("help").to_string();
        for phrase in [
            "--retry-recovery",
            "Start one new bounded recovery run",
            "never sends a transaction",
            "`recovery` reports the typed recovery result",
            "it never resubmits",
            "--business-id",
            "both must name the same operation",
        ] {
            assert!(help.contains(phrase), "{phrase}: {help}");
        }
    }

    #[test]
    fn receipt_views_show_every_destination() {
        use stellar_agent_core::profile::receipt::{PaymentDestinations, ReceiptStore};
        for destinations in super::destination_shapes() {
            let dir = tempfile::tempdir().expect("directory");
            let store = ReceiptStore::open_at(dir.path(), "view").expect("receipt store");
            store
                .try_begin_to("a", "b", "", 1, 0, 1, &destinations)
                .expect("claim");
            let receipt = store.get("a").expect("read").expect("receipt");
            let value = serde_json::to_value(
                stellar_agent_network::submission_flow::presentation::present_receipt::<false>(
                    &receipt, false,
                ),
            )
            .expect("view");
            match destinations {
                PaymentDestinations::None => {
                    assert!(value.get("destination").is_none());
                    assert!(value.get("destinations").is_none());
                }
                PaymentDestinations::Single(destination) => {
                    assert_eq!(value["destination"], destination);
                    assert!(value.get("destinations").is_none());
                }
                PaymentDestinations::PerOperation(entries) => {
                    assert_eq!(value["destinations"], serde_json::json!(entries));
                    assert!(value.get("destination").is_none());
                }
            }
        }
    }

    /// The settle path of a committed mainnet payment: a verified policy, a
    /// mainnet enablement, fresh provider hosts, a configured oracle, and a
    /// rule that allows `stellar_transaction_status`. Both endpoints answer
    /// `getTransaction` through a script the test arms after the payment,
    /// and report their latest ledger closed at the wallet clock.
    #[cfg(feature = "mainnet-write")]
    mod settle_path {
        use std::sync::{Arc, Mutex};

        use serde_json::{Value, json};
        use sha2::{Digest as _, Sha256};

        use crate::commands::pay::tests::mainnet_full as pay;
        use crate::common::mainnet_write_fixture::{
            AGENT_SEED, DESTINATION, ISSUER, MainnetFixture, Spec, pay_rule,
        };
        use crate::test_rpc::ClassicRpc;

        /// The `getTransaction` answers of `[primary, oracle]`; `None` keeps
        /// the endpoint's own answer.
        type Answers = Arc<Mutex<[Option<Value>; 2]>>;

        /// The latest ledger the primary reports in its transaction answer.
        const PRIMARY_LATEST: u32 = 2001;
        /// The latest ledger the oracle reports in its transaction answer.
        const ORACLE_LATEST: u32 = 2002;
        /// The including ledger both endpoints report.
        const INCLUDED_LEDGER: u32 = 1005;
        /// The fee the result charges, equal to the envelope's cap.
        const FEE_CHARGED: i64 = 100;
        /// How many seconds before maxTime the including ledger closes.
        const INCLUSION_LEAD_SECS: u64 = 5;

        /// The wallet clock in seconds, fixed or not, as the close time of
        /// each endpoint's latest ledger.
        fn wallet_close_secs() -> u64 {
            stellar_agent_network::clock::now_ms().expect("clock") / 1_000
        }

        /// A mainnet endpoint funding the payment's accounts, with its
        /// latest ledger closed at the wallet clock, answering
        /// `getTransaction` with the armed answer of `role`.
        fn scripted(answers: &Answers, role: usize) -> ClassicRpc {
            let agent =
                stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
            let answers = Arc::clone(answers);
            ClassicRpc::mainnet(&[&agent, DESTINATION, ISSUER])
                .with_close_clock(wallet_close_secs)
                .with_script(move |method, _, _| {
                    if method == "getTransaction" {
                        answers.lock().expect("answers")[role].clone()
                    } else {
                        None
                    }
                })
        }

        /// The canonical transaction answer in the order the recovery
        /// evidence digest serializes it.
        #[derive(serde::Serialize)]
        struct Canonical<'a> {
            status: &'a str,
            ledger: Option<u32>,
            created_at: Option<u64>,
            tx_hash: &'a str,
            envelope_xdr: Option<&'a str>,
            result_xdr: Option<&'a str>,
            latest_ledger: u32,
            oldest_ledger: u32,
        }

        /// A committed mainnet payment whose outcome is unknown, with its
        /// hold open and both endpoint scripts unarmed.
        struct Paid {
            fixture: MainnetFixture,
            answers: Answers,
            tx_hash: String,
            hold: String,
            envelope: String,
            max_time: u64,
        }

        impl Paid {
            async fn new(name: &'static str) -> Self {
                let answers = Answers::default();
                let endpoints = [scripted(&answers, 0), scripted(&answers, 1)];
                let fixture = Spec::new(name)
                    .rules(vec![
                        pay_rule("require_approval", ""),
                        super::STATUS_RULE.to_owned(),
                    ])
                    .primary(endpoints[0].clone())
                    .oracle(endpoints[1].clone())
                    .build()
                    .await;
                let paid = pay::run(&fixture, &pay::mainnet_args(&fixture)).await;
                assert_eq!(paid.code, 0, "{}", paid.envelope);
                let tx_hash = paid.envelope["data"]["tx_hash"]
                    .as_str()
                    .expect("hash")
                    .to_owned();
                let record = fixture.window_body()["operations"]["records"][0].clone();
                assert_eq!(record["state"], "sent_outcome_unknown", "{record}");
                let max_time = record["attempts"][0]["exposure"]["identity"]["classic"]["max_time"]
                    .as_u64()
                    .expect("max time");
                let sent = fixture.sent_envelopes().await;
                assert_eq!(sent.len(), 1, "one send: {sent:?}");
                let holds = super::super::PersistedWindowStore::for_profile(fixture.name)
                    .pending_reservations(&fixture.profile())
                    .expect("window");
                let held: Vec<_> = holds.iter().filter(|h| h.tx_hash == tx_hash).collect();
                assert_eq!(
                    held.len(),
                    1,
                    "the payment holds one reservation: {holds:?}"
                );
                let hold = held[0].id.clone();
                Self {
                    fixture,
                    answers,
                    tx_hash,
                    hold,
                    envelope: sent[0].clone(),
                    max_time,
                }
            }

            /// The first time recovery may decide, maxTime + 6 s, in ms.
            fn due_ms(&self) -> u64 {
                (self.max_time + 6) * 1_000
            }

            /// The close time of the including ledger, in seconds.
            fn included_close_secs(&self) -> u64 {
                self.max_time - INCLUSION_LEAD_SECS
            }

            /// The `getTransaction` requests the oracle has received.
            async fn oracle_reads(&self) -> usize {
                self.fixture
                    .oracle_methods()
                    .await
                    .iter()
                    .filter(|method| *method == "getTransaction")
                    .count()
            }

            /// The requests both endpoints have received.
            async fn requests(&self) -> (usize, usize) {
                (
                    self.fixture.primary_methods().await.len(),
                    self.fixture.oracle_methods().await.len(),
                )
            }

            /// The SUCCESS answer an endpoint reporting `latest` gives.
            fn success(&self, latest: u32) -> Value {
                json!({
                    "status": "SUCCESS",
                    "txHash": self.tx_hash,
                    "ledger": INCLUDED_LEDGER,
                    "createdAt": self.included_close_secs().to_string(),
                    "envelopeXdr": self.envelope,
                    "resultXdr": success_result(),
                    "latestLedger": latest,
                    "oldestLedger": 1,
                })
            }

            /// Arms both endpoints with the same inclusion, differing only in
            /// the latest ledger, and returns the expected evidence digest.
            fn arm_agreeing_success(&self) -> String {
                *self.answers.lock().expect("answers") = [
                    Some(self.success(PRIMARY_LATEST)),
                    Some(self.success(ORACLE_LATEST)),
                ];
                let result = success_result();
                let canonical = |latest_ledger| Canonical {
                    status: "SUCCESS",
                    ledger: Some(INCLUDED_LEDGER),
                    created_at: Some(self.included_close_secs()),
                    tx_hash: &self.tx_hash,
                    envelope_xdr: Some(&self.envelope),
                    result_xdr: Some(&result),
                    latest_ledger,
                    oldest_ledger: 1,
                };
                let bytes =
                    serde_json::to_vec(&[canonical(PRIMARY_LATEST), canonical(ORACLE_LATEST)])
                        .expect("canonical answers");
                stellar_agent_core::hex::encode(&<[u8; 32]>::from(Sha256::digest(bytes)))
            }

            /// Arms the primary with SUCCESS and the oracle with a well-formed
            /// NOT_FOUND whose retained range covers the including ledger.
            fn arm_oracle_not_found(&self) {
                *self.answers.lock().expect("answers") = [
                    Some(self.success(PRIMARY_LATEST)),
                    Some(json!({
                        "status": "NOT_FOUND",
                        "txHash": self.tx_hash,
                        "latestLedger": ORACLE_LATEST,
                        "oldestLedger": 1,
                        "latestLedgerCloseTime": (self.due_ms() / 1_000).to_string(),
                        "oldestLedgerCloseTime": "1",
                    })),
                ];
            }

            /// Whether the pending list still holds the payment's hold.
            fn holds(&self) -> bool {
                super::holds(&self.fixture, &self.hold)
            }

            /// The `operation_transition` rows into `succeeded`.
            fn succeeded_rows(&self) -> Vec<Value> {
                self.fixture
                    .audit_rows("operation_transition")
                    .into_iter()
                    .filter(|row| row["step"] == "succeeded")
                    .collect()
            }

            /// Runs `tx status` on the payment's hash.
            async fn cli(&self) -> (i32, Value) {
                super::cli_status_of(&self.fixture, &self.tx_hash).await
            }

            /// Asserts the settled answer, the one `succeeded` row with the
            /// digest and both ledgers, and the hold's removal.
            fn assert_settled(&self, view: &Value, digest: &str, surface: &str) {
                assert_eq!(view["tx_hash"], self.tx_hash.as_str(), "{surface}: {view}");
                assert_eq!(view["chain_status"], "SUCCESS", "{surface}: {view}");
                assert_eq!(view["ledger"], INCLUDED_LEDGER, "{surface}: {view}");
                assert_eq!(
                    view["record"]["reservation_open"], false,
                    "{surface}: {view}"
                );
                assert_eq!(
                    view["record"]["envelope_hash"],
                    self.hold.as_str(),
                    "{surface}: {view}"
                );
                assert_eq!(view["reservation"], Value::Null, "{surface}: {view}");
                let attempt = &view["recovery"]["attempts"][0];
                assert_eq!(attempt["result"], "Included", "{surface}: {view}");
                assert_eq!(attempt["status"], "Success", "{surface}: {view}");
                let rows = self.succeeded_rows();
                assert_eq!(rows.len(), 1, "{surface}: one succeeded row: {rows:?}");
                let row = &rows[0];
                assert_eq!(row["from_state"], "sent_outcome_unknown", "{row}");
                assert_eq!(row["evidence_digest"], digest, "{row}");
                assert_eq!(row["primary_ledger"], PRIMARY_LATEST, "{row}");
                assert_eq!(row["witness_ledger"], ORACLE_LATEST, "{row}");
                let record = self.fixture.window_body()["operations"]["records"][0].clone();
                assert_eq!(record["state"], "succeeded", "{surface}: {record}");
                assert!(!self.holds(), "{surface}: the hold leaves the pending list");
            }

            /// Asserts an open hold, no `succeeded` row and an answer that
            /// still reports the hold and names `reason` as the cause.
            fn assert_open(&self, view: &Value, surface: &str, reason: &str) {
                assert_eq!(view["chain_status"], "UNKNOWN", "{surface}: {view}");
                assert_eq!(
                    view["record"]["reservation_open"], true,
                    "{surface}: {view}"
                );
                assert_eq!(
                    view["reservation"]["envelope_hash"],
                    self.hold.as_str(),
                    "{surface}: {view}"
                );
                assert_eq!(
                    view["recovery"]["attempts"][0]["result"], "NeedsEvidence",
                    "{surface}: {view}"
                );
                assert_eq!(
                    view["recovery"]["attempts"][0]["reason"], reason,
                    "{surface}: {view}"
                );
                assert!(
                    self.succeeded_rows().is_empty(),
                    "{surface}: no succeeded row"
                );
                let record = self.fixture.window_body()["operations"]["records"][0].clone();
                assert_eq!(
                    record["state"], "sent_outcome_unknown",
                    "{surface}: {record}"
                );
                assert!(self.holds(), "{surface}: the hold stays open");
            }
        }

        /// A successful transaction result charging [`FEE_CHARGED`].
        fn success_result() -> String {
            use stellar_xdr::WriteXdr as _;
            stellar_xdr::TransactionResult {
                fee_charged: FEE_CHARGED,
                result: stellar_xdr::TransactionResultResult::TxSuccess(
                    stellar_xdr::VecM::default(),
                ),
                ext: stellar_xdr::TransactionResultExt::V0,
            }
            .to_xdr_base64(stellar_xdr::Limits::none())
            .expect("result XDR")
        }

        /// After the payment, both endpoints answer the same SUCCESS and
        /// `stellar_transaction_status` at maxTime + 6 s settles it: SUCCESS,
        /// `reservation_open: false`, `reservation: null`, one `succeeded`
        /// transition row with the evidence digest and both ledgers, and the
        /// hold gone from the pending list.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mcp_status_settles_an_agreed_success_at_the_due_time() {
            let paid = Paid::new("settle-mcp").await;
            let server = super::status_server(&paid.fixture);
            let digest = paid.arm_agreeing_success();
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(paid.due_ms());

            let (failed, mcp) = super::mcp_status(&server, &paid.tx_hash).await;

            assert!(!failed, "{mcp}");
            assert_eq!(mcp["ok"], true, "{mcp}");
            assert_eq!(mcp["data"].get("reservation"), Some(&Value::Null), "{mcp}");
            paid.assert_settled(&mcp["data"], &digest, "mcp");
        }

        /// The same settlement through `tx status` with no server.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn cli_status_settles_an_agreed_success_at_the_due_time() {
            let paid = Paid::new("settle-cli").await;
            let digest = paid.arm_agreeing_success();
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(paid.due_ms());

            let (code, cli) = paid.cli().await;

            assert_eq!(code, 0, "{cli}");
            assert_eq!(cli["ok"], true, "{cli}");
            assert!(cli["data"].get("reservation").is_none(), "{cli}");
            paid.assert_settled(&cli["data"], &digest, "cli");
        }

        /// While another writer holds the profile's audit log, `tx status`
        /// at maxTime + 6 s refuses recovery with
        /// `audit.chain_key_unavailable`, logged with `audit.writer_locked`,
        /// exits 0 with UNKNOWN and keeps the hold. After the holder
        /// releases the log, the same command settles it.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn cli_status_with_a_held_audit_writer_refuses_then_settles() {
            let paid = Paid::new("settle-cli-locked").await;
            let digest = paid.arm_agreeing_success();
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(paid.due_ms());
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(paid.fixture.name);
            let holder = crate::commands::value_audit::open_best_effort_audit_writer(
                &paid.fixture.profile(),
                paid.fixture.name,
                crate::common::profile_access::ProfileOrigin::Persisted,
            )
            .expect("the holder opens the audit writer");

            let (capture, guard) = stellar_agent_test_support::WarningCapture::capture(None);
            let (code, cli) = paid.cli().await;
            drop(guard);

            assert_eq!(code, 0, "{cli}");
            assert_eq!(cli["ok"], true, "{cli}");
            assert_eq!(
                cli["data"]["recovery"]["refusal"]["code"], "audit.chain_key_unavailable",
                "{cli}"
            );
            paid.assert_open(&cli["data"], "locked", "RecoveryRequired");
            let seen = capture.seen();
            assert!(
                seen.iter()
                    .any(|fields| fields.values().any(|v| v.contains("audit.writer_locked"))),
                "the refusal names the held lock: {seen:?}"
            );

            drop(holder);
            let (code, cli) = paid.cli().await;
            assert_eq!(code, 0, "{cli}");
            assert_eq!(cli["data"]["recovery"]["refusal"], Value::Null, "{cli}");
            assert!(cli["data"].get("reservation").is_none(), "{cli}");
            paid.assert_settled(&cli["data"], &digest, "released");
        }

        /// One second before maxTime + 6 s neither surface sends a request:
        /// each answers UNKNOWN with `RecoveryRequired`, a targeted status
        /// and maxTime + 6 s as `earliest_retry_ms`, keeps the hold and
        /// writes no `succeeded` row.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn status_before_the_due_time_keeps_the_hold() {
            let paid = Paid::new("settle-early").await;
            let server = super::status_server(&paid.fixture);
            paid.arm_agreeing_success();
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(paid.due_ms() - 1_000);
            let requests = paid.requests().await;

            let (code, cli) = paid.cli().await;
            assert_eq!(code, 0, "{cli}");
            let (failed, mcp) = super::mcp_status(&server, &paid.tx_hash).await;
            assert!(!failed, "{mcp}");

            assert_eq!(
                paid.requests().await,
                requests,
                "no request before the due time"
            );
            for (surface, view) in [("cli", &cli["data"]), ("mcp", &mcp["data"])] {
                paid.assert_open(view, surface, "RecoveryRequired");
                let attempt = &view["recovery"]["attempts"][0];
                assert_eq!(
                    attempt["next_action"], "TargetedStatus",
                    "{surface}: {view}"
                );
                assert_eq!(
                    attempt["earliest_retry_ms"],
                    paid.due_ms(),
                    "{surface}: {view}"
                );
            }
        }

        /// The primary answers SUCCESS and the oracle a NOT_FOUND whose
        /// retained range covers the including ledger: at maxTime + 6 s `tx
        /// status` reads the oracle's answer once, stops on `Disagreement`,
        /// writes no `succeeded` row and keeps the hold.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn cli_status_with_an_absent_oracle_answer_keeps_the_hold() {
            let paid = Paid::new("settle-oracle-absent-cli").await;
            paid.arm_oracle_not_found();
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(paid.due_ms());
            let reads = paid.oracle_reads().await;

            let (code, cli) = paid.cli().await;

            assert_eq!(code, 0, "{cli}");
            assert_eq!(paid.oracle_reads().await, reads + 1, "one oracle read");
            paid.assert_open(&cli["data"], "cli", "Disagreement");
        }

        /// The same disagreement through `stellar_transaction_status` on its
        /// own payment: the tool reads the oracle's answer once, stops on
        /// `Disagreement`, writes no `succeeded` row and keeps the hold.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mcp_status_with_an_absent_oracle_answer_keeps_the_hold() {
            let paid = Paid::new("settle-oracle-absent-mcp").await;
            let server = super::status_server(&paid.fixture);
            paid.arm_oracle_not_found();
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(paid.due_ms());
            let reads = paid.oracle_reads().await;

            let (failed, mcp) = super::mcp_status(&server, &paid.tx_hash).await;

            assert!(!failed, "{mcp}");
            assert_eq!(paid.oracle_reads().await, reads + 1, "one oracle read");
            paid.assert_open(&mcp["data"], "mcp", "Disagreement");
        }

        /// Builds a real mainnet signed classic payment envelope and its digests
        /// for `source` at `sequence` with `max_time`.
        fn signed_classic_for(
            seed: [u8; 32],
            sequence: i64,
            max_time: u64,
        ) -> (String, String, [u8; 32], [u8; 32], [u8; 32], String) {
            use stellar_xdr::{
                DecoratedSignature, Limits, Memo, MuxedAccount, Operation, OperationBody,
                PaymentOp, Preconditions, SequenceNumber, Signature, SignatureHint, TimeBounds,
                TimePoint, Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope,
                Uint256, WriteXdr as _,
            };
            let source_pk = Uint256(
                ed25519_dalek::SigningKey::from_bytes(&seed)
                    .verifying_key()
                    .to_bytes(),
            );
            let source = stellar_strkey::ed25519::PublicKey(source_pk.0)
                .to_string()
                .to_string();
            let dest_pk = Uint256(
                stellar_strkey::ed25519::PublicKey::from_string(DESTINATION)
                    .expect("dest")
                    .0,
            );
            let tx = Transaction {
                source_account: MuxedAccount::Ed25519(source_pk),
                fee: 100,
                seq_num: SequenceNumber(sequence),
                cond: Preconditions::Time(TimeBounds {
                    min_time: TimePoint(0),
                    max_time: TimePoint(max_time),
                }),
                memo: Memo::None,
                operations: vec![Operation {
                    source_account: None,
                    body: OperationBody::Payment(PaymentOp {
                        destination: MuxedAccount::Ed25519(dest_pk),
                        asset: stellar_xdr::Asset::Native,
                        amount: 10_000_000,
                    }),
                }]
                .try_into()
                .expect("ops"),
                ext: TransactionExt::V0,
            };
            let unsigned_env = TransactionEnvelope::Tx(TransactionV1Envelope {
                tx: tx.clone(),
                signatures: Default::default(),
            });
            let unsigned_xdr = unsigned_env
                .to_xdr_base64(Limits::none())
                .expect("unsigned xdr");
            let unsigned_sha =
                stellar_agent_network::operation_entry::unsigned_envelope_sha256(&unsigned_xdr);
            let tx_hash_hex = stellar_agent_network::submit::compute_local_tx_hash_hex(
                &unsigned_env,
                stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
            )
            .expect("tx hash");
            let tx_hash = stellar_agent_core::hex::decode_hex32(&tx_hash_hex).expect("hex");
            let signed_env = TransactionEnvelope::Tx(TransactionV1Envelope {
                tx,
                signatures: vec![DecoratedSignature {
                    hint: SignatureHint([1, 2, 3, 4]),
                    signature: Signature(vec![9_u8; 64].try_into().expect("sig")),
                }]
                .try_into()
                .expect("sigs"),
            });
            let signed_xdr = signed_env
                .to_xdr_base64(Limits::none())
                .expect("signed xdr");
            let signed_sha: [u8; 32] = Sha256::digest(signed_xdr.as_bytes()).into();
            (
                source,
                unsigned_xdr,
                unsigned_sha,
                signed_sha,
                tx_hash,
                signed_xdr,
            )
        }

        /// Public CLI `tx status` and MCP `stellar_transaction_status` recover a
        /// post-sign/pre-receipt claimed authorization owner (`operation: None`)
        /// via verified unsigned identity, project its receipt without inventing
        /// an operation record, and unlock its `(source, sequence)` pair.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mainnet_pair_admission_survives_restart_and_handoff() {
            use stellar_agent_core::mainnet::decision::AuthorityScope;
            use stellar_agent_core::profile::caip2::Caip2;
            use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
            use stellar_agent_network::mainnet::MainnetConsumer;
            use stellar_agent_network::mainnet::digest::BindingFacts;
            use stellar_agent_network::policy_state::{
                DomainBinding, MintAuthority, MintRequest, PolicyAuthorityBinding,
            };

            for use_mcp in [false, true] {
                let label = if use_mcp {
                    "claimed-status-mcp"
                } else {
                    "claimed-status-cli"
                };
                let answers = Answers::default();
                let fixture = Spec::new(label)
                    .rules(vec![pay_rule("allow", ""), super::STATUS_RULE.to_owned()])
                    .primary(scripted(&answers, 0))
                    .oracle(scripted(&answers, 1))
                    .build()
                    .await;
                let base_ms = stellar_agent_core::timefmt::now_unix_ms().expect("now")
                    + crate::common::mainnet_write_fixture::CLOCK_LEAD_MS;
                let clock = stellar_agent_network::clock::set_now_ms_for_test(base_ms);
                let max_time = base_ms / 1_000 + 60;
                let (source, _unsigned_xdr, unsigned_sha, signed_sha, tx_hash, signed_xdr) =
                    signed_classic_for(AGENT_SEED, crate::test_rpc::ACCOUNT_SEQUENCE + 1, max_time);
                let tx_hex = stellar_agent_core::hex::encode(&tx_hash);
                let signed_hex = stellar_agent_core::hex::encode(&signed_sha);

                // Seed a post-sign/pre-receipt Claimed authorization (operation: None, NO receipt!).
                let profile = fixture.profile();
                let window = super::super::PersistedWindowStore::for_profile(fixture.name);
                let pin_path = window.path().to_path_buf();
                let pin_lock =
                    stellar_agent_core::policy::state_lock::WindowStoreLock::acquire_for(
                        &pin_path,
                        &profile.policy_window_state_key_id,
                    )
                    .expect("lock");
                let stellar_agent_core::policy::pin::PinState::Present(pin) =
                    stellar_agent_core::policy::pin::read(
                        &pin_lock,
                        &stellar_agent_core::policy::pin::PinScope::for_profile(
                            &pin_path, &profile,
                        ),
                    )
                    .expect("pin")
                else {
                    panic!("expected pinned policy");
                };
                drop(pin_lock);
                let authority = MintAuthority::Policy(PolicyAuthorityBinding {
                    policy_digest: pin.digest(),
                    policy_sequence: pin.sequence(),
                    rule_index: 0,
                    evaluated_at_ms: base_ms,
                    governing_until_ms: base_ms + 300_000,
                    scope: AuthorityScope::Classic,
                });
                let req = MintRequest {
                    pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
                    intent_digest: None,
                    predecessor: None,
                    approval_operation: None,
                    chain: Caip2::Mainnet,
                    consumer: MainnetConsumer::CliPay,
                    binding: DomainBinding::Transaction {
                        unsigned_envelope_sha256: unsigned_sha,
                        tx_hash,
                        source: source.clone(),
                        sequence: crate::test_rpc::ACCOUNT_SEQUENCE + 1,
                        max_time: Some(max_time),
                    },
                    policy_sequence: pin.sequence(),
                    policy_digest: pin.digest(),
                    authority: authority.clone(),
                    chain_deadline_ms: None,
                    restriction_end_ms: None,
                    authorization_ttl_ms: 60_000,
                    bindings: BindingFacts {
                        endpoint: None,
                        signer: [2; 32],
                        policy: [3; 32],
                        enablement: [4; 32],
                        witness: None,
                        reservation: None,
                        authority: [7; 32],
                        audit: [8; 32],
                        restriction: None,
                    },
                    holds: vec![],
                    parent: None,
                    operation: None,
                    floor: None,
                    native_reservation: None,
                };
                let minted = window.mint_authorization(&profile, &req).expect("mint");
                stellar_agent_network::mainnet::test_support::claim_minted(
                    &window, &profile, &req, &minted,
                )
                .expect("claim");
                assert!(
                    ReceiptStore::open(fixture.name)
                        .expect("rs")
                        .all()
                        .expect("all")
                        .is_empty()
                );

                // Before recovery, distinct B at S+1 refuses with A's tx_hash and owner-only details.
                let mut b_args = pay::mainnet_args(&fixture);
                b_args.memo_text = Some("blocked-by-claimed".to_owned());
                let refused = pay::run(&fixture, &b_args).await;
                assert_eq!(refused.code, 1, "{label}: {}", refused.envelope);
                assert_eq!(
                    refused.envelope["error"]["code"], "submission.tx_already_submitted",
                    "{label}: {}",
                    refused.envelope
                );
                assert_eq!(
                    refused.envelope["error"]["details"]["tx_hash"], tx_hex,
                    "{label}: {}",
                    refused.envelope
                );
                assert!(
                    refused.envelope["error"]["details"]
                        .get("envelope_hash")
                        .is_none()
                );
                assert!(
                    refused.envelope["error"]["details"]
                        .get("earliest_retry_ms")
                        .is_none()
                );

                // At due time with agreeing inclusion, CLI or MCP status recovers the claimed owner!
                clock.set((max_time + 6) * 1_000);
                let agreed = json!({
                    "status": "SUCCESS",
                    "txHash": tx_hex,
                    "ledger": INCLUDED_LEDGER,
                    "createdAt": (max_time - INCLUSION_LEAD_SECS).to_string(),
                    "envelopeXdr": signed_xdr,
                    "resultXdr": success_result(),
                    "latestLedger": PRIMARY_LATEST,
                    "oldestLedger": 1,
                });
                *answers.lock().expect("answers") = [Some(agreed.clone()), Some(agreed)];
                let view = if !use_mcp {
                    let (rc, env) = super::cli_status_of(&fixture, &tx_hex).await;
                    assert_eq!(rc, 0, "{label}: {env}");
                    env["data"].clone()
                } else {
                    let server = super::status_server(&fixture);
                    let (failed, env) = super::mcp_status(&server, &tx_hex).await;
                    assert!(!failed, "{label}: {env}");
                    env["data"].clone()
                };
                assert_eq!(view["chain_status"], "SUCCESS", "{label}: {view}");
                assert_eq!(view["ledger"], INCLUDED_LEDGER, "{label}: {view}");
                // Projected receipt exists and no operation record was fabricated.
                let projected = ReceiptStore::open(fixture.name)
                    .expect("rs")
                    .get(&signed_hex)
                    .expect("get")
                    .expect("projected receipt");
                assert_eq!(projected.status, ReceiptStatus::Success, "{label}");
                assert_eq!(projected.ledger, Some(INCLUDED_LEDGER), "{label}");
                // Fresh independent B now succeeds!
                clock.set(base_ms);
                *answers.lock().expect("answers") = [None, None];
                let mut b_ok_args = pay::mainnet_args(&fixture);
                b_ok_args.memo_text = Some("after-claimed-recovery".to_owned());
                let ok = pay::run(&fixture, &b_ok_args).await;
                assert_eq!(ok.code, 0, "{label}: {}", ok.envelope);
            }
        }

        /// A mainnet payment's operation that checked recovery settled, then
        /// the library compacted past its terminal retention, is selected
        /// as a tombstone by its hash alone and with its business id. Both
        /// surfaces of the settling lookup of the enabled profile, and the
        /// CLI's unsettled lookup after the installation loses its enablement
        /// nonce and owner key, report `UNKNOWN` with the compacted
        /// projection, no recovery object and no primary or oracle request.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mainnet_tombstone_status_sends_no_primary_request() {
            let paid = Paid::new("status-tombstone").await;
            let business_id = paid.fixture.window_body()["operations"]["records"][0]["business_id"]
                .as_str()
                .expect("business id")
                .to_owned();
            let digest = paid.arm_agreeing_success();
            {
                let _clock = stellar_agent_network::clock::set_now_ms_for_test(paid.due_ms());
                let (code, cli) = paid.cli().await;
                assert_eq!(code, 0, "{cli}");
                paid.assert_settled(&cli["data"], &digest, "cli");
            }
            *paid.answers.lock().expect("answers") = [None, None];
            {
                let later = paid.due_ms()
                    + stellar_agent_network::policy_state::operations::TERMINAL_RETENTION_MS
                    + 1_000;
                let _clock = stellar_agent_network::clock::set_now_ms_for_test(later);
                let profile = paid.fixture.profile();
                let writer = crate::commands::value_audit::require_value_audit_writer(
                    &profile,
                    paid.fixture.name,
                )
                .expect("audit writer");
                let mut locked = writer.lock().expect("writer");
                let window = super::super::PersistedWindowStore::for_profile(paid.fixture.name);
                use stellar_agent_network::policy_state::{
                    BusinessId, IntentSlot, OpenRequest, OperationKind, OperationTool,
                };
                stellar_agent_network::policy_state::OperationRecorder::new(
                    &window,
                    &profile,
                    &mut *locked,
                    "compact",
                )
                .open(&OpenRequest {
                    business_id: Some(BusinessId::parse("compaction-step").expect("id")),
                    tool: OperationTool::CliPay,
                    kind: OperationKind::Pay,
                    envelope_xdr: Some("AAAASTORED".to_owned()),
                    intent: IntentSlot::Canonical {
                        intent_digest: [0x6c; 32],
                        intent: json!({ "op": "pay" }),
                    },
                    prepared_decision: Some(json!({ "decision": "allow" })),
                    rule_ttl_ms: None,
                })
                .expect("compacting write");
            }
            let body = paid.fixture.window_body();
            let tombstones = body["operations"]["tombstones"].clone();
            assert!(
                tombstones.as_array().is_some_and(|all| all
                    .iter()
                    .any(|t| t["business_id"] == business_id.as_str())),
                "the library compacted the settled record: {body}"
            );
            let assert_tombstone = |view: &Value, case: &str| {
                assert_eq!(view["operation"]["compacted"], true, "{case}: {view}");
                assert_eq!(view["operation"]["state"], "succeeded", "{case}: {view}");
                assert!(view.get("recovery").is_none(), "{case}: {view}");
            };
            let mut answers = Vec::new();
            for id in [None, Some(business_id.as_str())] {
                let before = paid.requests().await;
                let ((code, cli), (failed, mcp)) =
                    super::both_surfaces(&paid.fixture, Some(&paid.tx_hash), id).await;
                let case = format!("settling {id:?}");
                assert_eq!((code, failed), (0, false), "{case}: {cli} {mcp}");
                for view in [&cli["data"], &mcp["data"]] {
                    assert_tombstone(view, &case);
                    answers.push(view["chain_status"].clone());
                }
                assert_eq!(paid.requests().await, before, "{case}: no request");
            }
            let fixture = &paid.fixture;
            fixture.delete_keyring_entry(
                &stellar_agent_core::profile::schema::mainnet_enablement_entry_ref(
                    &fixture.profile().policy_window_state_key_id,
                ),
            );
            fixture.delete_keyring_entry(&fixture.profile().policy_owner_key_id);
            let before = paid.requests().await;
            let (code, cli) = paid.cli().await;
            assert_eq!(code, 0, "unsettled: {cli}");
            assert_tombstone(&cli["data"], "unsettled");
            answers.push(cli["data"]["chain_status"].clone());
            assert_eq!(paid.requests().await, before, "unsettled: no request");
            assert!(
                answers.iter().all(|answer| answer == &answers[0]),
                "one answer on every surface and lookup: {answers:?}"
            );
            assert_eq!(answers[0], "UNKNOWN", "{answers:?}");
        }

        /// Public CLI `tx status` and MCP `stellar_transaction_status` return
        /// UNKNOWN (never primary SUCCESS) for a wallet-owned legacy orphan
        /// receipt without authenticated recovery material, and release a
        /// `WireRecord`-verified legacy orphan receipt on paired inclusion
        /// without creating a business-operation record.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn legacy_orphan_receipt_checked_recovery_releases_pair() {
            use stellar_agent_core::policy::v1::criteria::state_store::{
                StateKey, WindowEntry, WindowLimit,
            };
            use stellar_agent_core::profile::caip2::Caip2;
            use stellar_agent_core::profile::receipt::{
                PairExclusionPolicy, ReceiptStatus, ReceiptStore,
            };
            use stellar_agent_network::policy_state::{ChainScope, SubmissionHold};

            for use_mcp in [false, true] {
                let label = if use_mcp {
                    "orphan-status-mcp"
                } else {
                    "orphan-status-cli"
                };
                let answers = Answers::default();
                let fixture = Spec::new(label)
                    .rules(vec![pay_rule("allow", ""), super::STATUS_RULE.to_owned()])
                    .primary(scripted(&answers, 0))
                    .oracle(scripted(&answers, 1))
                    .build()
                    .await;
                let base_ms = stellar_agent_core::timefmt::now_unix_ms().expect("now")
                    + crate::common::mainnet_write_fixture::CLOCK_LEAD_MS;
                let clock = stellar_agent_network::clock::set_now_ms_for_test(base_ms);
                let max_time = base_ms / 1_000 + 60;
                let (source, _, _, signed_sha, tx_hash, signed_xdr) =
                    signed_classic_for(AGENT_SEED, crate::test_rpc::ACCOUNT_SEQUENCE + 1, max_time);
                let tx_hex = stellar_agent_core::hex::encode(&tx_hash);
                let signed_hex = stellar_agent_core::hex::encode(&signed_sha);

                // 1. Seed a legacy orphan receipt WITHOUT WireRecord; primary answers SUCCESS,
                //    oracle answers NOT_FOUND -> both report UNKNOWN with no ledger
                //    (omitted by CLI, null by MCP).
                let receipts = ReceiptStore::open(fixture.name).expect("rs");
                receipts
                    .begin_submission(
                        PairExclusionPolicy::Ordinary,
                        &signed_hex,
                        &tx_hex,
                        &source,
                        crate::test_rpc::ACCOUNT_SEQUENCE + 1,
                        max_time,
                        1_000,
                    )
                    .expect("seed orphan");
                receipts.mark_submitted(&signed_hex).expect("submitted");
                let primary_success = json!({
                    "status": "SUCCESS",
                    "txHash": tx_hex,
                    "ledger": INCLUDED_LEDGER,
                    "createdAt": (max_time - INCLUSION_LEAD_SECS).to_string(),
                    "envelopeXdr": signed_xdr,
                    "resultXdr": success_result(),
                    "latestLedger": PRIMARY_LATEST,
                    "oldestLedger": 1,
                });
                let oracle_nf = json!({
                    "status": "NOT_FOUND",
                    "txHash": tx_hex,
                    "latestLedger": ORACLE_LATEST,
                    "oldestLedger": 1,
                });
                *answers.lock().expect("answers") =
                    [Some(primary_success.clone()), Some(oracle_nf)];
                let orphan_view = if !use_mcp {
                    let (rc, env) = super::cli_status_of(&fixture, &tx_hex).await;
                    assert_eq!(rc, 0, "{label}: {env}");
                    env["data"].clone()
                } else {
                    let server = super::status_server(&fixture);
                    let (failed, env) = super::mcp_status(&server, &tx_hex).await;
                    assert!(!failed, "{label}: {env}");
                    env["data"].clone()
                };
                assert_eq!(
                    orphan_view["chain_status"], "UNKNOWN",
                    "{label}: {orphan_view}"
                );
                assert!(orphan_view["ledger"].is_null(), "{label}: {orphan_view}");
                assert_eq!(
                    receipts.get(&signed_hex).expect("get").expect("r").status,
                    ReceiptStatus::Pending,
                    "{label}: primary-only SUCCESS must never finalize orphan receipt"
                );

                // 2. Now attach the authenticated WireRecord (LegacySigned provenance),
                //    advance to due time, and supply agreeing inclusion on both endpoints.
                let profile = fixture.profile();
                let window = super::super::PersistedWindowStore::for_profile(fixture.name);
                let entry = WindowEntry::new(
                    StateKey::new(fixture.name, 1, "native", 86_400),
                    base_ms,
                    10_000_000,
                    WindowLimit::Amount {
                        asset: "native".to_owned(),
                        window: "1d".to_owned(),
                        max_stroops: 10_000_000_000,
                    },
                );
                let hold = SubmissionHold {
                    destinations: Default::default(),
                    chain_scope: ChainScope::for_chain(Caip2::Mainnet),
                    id: signed_hex.clone(),
                    tx_hash: tx_hex.clone(),
                    source: source.clone(),
                    sequence: crate::test_rpc::ACCOUNT_SEQUENCE + 1,
                    max_time,
                    pending_since_ms: base_ms,
                    submission_ledger: 1_000,
                    submission_anchor: None,
                    operator_required: false,
                };
                window
                    .record_pending(&profile, &[entry], &hold)
                    .expect("wire record");

                // Same-pair B still refuses before checked recovery.
                let mut b_refused_args = pay::mainnet_args(&fixture);
                b_refused_args.memo_text = Some("orphan-blocked".to_owned());
                let b_refused = pay::run(&fixture, &b_refused_args).await;
                assert_eq!(b_refused.code, 1, "{label}: {}", b_refused.envelope);
                assert_eq!(
                    b_refused.envelope["error"]["code"], "submission.tx_already_submitted",
                    "{label}: {}",
                    b_refused.envelope
                );

                // At due time with agreeing inclusion, verified LegacySigned recovery unlocks pair!
                clock.set((max_time + 6) * 1_000);
                *answers.lock().expect("answers") =
                    [Some(primary_success.clone()), Some(primary_success)];
                let settled_view = if !use_mcp {
                    let (rc, env) = super::cli_status_of(&fixture, &tx_hex).await;
                    assert_eq!(rc, 0, "{label}: {env}");
                    env["data"].clone()
                } else {
                    let server = super::status_server(&fixture);
                    let (failed, env) = super::mcp_status(&server, &tx_hex).await;
                    assert!(!failed, "{label}: {env}");
                    env["data"].clone()
                };
                assert_eq!(
                    settled_view["chain_status"], "SUCCESS",
                    "{label}: {settled_view}"
                );
                assert_eq!(
                    settled_view["ledger"], INCLUDED_LEDGER,
                    "{label}: {settled_view}"
                );
                assert!(
                    settled_view["operation"].is_null(),
                    "{label}: orphan recovery must not create a business-operation record: {settled_view}"
                );
                let ops_for_orphan = fixture.window_body()["operations"]["records"]
                    .as_array()
                    .map(|recs| {
                        recs.iter()
                            .filter(|r| r.to_string().contains(&tx_hex))
                            .count()
                    })
                    .unwrap_or(0);
                assert_eq!(
                    ops_for_orphan, 0,
                    "{label}: orphan recovery must not create a business-operation record"
                );
                // Fresh independent B at S+1 now succeeds cleanly!
                clock.set(base_ms);
                *answers.lock().expect("answers") = [None, None];
                let mut b_ok_args = pay::mainnet_args(&fixture);
                b_ok_args.memo_text = Some("orphan-released".to_owned());
                let ok = pay::run(&fixture, &b_ok_args).await;
                assert_eq!(ok.code, 0, "{label}: {}", ok.envelope);
            }
        }
    }
}
