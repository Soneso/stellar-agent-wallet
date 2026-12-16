//! `stellar-agent smart-account timelock` subcommand group: OZ upgrade timelock.
//!
//! Wraps the off-chain production primitives in
//! `stellar_agent_smart_account::timelock` as CLI verbs for the operator.
//!
//! # Subcommands
//!
//! - [`schedule`]: schedule a timelock operation (proposer role required).
//! - [`cancel`]: cancel a pending operation (canceller role required).
//! - [`execute`]: execute a ready operation (executor role required or open-execution).
//! - [`list_pending`]: list pending operations from the audit log + dual-RPC state.
//!
//! # Dispatch
//!
//! [`TimelockArgs`] is a `clap` [`Args`] struct with a nested [`TimelockSubcommand`]
//! enum. The parent [`super::run`] routes `SmartAccountSubcommand::Timelock(args)` to
//! [`run`], which delegates to the appropriate subcommand handler.
//!
//! # Reference
//!
//! OZ `stellar-governance v0.7.2` `Timelock` trait.

pub mod cancel;
pub mod execute;
pub mod list_pending;
pub mod schedule;

use std::sync::{Arc, Mutex};

use clap::{Args, Subcommand};
use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::WalletError;
use stellar_agent_network::Signer;

use super::common::{
    SignerSourceFlags, WriteEntry, emit_sa_error, open_audit_writer, resolve_signer,
    signing_secondary_rpc_url, write_entry,
};
use crate::common::network::EndpointFlags;
use crate::common::render::render_json;
use crate::common::signer_ceremony::record_mlock_degradation;

/// The setup of a timelock write verb: its write entry, audit writer,
/// secondary endpoint, and signer.
struct SigningEntry {
    entry: WriteEntry,
    audit_writer: Arc<Mutex<AuditWriter>>,
    secondary_rpc_url: String,
    signer: Box<dyn Signer + Send + Sync>,
}

/// Runs the setup of a timelock write verb in order: [`write_entry`]
/// (profile load, halt check, network context, mainnet refusal), the verb's
/// own input check `validate`, the audit writer, the secondary endpoint
/// check before signer-key access, the signer, and its `mlock` degradation
/// row.
///
/// # Errors
///
/// Returns `Err(1)` with the refusal rendered to stdout.
async fn signing_entry<T>(
    profile: Option<&str>,
    flags: EndpointFlags<'_>,
    signer_source: &SignerSourceFlags,
    request_id: &str,
    validate: impl FnOnce() -> Result<T, WalletError>,
) -> Result<(SigningEntry, T), i32> {
    let refuse = |error: WalletError| {
        render_json(&Envelope::<()>::err(&error));
        1
    };
    let entry = write_entry(profile, flags).map_err(refuse)?;
    let checked = validate().map_err(refuse)?;
    let (audit_writer, _audit_log_path) =
        open_audit_writer(&entry.profile, entry.origin, &entry.resolved.name).map_err(refuse)?;
    // The signature rests on a second endpoint's ledger observation; a command
    // without one refuses before signer-key access.
    let secondary_rpc_url = signing_secondary_rpc_url(&entry.context)
        .map_err(|e| emit_sa_error(&e))?
        .to_owned();
    let (signer, mlock_degradation) = resolve_signer(
        signer_source,
        &entry.profile,
        &entry.resolved.name,
        "smart-account-write",
    )
    .await
    .map_err(refuse)?;
    record_mlock_degradation(
        &audit_writer,
        mlock_degradation.as_ref(),
        &entry.resolved.name,
        request_id,
    );
    Ok((
        SigningEntry {
            entry,
            audit_writer,
            secondary_rpc_url,
            signer,
        },
        checked,
    ))
}

/// Arguments for the `smart-account timelock` subcommand group.
#[derive(Debug, Args)]
#[non_exhaustive]
pub struct TimelockArgs {
    /// The `timelock` subcommand to run.
    #[command(subcommand)]
    pub subcommand: TimelockSubcommand,
}

/// Subcommands of `stellar-agent smart-account timelock`.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum TimelockSubcommand {
    /// Schedule a timelock operation on the OZ timelock contract.
    ///
    /// Builds and submits a `Timelock::schedule` transaction. The signer must
    /// hold `PROPOSER_ROLE` on the timelock contract. The operation_id salt
    /// is derived non-deterministically (`sha256(request_id || timestamp_nanos)`)
    /// so the salt cannot be predicted before scheduling.
    ///
    /// On success, prints the `operation_id_full_hex` needed for `cancel`/`execute`.
    ///
    /// Emits `SaTimelockScheduled` audit row on success.
    #[command(name = "schedule")]
    Schedule(Box<schedule::ScheduleArgs>),

    /// Cancel a pending timelock operation.
    ///
    /// Submits a `Timelock::cancel` transaction. The signer must hold
    /// `CANCELLER_ROLE` on the timelock contract.
    ///
    /// Cross-confirms the `OperationCancelled` event before returning,
    /// ensuring event-emission integrity.
    ///
    /// Emits `SaTimelockCancelled` audit row on success.
    #[command(name = "cancel")]
    Cancel(Box<cancel::CancelArgs>),

    /// Execute a ready timelock operation.
    ///
    /// Performs a pre-flight dual-RPC `get_operation_state` check
    /// (guards against the ready-window race) before submitting.
    /// Fail-CLOSED if the operation is not `Ready`.
    ///
    /// The signer must hold `EXECUTOR_ROLE` (or open-execution mode must
    /// be enabled on the timelock contract).
    ///
    /// Emits `SaTimelockExecuted` audit row on success.
    #[command(name = "execute")]
    Execute(Box<execute::ExecuteArgs>),

    /// List pending timelock operations for a timelock contract.
    ///
    /// Reads the local audit log for scheduled operations that have no
    /// corresponding cancel or execute row, then cross-confirms each
    /// candidate's state via dual-RPC `get_operation_state` query.
    ///
    /// Read-only: no signing required.
    #[command(name = "list-pending")]
    ListPending(list_pending::ListPendingArgs),
}

/// Runs the `smart-account timelock` subcommand group.
///
/// Dispatches to the appropriate subcommand handler.
///
/// Returns an exit code: `0` on success, `1` on any error.
///
/// # Errors
///
/// Never returns `Err`; errors are captured into the exit code.
///
/// # Panics
///
/// Never panics.
pub async fn run(args: &TimelockArgs) -> i32 {
    match &args.subcommand {
        TimelockSubcommand::Schedule(a) => schedule::run(a).await,
        TimelockSubcommand::Cancel(a) => cancel::run(a).await,
        TimelockSubcommand::Execute(a) => execute::run(a).await,
        TimelockSubcommand::ListPending(a) => list_pending::run(a).await,
    }
}

impl TimelockArgs {
    /// The profile name this invocation operates on, as the selected subcommand
    /// resolves it.
    ///
    /// `None` means the subcommand supplied no name, so
    /// [`resolve_profile_name`](crate::common::resolve_profile_name) falls through
    /// to `STELLAR_AGENT_PROFILE` and then `"default"`, the same fall-through the
    /// subcommand itself performs. The startup advisory consumes this so it scans
    /// the audit log of the profile the command uses.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.subcommand {
            TimelockSubcommand::Schedule(a) => a.profile.as_deref(),
            TimelockSubcommand::Cancel(a) => a.profile.as_deref(),
            TimelockSubcommand::Execute(a) => a.profile.as_deref(),
            TimelockSubcommand::ListPending(a) => a.profile.as_deref(),
        }
    }
}
