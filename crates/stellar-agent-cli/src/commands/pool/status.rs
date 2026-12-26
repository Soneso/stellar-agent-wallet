//! `pool status`: shows from the stored profile whether the pool exists and how large it is.
//!
//! The command asks no endpoint and cannot see what another process does. So `free` always equals
//! `pool_size`, and `in_flight` is always 0. For a pending creation it also reads the receipt of
//! the sent attempt, if recorded.

use std::io::Write;

use clap::Args;
use serde::Serialize;
use stellar_agent_core::envelope::OutputFormat;
use stellar_agent_core::profile::name::shell_word;
use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
use stellar_agent_core::profile::schema::PoolInitialization;

use super::{init::resume_command, print_error};
use crate::common::help;
use crate::common::profile_access::{load_profile_reconciled, profile_access_envelope};
use crate::common::render::{escape_for_terminal, field_lines, print_success};
use crate::common::resolve_profile_name;

#[derive(Debug, Args)]
pub(super) struct PoolStatusArgs {
    #[arg(long, value_name = "NAME", help = help::PROFILE)]
    pub(super) profile: Option<String>,

    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT", help = help::OUTPUT)]
    pub(super) output: OutputFormat,
}

#[derive(Debug, Serialize)]
struct PoolStatusResult {
    initialised: bool,
    /// The unfinished creation, with the command that resumes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pending: Option<serde_json::Value>,
    pool_size: usize,
    free: usize,
    /// Always 0. It does not say that no other process has a submission in flight.
    in_flight: usize,
    /// Tells the reader that `free` and `in_flight` are not live counts.
    note: &'static str,
}

/// The command with which the operator states that the pending creation did not take effect.
///
/// `pool init --resume` needs that statement before it repeats any sent attempt. The hint appears
/// only for an ambiguous or failed receipt, so its absence does not mean that the statement is not
/// needed. A receipt that cannot be read gives no hint either, and the status is still shown.
fn operator_clear_command(profile_name: &str, pending: &PoolInitialization) -> Option<String> {
    let submission = pending.submission.as_ref()?;
    let receipt = ReceiptStore::open(profile_name)
        .ok()?
        .get(&submission.envelope_hash)
        .ok()??;
    matches!(
        receipt.status,
        ReceiptStatus::Ambiguous | ReceiptStatus::Failed { .. }
    )
    .then(|| {
        format!(
            "stellar-agent tx receipt clear {} --acknowledge --profile {}",
            submission.envelope_hash,
            shell_word(profile_name)
        )
    })
}

fn render_table(result: &PoolStatusResult) -> std::io::Result<String> {
    let mut lines = vec![format!("initialised: {}", result.initialised)];
    if let Some(pending) = &result.pending {
        lines.extend(field_lines("pending", pending));
    }
    lines.push(format!("pool_size: {}", result.pool_size));
    lines.push(format!("free: {}", result.free));
    lines.push(format!("in_flight: {}", result.in_flight));
    lines.push(format!("note: {}", escape_for_terminal(result.note)));
    Ok(lines.join("\n"))
}

/// Runs `pool status` and returns the exit code.
pub(super) async fn run(args: &PoolStatusArgs) -> i32 {
    run_to(args, &mut std::io::stdout()).await
}

/// [`run`] with its output injected, for the tests.
pub(super) async fn run_to(args: &PoolStatusArgs, out: &mut (dyn Write + Send)) -> i32 {
    let resolved_profile = resolve_profile_name(args.profile.as_deref());
    let profile_name = resolved_profile.name.clone();
    // Reconciled, so that a profile file copied from another name is refused.
    let profile = match load_profile_reconciled(&resolved_profile) {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!(error = %e, "profile access refused");
            return print_error(out, &profile_access_envelope(&e), args.output);
        }
    };

    let pending = profile.pool_initialization.as_ref().map(|pending| {
        let mut fields = serde_json::json!({
            "channel_count": pending.channels.len(),
            "tx_hash": pending.submission.as_ref().map(|submission| &submission.tx_hash),
            "seed_ready": pending.seed_ready,
            "resume_with": resume_command(&profile_name)
        });
        if let Some(command) = operator_clear_command(&profile_name, pending)
            && let Some(object) = fields.as_object_mut()
        {
            object.insert("clear_with".to_owned(), command.into());
        }
        fields
    });
    let (initialised, pool_size) = match &profile.pool_config {
        Some(cfg) => (true, cfg.pool_size),
        None => (false, 0),
    };

    let result = PoolStatusResult {
        initialised: initialised && pending.is_none(),
        pending,
        pool_size,
        free: pool_size,
        in_flight: 0,
        note: "free/in_flight reflect the persisted config of a stateless CLI process, \
               not a live allocator; live utilisation arrives with the \
               concurrent-submission allocator",
    };

    print_success(out, result, args.output, render_table)
}
