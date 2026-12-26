//! `pool list`: shows the channels of the pool with their current sequence numbers.

use std::io::Write;

use clap::Args;
use serde::Serialize;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_network::NetworkContext;
use stellar_agent_network::fetch_account;
use stellar_agent_pool::PoolError;

use super::{pool_err_to_wallet_err, print_error};
use crate::common::help;
use crate::common::profile_access::{load_profile_reconciled, profile_access_envelope};
use crate::common::render::{escape_for_terminal, print_success};
use crate::common::resolve_profile_name;

#[derive(Debug, Args)]
pub(super) struct PoolListArgs {
    #[arg(long, value_name = "NAME", help = help::PROFILE)]
    pub(super) profile: Option<String>,

    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT", help = help::OUTPUT)]
    pub(super) output: OutputFormat,
}

#[derive(Debug, Serialize)]
struct PoolChannelEntry {
    index: u32,
    public_key: String,
    /// Absent when the account could not be read. The command still succeeds.
    #[serde(skip_serializing_if = "Option::is_none")]
    sequence_number: Option<i64>,
}

#[derive(Debug, Serialize)]
struct PoolListResult {
    pool_size: usize,
    channels: Vec<PoolChannelEntry>,
    note: &'static str,
}

fn render_table(result: &PoolListResult) -> std::io::Result<String> {
    let mut lines = Vec::new();
    if result.channels.is_empty() {
        lines.push("The pool has no channels.".to_owned());
    } else {
        lines.push(format!(
            "{:<5}  {:<56}  sequence_number",
            "index", "public_key"
        ));
        for channel in &result.channels {
            let sequence_number = channel
                .sequence_number
                .map_or_else(|| "-".to_owned(), |n| n.to_string());
            lines.push(format!(
                "{:<5}  {:<56}  {sequence_number}",
                channel.index,
                escape_for_terminal(&channel.public_key)
            ));
        }
    }
    lines.push(format!("pool_size: {}", result.pool_size));
    lines.push(format!("note: {}", escape_for_terminal(result.note)));
    Ok(lines.join("\n"))
}

/// Runs `pool list` and returns the exit code.
pub(super) async fn run(args: &PoolListArgs) -> i32 {
    run_to(args, &mut std::io::stdout()).await
}

/// [`run`] with its output injected, for the tests.
pub(super) async fn run_to(args: &PoolListArgs, out: &mut (dyn Write + Send)) -> i32 {
    let resolved_profile = resolve_profile_name(args.profile.as_deref());
    // Reconciled, so that a profile file copied from another name is refused.
    let profile = match load_profile_reconciled(&resolved_profile) {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!(error = %e, "profile access refused");
            return print_error(out, &profile_access_envelope(&e), args.output);
        }
    };

    let pool_cfg = match &profile.pool_config {
        Some(c) => c,
        None => {
            let err = pool_err_to_wallet_err(&PoolError::NotInitialised);
            return print_error(out, &Envelope::err(&err), args.output);
        }
    };

    let context = NetworkContext::from_profile(&profile);
    let client = match context.primary_client() {
        Ok(c) => c,
        Err(e) => {
            return print_error(out, &Envelope::err(&e), args.output);
        }
    };

    let mut channels: Vec<PoolChannelEntry> = Vec::with_capacity(pool_cfg.channels.len());
    for rec in &pool_cfg.channels {
        let seq = fetch_account(&client, &rec.public_key, &[])
            .await
            .ok()
            .map(|v| v.sequence_number);
        channels.push(PoolChannelEntry {
            index: rec.index,
            public_key: rec.public_key.clone(),
            sequence_number: seq,
        });
    }

    let result = PoolListResult {
        pool_size: pool_cfg.pool_size,
        channels,
        note: "sequence numbers were read from the network just now",
    };

    print_success(out, result, args.output, render_table)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::refusal_log_fixture::{
        ABSENT_PROFILE_MARKER, assert_refusal_omits_requested_profile,
        capture_absent_profile_refusal,
    };

    /// The refusal event for an absent profile names the failure class and
    /// never the requested profile name.
    #[test]
    #[serial_test::serial]
    fn absent_profile_refusal_log_omits_the_requested_name() {
        let args = PoolListArgs {
            profile: Some(ABSENT_PROFILE_MARKER.to_owned()),
            output: OutputFormat::DEFAULT,
        };
        let (code, logs) = capture_absent_profile_refusal(|_| run(&args));
        assert_refusal_omits_requested_profile(code, &logs, "profile access refused");
    }
}
