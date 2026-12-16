//! `stellar-agent pool list` subcommand.
//!
//! Lists all pool channels with BIP-44 index, G-strkey public key, and the
//! current on-chain sequence number fetched via `fetch_account`.  Reads the
//! pool configuration from the profile TOML (persisted by `pool init`).
//!
//! # Output
//!
//! A JSON envelope whose `data` holds `pool_size`, `channels` and `note`.
//! `--output table` prints one line per channel under a header, then the pool
//! size and the note. A sequence number that could not be read prints as `-`.

use std::io::Write;

use clap::Args;
use serde::{Deserialize, Serialize};
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::{InternalError, WalletError};
use stellar_agent_network::NetworkContext;
use stellar_agent_network::fetch_account;
use stellar_agent_pool::PoolError;

use super::{print_error, print_success};
use crate::common::profile_access::{load_profile_reconciled, profile_access_envelope};
use crate::common::render::escape_for_terminal;
use crate::common::resolve_profile_name;

/// Arguments for `stellar-agent pool list`.
#[derive(Debug, Args)]
pub struct PoolListArgs {
    /// Profile name.
    ///
    /// Defaults to the `STELLAR_AGENT_PROFILE` env var, then `"default"`.
    /// A mainnet profile must be named with this flag.
    #[arg(long, value_name = "NAME")]
    pub profile: Option<String>,

    /// Output format: `json` (default) or `table`.
    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT")]
    pub output: OutputFormat,
}

/// Per-channel entry in the `pool list` output.
#[derive(Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PoolChannelEntry {
    /// BIP-44 derivation index (`m/44'/148'/index'`).
    pub index: u32,
    /// `G...` Stellar strkey (public; no secret).
    pub public_key: String,
    /// Current on-chain sequence number, or `null` if the RPC fetch failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence_number: Option<i64>,
}

/// Result of `pool list`.
#[derive(Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PoolListResult {
    /// Total pool size.
    pub pool_size: usize,
    /// Per-channel entries.
    ///
    /// Sequence numbers are fetched live from the network; `in_flight` is
    /// always `false` in a stateless CLI invocation.  Live per-channel
    /// in-flight status is available from the concurrent-submission allocator.
    pub channels: Vec<PoolChannelEntry>,
    /// Interpretation note.
    ///
    /// Channel sequence numbers reflect the live on-chain state fetched at
    /// list time.  In-flight status reflects the persisted config of a
    /// stateless CLI process — `in_flight: false` does NOT mean "safe to
    /// flood"; live utilisation is tracked by the concurrent-submission
    /// allocator.
    pub note: &'static str,
}

fn pool_err_to_wallet_err(e: &PoolError) -> WalletError {
    WalletError::Internal(InternalError::UnexpectedState {
        detail: e.to_string(),
    })
}

fn render_table(result: &PoolListResult) -> String {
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
    lines.join("\n")
}

/// Runs `stellar-agent pool list`.
///
/// Returns `0` on success, `1` on error.
///
/// # Errors
///
/// Never returns `Err`; errors are captured in the exit code.
///
/// # Panics
///
/// Never panics.
pub async fn run(args: &PoolListArgs) -> i32 {
    run_to(args, &mut std::io::stdout()).await
}

/// [`run`] with its output stream injected, so a test can read the output.
pub(super) async fn run_to(args: &PoolListArgs, out: &mut (dyn Write + Send)) -> i32 {
    // `--profile`, then `STELLAR_AGENT_PROFILE`, then `"default"`.
    let resolved_profile = resolve_profile_name(args.profile.as_deref());
    // Reconciled: a profile file whose owner-key coordinate names a different
    // profile is refused rather than used under this name.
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
        note: "sequence numbers are live on-chain; in_flight status reflects persisted \
               config of a stateless CLI process (live utilisation arrives with the \
               concurrent-submission allocator)",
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
