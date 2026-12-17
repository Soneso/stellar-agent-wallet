//! `stellar-agent balances` subcommand.
//!
//! Displays the native XLM balance and trustlines for a Stellar account. Uses
//! the Stellar RPC `getLedgerEntries` via `stellar_agent_network::read_balances`.
//! Read-only; no signing or key access.
//!
//! Account lookup routes through Stellar RPC.
//!
//! # Output
//!
//! With `--output json` (default): the JSON envelope wrapping an [`AccountView`].
//! With `--output table`: a stable-column-order text table.
//!
//! # Exit codes
//!
//! - 0 on success.
//! - 1 on any [`WalletError`]; the
//!   envelope's `error.code` is the diagnostic.
//! - 1 with `validation.usage_error` when `--account` is omitted: the flag is
//!   required by the argument parser, and no profile supplies a fallback.

use clap::Args;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::{ValidationError, WalletError};
use stellar_agent_network::{
    AccountView, Asset, BalanceReadCompositionError, BalanceReadError, ReadEndpoint, read_balances,
};

use crate::common::network::{EndpointUrlFlag, TESTNET_RPC_URL};
use crate::common::render::{exit_code_after_output, write_envelope, write_table_error};
use crate::render::table::render_balances_table;

/// Arguments for the `balances` subcommand.
#[derive(Debug, Args)]
pub struct BalancesArgs {
    /// Required G-strkey or M-strkey. Reads the G base; JSON echoes the full address.
    #[arg(long, required = true, value_name = "G_OR_M_STRKEY")]
    pub account: String,

    /// Output format: `json` (default) or `table`.
    #[arg(
        long,
        default_value_t = OutputFormat::DEFAULT,
        value_name = "FORMAT"
    )]
    pub output: OutputFormat,

    /// Stellar RPC endpoint URL.
    ///
    /// Defaults to the Stellar testnet RPC.
    /// No profile is consulted; the flag is the only source.
    #[arg(
        long,
        default_value = TESTNET_RPC_URL,
        value_name = "URL",
        value_parser = EndpointUrlFlag
    )]
    pub rpc_url: String,

    /// Assets to query alongside the native XLM balance.
    ///
    /// Format: `CODE:ISSUER` (e.g. `USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN`).
    /// At most 100 raw entries, including repeats and case-insensitive native/XLM aliases.
    /// Native aliases use the account balance. Credit assets the account does not
    /// currently trust are silently omitted from the output.
    ///
    /// Example: `--asset USDC:GA5Z...KZVN --asset EURC:GAQH...KSVN`
    #[arg(long = "asset", value_name = "CODE:ISSUER")]
    pub assets: Vec<String>,
}

/// Runs the `balances` subcommand.
///
/// Fetches the account state from the Stellar RPC endpoint and renders the
/// result according to `args.output`. Writes the rendered output to stdout.
/// Returns an exit code: `0` on success, `1` on any error.
///
/// # Panics
///
/// Only if UUID generation or `serde_json` serialization panics
/// (effectively never in practice).
pub async fn run(args: &BalancesArgs) -> i32 {
    match read_balances(
        ReadEndpoint::Standalone(args.rpc_url.clone()),
        &args.account,
        &args.assets,
        |raw| Asset::parse(raw),
    )
    .await
    {
        Ok(view) => print_success(&view, args.output),
        Err(BalanceReadCompositionError::Validation(error)) => {
            let error: WalletError = match error {
                BalanceReadError::InvalidAccount => {
                    ValidationError::address_argument("--account").into()
                }
                BalanceReadError::AssetLimit { .. } => ValidationError::ConfigInvalid {
                    component: "--asset",
                    reason: error.to_string(),
                }
                .into(),
            };
            print_error(&error, args.output)
        }
        Err(BalanceReadCompositionError::Asset(error)) => print_error(&error, args.output),
        Err(BalanceReadCompositionError::Client(error)) => {
            print_error(&error.into_wallet_error("--rpc-url"), args.output)
        }
        Err(BalanceReadCompositionError::Fetch(error)) => print_error(&error, args.output),
    }
}

/// Writes the account view and returns its output-aware exit code.
fn print_success(view: &AccountView, format: OutputFormat) -> i32 {
    print_success_to(&mut std::io::stdout().lock(), view, format)
}

fn print_success_to(out: &mut dyn std::io::Write, view: &AccountView, format: OutputFormat) -> i32 {
    match format {
        OutputFormat::Table => exit_code_after_output(
            writeln!(out, "{}", render_balances_table(view)).and_then(|()| out.flush()),
            0,
        ),
        _ => write_envelope(out, &Envelope::ok(view), 0),
    }
}

/// Writes `error` and returns exit code 1.
fn print_error(error: &WalletError, format: OutputFormat) -> i32 {
    print_error_to(&mut std::io::stdout().lock(), error, format)
}

fn print_error_to(out: &mut dyn std::io::Write, error: &WalletError, format: OutputFormat) -> i32 {
    match format {
        OutputFormat::Table => {
            exit_code_after_output(print_error_table(out, error.code(), &error.message()), 1)
        }
        _ => write_envelope(out, &Envelope::err(error), 1),
    }
}

fn print_error_table(
    out: &mut dyn std::io::Write,
    code: &str,
    message: &str,
) -> std::io::Result<()> {
    write_table_error(out, code, message, " — ")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]
    use super::*;

    #[tokio::test]
    async fn validation_refusals_construct_no_client() {
        const G: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
        for (account, count) in [("rejected-account", 101), (G, 101), (G, 100)] {
            let args = BalancesArgs {
                account: account.into(),
                assets: vec!["malformed-asset".into(); count],
                rpc_url: "ftp://example.invalid".into(),
                output: OutputFormat::Json,
            };
            let before = stellar_agent_network::client::constructions_on_this_thread();
            assert_eq!(run(&args).await, 1);
            assert_eq!(
                stellar_agent_network::client::constructions_on_this_thread(),
                before
            );
        }
    }

    #[test]
    fn json_output_uses_shared_renderer() {
        use stellar_agent_network::ThresholdsView;
        let value = "value\u{202e}";
        let success = AccountView::new(
            value.into(),
            1,
            0,
            vec![],
            ThresholdsView::new(1, 0, 0, 0),
            vec![],
            None,
            None,
        );
        let failure: WalletError = ValidationError::ConfigInvalid {
            component: "--asset",
            reason: value.to_owned(),
        }
        .into();
        let mut bytes = Vec::new();
        assert_eq!(
            print_success_to(&mut bytes, &success, OutputFormat::Json),
            0
        );
        assert!(String::from_utf8_lossy(&bytes).contains("\\u202e"));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["data"]["account_id"],
            value
        );
        bytes.clear();
        assert_eq!(print_error_to(&mut bytes, &failure, OutputFormat::Json), 1);
        assert!(String::from_utf8_lossy(&bytes).contains("\\u202e"));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["error"]["message"],
            failure.message()
        );
        struct FailedOutput {
            on_flush: bool,
        }
        impl std::io::Write for FailedOutput {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                if self.on_flush {
                    Ok(data.len())
                } else {
                    Err(std::io::ErrorKind::BrokenPipe.into())
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        for on_flush in [false, true] {
            assert_eq!(
                print_success_to(&mut FailedOutput { on_flush }, &success, OutputFormat::Json),
                1
            );
            assert_eq!(
                print_error_to(&mut FailedOutput { on_flush }, &failure, OutputFormat::Json),
                1
            );
        }
    }

    #[test]
    fn table_output_preserves_layout_and_exit_codes() {
        let view = AccountView::new(
            "account".into(),
            1,
            0,
            vec![],
            stellar_agent_network::ThresholdsView::new(1, 0, 0, 0),
            vec![],
            None,
            None,
        );
        let expected = format!("{}\n", render_balances_table(&view));
        let mut bytes = Vec::new();
        assert_eq!(print_success_to(&mut bytes, &view, OutputFormat::Table), 0);
        assert_eq!(bytes, expected.as_bytes());
        bytes.clear();
        let failure: WalletError = ValidationError::address_argument("--account").into();
        assert_eq!(print_error_to(&mut bytes, &failure, OutputFormat::Table), 1);
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            format!(
                "Error: {} — {}\n",
                failure.code(),
                crate::common::render::sanitize_for_table(&failure.message())
            )
        );
        struct Broken;
        impl std::io::Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert_eq!(print_success_to(&mut Broken, &view, OutputFormat::Table), 1);
        assert_eq!(
            print_error_to(
                &mut Broken,
                &ValidationError::address_argument("--account").into(),
                OutputFormat::Table
            ),
            1
        );
    }

    #[test]
    fn table_success_flush_failure_exits_one() {
        let view = AccountView::new(
            "account".into(),
            1,
            0,
            vec![],
            stellar_agent_network::ThresholdsView::new(1, 0, 0, 0),
            vec![],
            None,
            None,
        );
        struct FlushFail;
        impl std::io::Write for FlushFail {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        assert_eq!(
            print_success_to(&mut FlushFail, &view, OutputFormat::Table),
            1
        );
    }

    #[test]
    fn table_error_flush_failure_returns_io_error() {
        let failure: WalletError = ValidationError::address_argument("--account").into();
        struct FlushFail;
        impl std::io::Write for FlushFail {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        assert_eq!(
            print_error_table(&mut FlushFail, "test.code", "message")
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            print_error_to(&mut FlushFail, &failure, OutputFormat::Table),
            1
        );
    }

    #[test]
    fn print_error_table_sanitizes_control_characters() {
        let mut out = Vec::new();
        print_error_table(&mut out, "test.code", "raw\u{1b}[31m\nmessage").unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Error: test.code — raw[31mmessage\n"
        );
    }
}
