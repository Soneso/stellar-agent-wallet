//! `stellar-agent balances` subcommand.
//!
//! Displays the native XLM balance and trustlines for a Stellar account. Uses
//! the Stellar RPC `getLedgerEntries` via `stellar-agent-network::fetch_account`.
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
    AccountView, Asset, BalanceReadError, ReadEndpoint, build_read_client, fetch_account,
    prepare_balance_assets, validate_balance_read,
};

use crate::common::network::{EndpointUrlFlag, TESTNET_RPC_URL};
use crate::common::render::{sanitize_for_table, write_envelope};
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
/// # Errors
///
/// Never returns an `Err` variant; all errors are captured into the envelope
/// and the exit code; the caller simply exits with the returned integer.
///
/// # Panics
///
/// Only if UUID generation or `serde_json` serialisation panics
/// (effectively never in practice).
pub async fn run(args: &BalancesArgs) -> i32 {
    let account = match validate_balance_read(&args.account, args.assets.len()) {
        Ok(account) => account,
        Err(error) => {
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
            return print_error(&Envelope::err(&error), args.output);
        }
    };
    let mut assets = Vec::with_capacity(args.assets.len());
    for raw in &args.assets {
        match Asset::parse(raw) {
            Ok(asset) => assets.push(asset),
            Err(error) => return print_error(&Envelope::err(&error), args.output),
        }
    }
    let trustline_assets = prepare_balance_assets(assets);
    let client = match build_read_client(ReadEndpoint::Standalone(args.rpc_url.clone())) {
        Ok(client) => client,
        Err(error) => {
            return print_error(
                &Envelope::err(&error.into_wallet_error("--rpc-url")),
                args.output,
            );
        }
    };
    match fetch_account(&client, account.base_account(), &trustline_assets).await {
        Ok(mut view) => {
            account.canonical().clone_into(&mut view.account_id);
            print_success(&Envelope::ok(view), args.output)
        }
        Err(error) => print_error(&Envelope::err(&error), args.output),
    }
}

/// Writes a success envelope and returns its output-aware exit code.
fn print_success(envelope: &Envelope<AccountView>, format: OutputFormat) -> i32 {
    print_success_to(&mut std::io::stdout().lock(), envelope, format)
}

fn print_success_to(
    out: &mut dyn std::io::Write,
    envelope: &Envelope<AccountView>,
    format: OutputFormat,
) -> i32 {
    match format {
        OutputFormat::Table => {
            if let Some(view) = &envelope.data {
                return crate::common::render::exit_code_after_output(
                    writeln!(out, "{}", render_balances_table(view)).and_then(|()| out.flush()),
                    0,
                );
            }
            0
        }
        _ => write_envelope(out, envelope, 0),
    }
}

/// Writes an error envelope and returns exit code 1.
fn print_error(envelope: &Envelope<()>, format: OutputFormat) -> i32 {
    print_error_to(&mut std::io::stdout().lock(), envelope, format)
}

fn print_error_to(
    out: &mut dyn std::io::Write,
    envelope: &Envelope<()>,
    format: OutputFormat,
) -> i32 {
    match format {
        OutputFormat::Table => {
            crate::common::render::exit_code_after_output(print_error_table(out, envelope), 1)
        }
        _ => write_envelope(out, envelope, 1),
    }
}

fn print_error_table(out: &mut dyn std::io::Write, envelope: &Envelope<()>) -> std::io::Result<()> {
    if let Some(err) = &envelope.error {
        writeln!(
            out,
            "Error: {} — {}",
            err.code,
            sanitize_for_table(&err.message)
        )
        .and_then(|()| out.flush())?;
    }
    Ok(())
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
        let success = Envelope::ok(AccountView::new(
            value.into(),
            1,
            0,
            vec![],
            ThresholdsView::new(1, 0, 0, 0),
            vec![],
            None,
            None,
        ));
        let failure = Envelope::<()>::err_raw("test.code", value);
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
            value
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
        let success = Envelope::ok(view);
        let mut bytes = Vec::new();
        assert_eq!(
            print_success_to(&mut bytes, &success, OutputFormat::Table),
            0
        );
        assert_eq!(bytes, expected.as_bytes());
        bytes.clear();
        let mut no_data = success.clone();
        no_data.data = None;
        assert_eq!(
            print_success_to(&mut bytes, &no_data, OutputFormat::Table),
            0
        );
        assert!(bytes.is_empty());
        assert_eq!(
            print_error_to(&mut bytes, &Envelope::ok(()), OutputFormat::Table),
            1
        );
        assert!(bytes.is_empty());
        struct Broken;
        impl std::io::Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert_eq!(
            print_success_to(&mut Broken, &success, OutputFormat::Table),
            1
        );
        assert_eq!(
            print_error_to(
                &mut Broken,
                &Envelope::err_raw("test.code", "message"),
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
        let success = Envelope::ok(view);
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
            print_success_to(&mut FlushFail, &success, OutputFormat::Table),
            1
        );
    }

    #[test]
    fn table_error_flush_failure_returns_io_error() {
        let failure = Envelope::<()>::err_raw("test.code", "message");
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
            print_error_table(&mut FlushFail, &failure)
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
        let envelope = Envelope::<()>::err_raw("test.code", "raw\u{1b}[31m\nmessage");
        let mut out = Vec::new();
        print_error_table(&mut out, &envelope).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Error: test.code — raw[31mmessage\n"
        );
    }
}
