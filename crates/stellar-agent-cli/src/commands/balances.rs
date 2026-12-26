//! `stellar-agent balances` subcommand.
//!
//! Displays the native XLM balance and trustlines for a Stellar account. Uses
//! the Stellar RPC `getLedgerEntries` via `stellar_agent_network::read_balances`.
//! Read-only: it signs nothing and reads no signing key.
//!
//! The endpoint is that of the profile that `--profile` or
//! `STELLAR_AGENT_PROFILE` names, whose client can read the key of the endpoint
//! from the keyring. `--rpc-url` replaces the endpoint of a standard testnet
//! profile, and a protected profile refuses it. Without a name the endpoint is
//! `--rpc-url`, else public testnet, and no credential is sent.
//!
//! # Output
//!
//! With `--output json` (default): the JSON envelope wrapping an [`AccountView`].
//! With `--output table`: a stable-column-order text table.
//!
//! # Exit codes
//!
//! - 0 on success.
//! - 1 on any [`WalletError`]; the envelope's `error.code` is the diagnostic.
//! - 1 with `validation.usage_error` when `--account` is omitted: the flag is
//!   required by the argument parser, and no profile supplies a fallback.
//! - 1 when the output cannot be written.

use clap::Args;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::{ValidationError, WalletError};
use stellar_agent_network::{
    AccountView, Asset, BalanceReadCompositionError, BalanceReadError, read_balances,
};

use crate::common::help;
use crate::common::network::{EndpointUrlFlag, read_endpoint};
use crate::common::render::{exit_code_after_output, write_envelope, write_table_error};
use crate::render::table::render_balances_table;

/// Arguments for the `balances` subcommand.
#[derive(Debug, Args)]
pub(crate) struct BalancesArgs {
    /// G or M address to look up; for an M address, its G account.
    #[arg(long, required = true, value_name = "G_OR_M_STRKEY")]
    account: String,

    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT", help = help::OUTPUT)]
    output: OutputFormat,

    #[arg(long, value_name = "NAME", help = help::PROFILE_OF_READ)]
    pub(crate) profile: Option<String>,

    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag, help = help::RPC_URL_OF_READ)]
    rpc_url: Option<String>,

    /// Asset to show next to XLM. Repeat the option for more, up to 100.
    #[arg(long = "asset", value_name = "CODE:ISSUER")]
    assets: Vec<String>,
}

/// Runs the `balances` subcommand.
///
/// Selects the endpoint, fetches the account state from it, and writes the
/// result to stdout in the format of `args.output`. Returns an exit code: `0`
/// on success, `1` on any error.
///
/// # Panics
///
/// Only if the operating system supplies no randomness for the request ID of
/// the envelope.
pub(crate) async fn run(args: &BalancesArgs) -> i32 {
    let endpoint = match read_endpoint(args.profile.as_deref(), args.rpc_url.as_deref()) {
        Ok(endpoint) => endpoint,
        Err(error) => return print_error(&error, args.output),
    };
    match read_balances(endpoint, &args.account, &args.assets, |raw| {
        Asset::parse(raw)
    })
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
            exit_code_after_output(write_table_error(out, error.code(), &error.message()), 1)
        }
        _ => write_envelope(out, &Envelope::err(error), 1),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]
    use super::*;

    const G: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";

    /// Without a profile the checks of the account, the number of assets and
    /// each asset come before the client, whose URL would be refused.
    #[tokio::test]
    #[serial_test::serial]
    async fn validation_refusals_construct_no_client() {
        let _variable = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        for (account, count, code) in [
            ("rejected-account", 101, "validation.address_invalid"),
            (G, 101, "validation.config_invalid"),
            (G, 100, "validation.asset_invalid"),
        ] {
            let args = BalancesArgs {
                account: account.into(),
                assets: vec!["malformed-asset".into(); count],
                profile: None,
                rpc_url: Some("ftp://example.invalid".into()),
                output: OutputFormat::Json,
            };
            let before = stellar_agent_network::client::constructions_on_this_thread();
            assert_eq!(run(&args).await, 1);
            assert_eq!(crate::test_rpc::last_rendered()["error"]["code"], code);
            assert_eq!(
                stellar_agent_network::client::constructions_on_this_thread(),
                before
            );
        }
    }

    /// `--profile` on a mainnet profile reads the key of its endpoint, asks
    /// that endpoint, and prints the balance from there.
    ///
    /// A mainnet endpoint is `https://`, and a routed test client carries no
    /// credential. The first read therefore goes unrouted to a listener without
    /// TLS and shows that the key is read; the second is routed to a mock and
    /// shows the request and the answer.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_mainnet_profile_reads_its_balance_and_the_key_of_its_endpoint() {
        use crate::test_rpc::{
            ClassicRpc, PRIMARY_CREDENTIAL_TOKEN, credential_primary, last_rendered,
        };
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use stellar_agent_core::profile::{
            caip2::MAINNET_PASSPHRASE,
            loader,
            schema::{Profile, ProviderRole},
        };
        use stellar_agent_test_support::keyring_mock::{self, ReadHook};

        let _variable = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let endpoint = stellar_agent_test_support::ConnectionCounter::start().unwrap();
        // `credential_primary` names the entry of a profile `cli-test`, and a
        // mainnet profile loads only with entries of its own name.
        let name = "cli-test";
        let mut profile = Profile::builder_mainnet_named(
            name,
            format!("{}/private-route", endpoint.https_uri()),
            "stellar-agent-signer-cli-test",
            "default",
            "stellar-agent-nonce-cli-test",
            "default",
        )
        .with_noop_engine()
        .build();
        keyring_mock::install().unwrap();
        credential_primary(&mut profile);
        let (entry, _) = profile
            .providers
            .as_ref()
            .unwrap()
            .credential(ProviderRole::Primary)
            .unwrap();
        let key_reads = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&key_reads);
        let _hooks = keyring_mock::hook_reads(vec![ReadHook::new(
            &entry.service,
            &entry.account,
            Arc::new(move || {
                counted.fetch_add(1, Ordering::SeqCst);
            }),
        )])
        .unwrap();
        loader::save_to_dir(name, &profile, &home.path().join("profiles")).unwrap();
        let args = BalancesArgs {
            account: G.into(),
            assets: vec![],
            profile: Some(name.into()),
            rpc_url: None,
            output: OutputFormat::Json,
        };

        assert_eq!(run(&args).await, 1);
        let refused = last_rendered();
        assert_eq!(
            refused["error"]["code"], "network.rpc_unreachable",
            "{refused}"
        );
        for hidden in [PRIMARY_CREDENTIAL_TOKEN, "private-route"] {
            assert!(!refused.to_string().contains(hidden), "{refused}");
        }
        assert_eq!(key_reads.load(Ordering::SeqCst), 1);
        assert!(endpoint.accepted().unwrap() > 0);

        let server = ClassicRpc::on_network(MAINNET_PASSPHRASE, &[G])
            .serve()
            .await;
        let _routes =
            crate::common::protected_write::set_test_routes(&[("127.0.0.1", &server.uri())]);
        assert_eq!(run(&args).await, 0);
        let answered = last_rendered();
        assert_eq!(
            answered["data"]["balances"][0]["balance"], "10000.0000000",
            "{answered}"
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["method"], "getLedgerEntries");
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
            write_table_error(&mut FlushFail, "test.code", "message")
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
    fn write_table_error_sanitizes_control_characters() {
        let mut out = Vec::new();
        write_table_error(&mut out, "test.code", "raw\u{1b}[31m\nmessage").unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Error: test.code — raw[31mmessage\n"
        );
    }
}
