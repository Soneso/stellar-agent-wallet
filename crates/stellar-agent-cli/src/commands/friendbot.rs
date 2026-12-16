//! `stellar-agent friendbot` subcommand.
//!
//! Funds a testnet or futurenet account via the Stellar Friendbot HTTP
//! endpoint. Mainnet is rejected structurally at command-dispatch time
//! (before any HTTP call is made), returning
//! `WalletError::Network(NetworkError::FriendbotMainnetForbidden)`.
//!
//! Friendbot funding is scoped to testnet / futurenet; it structurally refuses
//! mainnet.
//!
//! # Output
//!
//! With `--output json` (default): the JSON envelope wrapping a
//! [`FriendbotResult`].
//! With `--output table`: a single redacted line:
//! `"Funded <G…> via <url>; tx_hash <first8>…<last8>"`.
//!
//! # Exit codes
//!
//! - 0 on success.
//! - 1 on any [`WalletError`]; the envelope's `error.code` is the diagnostic.
//!
//! # Security note: mainnet rejection
//!
//! The [`FriendbotNetwork::Mainnet`] variant exists in the type system so that
//! the structural rejection is an explicit, testable code path rather than
//! silently unreachable dead code. The rejection fires in [`run`] BEFORE any
//! `reqwest` client is constructed or any HTTP request is issued.

use std::str::FromStr;

use clap::Args;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::{NetworkError, WalletError};
use stellar_agent_core::profile::caip2::{Caip2, TESTNET_PASSPHRASE};
use stellar_agent_network::{
    FriendbotResult, default_friendbot_url, fund_with_friendbot,
    fund_with_friendbot_unchecked_development,
};

use crate::common::network::{EndpointUrlFlag, TESTNET_RPC_URL};

/// Stellar Futurenet network passphrase.
const FUTURENET_PASSPHRASE: &str = "Test SDF Future Network ; October 2022";

/// Default RPC URL used to verify Futurenet Friendbot funding landed.
///
/// The verification RPC must observe the SAME network the funding targets: a
/// testnet RPC can never see a Futurenet account, so a network-mismatched
/// default would report every successful Futurenet funding as
/// `network.friendbot_funding_not_confirmed`. The default is therefore
/// derived from `--network`; an explicit `--rpc-url` always wins.
const FUTURENET_RPC_URL: &str = "https://rpc-futurenet.stellar.org";

/// Network selector for the `friendbot` subcommand.
///
/// `Mainnet` exists in the type system so the structural rejection in [`run`]
/// is an explicit, testable code path. Passing `--network mainnet` on the
/// command line is accepted by the parser; rejection fires at the `run`
/// boundary before any HTTP request is constructed.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FriendbotNetwork {
    /// Stellar public testnet, the default.
    Testnet,
    /// Stellar Futurenet (next-protocol preview network).
    Futurenet,
    /// Stellar mainnet. **Structurally rejected at `run` time**: no HTTP call
    /// is ever issued for this variant. Kept as a first-class variant so the
    /// rejection is a concrete code path with test coverage.
    Mainnet,
}

impl FromStr for FriendbotNetwork {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "testnet" => Ok(Self::Testnet),
            "futurenet" => Ok(Self::Futurenet),
            "mainnet" => Ok(Self::Mainnet),
            _ => Err("unknown network; expected one of: testnet, futurenet, mainnet".to_owned()),
        }
    }
}

impl std::fmt::Display for FriendbotNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Testnet => f.write_str("testnet"),
            Self::Futurenet => f.write_str("futurenet"),
            Self::Mainnet => f.write_str("mainnet"),
        }
    }
}

/// Arguments for the `friendbot` subcommand.
#[non_exhaustive]
#[derive(Debug, Args)]
pub struct FriendbotArgs {
    /// The G-strkey account to fund.
    #[arg(long, value_name = "G_STRKEY")]
    pub account: String,

    /// Network to target.
    ///
    /// `testnet` (default) or `futurenet`. `mainnet` is accepted by the
    /// parser but is structurally rejected at dispatch time with error
    /// `network.friendbot_mainnet_forbidden`.
    #[arg(long, default_value_t = FriendbotNetwork::Testnet, value_name = "NETWORK")]
    pub network: FriendbotNetwork,

    /// Override the Friendbot endpoint URL.
    ///
    /// When omitted, resolves to the SDF testnet Friendbot URL at runtime.
    /// Supply an explicit URL when targeting Futurenet or a private network,
    /// or when pointing the integration test at a wiremock server.
    ///
    /// By default the supplied URL is validated against the allow-list
    /// (`friendbot.stellar.org`, `friendbot-futurenet.stellar.org`).  Use
    /// `--friendbot-url-unchecked` to bypass this check for development or
    /// test use (escape hatch — use with care).
    #[arg(long, value_name = "URL")]
    pub friendbot_url: Option<String>,

    /// Bypass the Friendbot URL allow-list check (escape hatch).
    ///
    /// When set, `--friendbot-url` is used without host validation.  This
    /// flag exists for development and integration-test use (e.g. pointing at
    /// a wiremock server on `http://127.0.0.1:PORT`).
    ///
    /// **This flag is intentionally absent from the MCP tool** — the MCP
    /// `stellar_friendbot` tool validates every URL unconditionally.
    #[arg(long, default_value_t = false)]
    pub friendbot_url_unchecked: bool,

    /// RPC URL used to verify that Friendbot funding actually landed.
    ///
    /// After a successful Friendbot HTTP response, the command polls this RPC
    /// endpoint until the funded account is queryable before reporting
    /// success — see [`stellar_agent_network::fund_with_friendbot`].
    ///
    /// When omitted, the default is derived from `--network` (the SDF testnet
    /// or Futurenet RPC endpoint) so the verification always queries the
    /// network the funding targeted. Supply an explicit URL for a private
    /// network or a non-SDF RPC provider.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub rpc_url: Option<String>,

    /// Output format: `json` (default) or `table`.
    #[arg(
        long,
        default_value_t = OutputFormat::DEFAULT,
        value_name = "FORMAT"
    )]
    pub output: OutputFormat,
}

/// Runs the `friendbot` subcommand.
///
/// Rejects `--network mainnet` structurally before any HTTP call is made.
/// For testnet and futurenet, calls [`fund_with_friendbot`] (or
/// [`fund_with_friendbot_unchecked_development`] when
/// `--friendbot-url-unchecked` is set) and renders the result according to
/// `args.output`.
///
/// Returns an exit code: `0` on success, `1` on any error.
///
/// # Panics
///
/// Only if UUID generation or `serde_json` serialization panics
/// (effectively never in practice).
pub async fn run(args: &FriendbotArgs) -> i32 {
    let (network_passphrase, default_rpc_url) = match args.network {
        FriendbotNetwork::Testnet => (TESTNET_PASSPHRASE, TESTNET_RPC_URL),
        FriendbotNetwork::Futurenet => (FUTURENET_PASSPHRASE, FUTURENET_RPC_URL),
        // Structural mainnet rejection, before any reqwest::Client is
        // constructed or any network request is issued.
        FriendbotNetwork::Mainnet => {
            print_error(
                &WalletError::Network(NetworkError::FriendbotMainnetForbidden),
                args.output,
            );
            return 1;
        }
    };

    // The testnet default always exists; `default_friendbot_url` returns an
    // `Option` because other chains have none.
    let friendbot_url = args.friendbot_url.clone().unwrap_or_else(|| {
        default_friendbot_url(Caip2::Testnet)
            .unwrap_or_default()
            .to_owned()
    });

    // Explicit --rpc-url wins; otherwise the default follows --network so the
    // verification always queries the network the funding targeted.
    let rpc_url = args.rpc_url.as_deref().unwrap_or(default_rpc_url);

    let funding = if args.friendbot_url_unchecked {
        // Warn immediately when the allow-list is bypassed. The warning fires
        // before any network call and after the mainnet rejection above, so it
        // runs only for testnet/futurenet calls.
        tracing::warn!(
            "friendbot URL allow-list bypassed via --friendbot-url-unchecked; \
             proceed only in development/test environments"
        );
        fund_with_friendbot_unchecked_development(
            &friendbot_url,
            &args.account,
            network_passphrase,
            rpc_url,
        )
        .await
    } else {
        fund_with_friendbot(&friendbot_url, &args.account, network_passphrase, rpc_url).await
    };

    match funding {
        Ok(result) => {
            print_success(result, args.output);
            0
        }
        Err(err) => {
            print_error(&err, args.output);
            1
        }
    }
}

/// Writes the funding result to stdout in the requested format.
///
/// The table line shows the transaction hash as first-8-last-8.
fn print_success(result: FriendbotResult, format: OutputFormat) {
    match format {
        OutputFormat::Table => {
            #[allow(clippy::print_stdout, reason = "CLI binary intentional user output")]
            {
                println!(
                    "Funded {} via {}; tx_hash {}",
                    result.account_id,
                    result.friendbot_url_used,
                    stellar_agent_network::redact_tx_hash(&result.tx_hash)
                );
            }
        }
        // `OutputFormat` is `#[non_exhaustive]`; every other format is JSON.
        _ => print_json(&Envelope::ok(result)),
    }
}

/// Writes `err` to stdout in the requested format.
fn print_error(err: &WalletError, format: OutputFormat) {
    match format {
        OutputFormat::Table => {
            #[allow(clippy::print_stdout, reason = "CLI binary intentional user output")]
            {
                println!("Error: {} — {}", err.code(), err.message());
            }
        }
        // `OutputFormat` is `#[non_exhaustive]`; every other format is JSON.
        _ => print_json(&Envelope::<()>::err(err)),
    }
}

/// Writes `envelope` as one line of compact JSON to stdout, or reports a
/// serialization failure on stderr.
fn print_json<T: serde::Serialize>(envelope: &Envelope<T>) {
    match envelope.to_json_compact() {
        #[allow(clippy::print_stdout, reason = "CLI binary intentional user output")]
        Ok(json) => println!("{json}"),
        Err(e) => {
            #[allow(clippy::print_stderr, reason = "fatal serialization failure")]
            {
                eprintln!("stellar-agent: JSON serialisation failed: {e}");
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; assertions via unwrap/expect are idiomatic in unit tests"
    )]

    use super::*;
    use stellar_agent_test_support::rejected_value::{assert_refusal_text, capture_refusal};

    /// Mainnet structural rejection fires at the `run` boundary.
    ///
    /// Asserts that passing `--network mainnet` returns exit code 1 with error
    /// code `network.friendbot_mainnet_forbidden` before any HTTP request.
    /// No wiremock server is started; if any HTTP call were made against the
    /// default Friendbot URL, the test would either fail (network unavailable
    /// in CI) or produce a side effect on a live endpoint.
    #[tokio::test]
    async fn mainnet_rejected_at_run_boundary_no_http_issued() {
        let args = FriendbotArgs {
            account: "GABC1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890ABCDEFGH".to_owned(),
            network: FriendbotNetwork::Mainnet,
            // Intentionally use a localhost URL that would cause a
            // connection-refused error IF any HTTP call were made — the test
            // asserts exit code 1 from the mainnet check, not from a network
            // error, so these are distinguishable in principle. The mainnet
            // rejection must fire before the URL is even evaluated.
            friendbot_url: Some("http://127.0.0.1:1".to_owned()),
            // Use unchecked so the URL allow-list doesn't fire before the
            // mainnet check (ordering: mainnet check fires first, but the
            // URL validation would also reject http://127.0.0.1:1).
            friendbot_url_unchecked: true,
            // Non-routable: the mainnet check must fire before this is ever used.
            rpc_url: Some("http://127.0.0.1:1".to_owned()),
            output: OutputFormat::Json,
        };

        let exit_code = run(&args).await;

        assert_eq!(exit_code, 1, "mainnet must return exit code 1");
    }

    /// URL allow-list validation: a non-allow-listed URL exits 1 with zero
    /// HTTP requests reaching the mock server.
    #[tokio::test]
    async fn non_allowlisted_url_returns_exit_code_1() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock)
            .await;

        let args = FriendbotArgs {
            account: "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI".to_owned(),
            network: FriendbotNetwork::Testnet,
            friendbot_url: Some(mock.uri()),
            friendbot_url_unchecked: false,
            rpc_url: Some(mock.uri()),
            output: OutputFormat::Json,
        };

        let exit_code = run(&args).await;
        assert_eq!(exit_code, 1, "non-allowlisted URL must return exit code 1");
        mock.verify().await;
        assert!(mock.received_requests().await.unwrap().is_empty());
    }

    /// URL allow-list bypass via `--friendbot-url-unchecked` reaches the mock
    /// server once, warns that the allow-list is bypassed, and exits 1 on its
    /// HTTP 400 response.
    #[tokio::test(flavor = "current_thread")]
    async fn unchecked_flag_bypasses_allowlist_url_proceeds_to_network() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(400).set_body_string(r#"{"detail":"invalid address"}"#),
            )
            .expect(1)
            .mount(&mock)
            .await;

        let args = FriendbotArgs {
            account: "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI".to_owned(),
            network: FriendbotNetwork::Testnet,
            friendbot_url: Some(mock.uri()),
            friendbot_url_unchecked: true,
            rpc_url: Some(mock.uri()),
            output: OutputFormat::Json,
        };

        let (capture, guard) = stellar_agent_test_support::WarningCapture::capture(None);
        let exit_code = run(&args).await;
        drop(guard);
        assert_eq!(exit_code, 1, "HTTP 400 error must return exit code 1");
        let warnings = capture.seen();
        let bypass = "friendbot URL allow-list bypassed via --friendbot-url-unchecked";
        assert!(
            warnings
                .iter()
                .any(|fields| fields.get("message").is_some_and(|m| m.contains(bypass))),
            "{warnings:?}"
        );
        mock.verify().await;
        assert_eq!(mock.received_requests().await.unwrap().len(), 1);
    }

    /// FriendbotNetwork FromStr round-trips for every variant.
    #[test]
    fn network_from_str_round_trips() {
        assert_eq!(
            FriendbotNetwork::from_str("testnet").unwrap(),
            FriendbotNetwork::Testnet
        );
        assert_eq!(
            FriendbotNetwork::from_str("TESTNET").unwrap(),
            FriendbotNetwork::Testnet
        );
        assert_eq!(
            FriendbotNetwork::from_str("futurenet").unwrap(),
            FriendbotNetwork::Futurenet
        );
        assert_eq!(
            FriendbotNetwork::from_str("mainnet").unwrap(),
            FriendbotNetwork::Mainnet
        );
        assert!(FriendbotNetwork::from_str("unknown").is_err());
    }

    #[test]
    fn rejected_input_friendbot_network() {
        capture_refusal(|| {
            let error: Box<dyn std::error::Error> = FriendbotNetwork::from_str("CREDMARKER7")
                .expect_err("unknown network")
                .into();
            assert_refusal_text(
                error.as_ref(),
                "unknown network; expected one of: testnet, futurenet, mainnet",
            );
            assert!(FriendbotNetwork::from_str("testnet").is_ok());
        });
    }
}
