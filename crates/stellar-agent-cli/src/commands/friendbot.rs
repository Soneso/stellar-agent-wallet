//! `stellar-agent friendbot` subcommand.
//!
//! Funds a testnet or futurenet account via the Stellar Friendbot HTTP
//! endpoint, then checks through the RPC endpoint that the account exists.
//! Mainnet is refused with [`NetworkError::FriendbotMainnetForbidden`] before
//! any HTTP client exists.
//!
//! # Output
//!
//! With `--output json` (default): the JSON envelope wrapping a
//! [`FriendbotResult`].
//! With `--output table`: the line
//! `Funded <G...> via <url>; tx_hash <first8>...<last8>`, or the shared error
//! line.
//!
//! # Exit codes
//!
//! - 0 on success.
//! - 1 on any [`WalletError`]; the envelope's `error.code` is the diagnostic.
//! - 1 when the output cannot be written.

use std::str::FromStr;

use clap::Args;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::{NetworkError, ValidationError, WalletError};
use stellar_agent_core::profile::caip2::{Caip2, FUTURENET_PASSPHRASE, TESTNET_PASSPHRASE};
use stellar_agent_network::{
    FriendbotResult, default_friendbot_url, fund_with_friendbot,
    fund_with_friendbot_unchecked_development,
};

use crate::common::network::{EndpointUrlFlag, TESTNET_RPC_URL};
use crate::common::render::{escape_for_terminal, print_error, print_success};

/// Default RPC URL used to verify Futurenet Friendbot funding landed.
///
/// A testnet endpoint never sees a Futurenet account, so each network has its
/// own default.
const FUTURENET_RPC_URL: &str = "https://rpc-futurenet.stellar.org";

/// Default Friendbot URL for Futurenet, the service SDF runs for that network.
///
/// It is here because [`default_friendbot_url`] is keyed by [`Caip2`], which
/// has no Futurenet. The host is in the allow-list of
/// [`fund_with_friendbot`].
const FUTURENET_FRIENDBOT_URL: &str = "https://friendbot-futurenet.stellar.org";

/// Network selector for the `friendbot` subcommand.
///
/// The parser accepts `mainnet`, so that the refusal carries its own code
/// instead of a usage error.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FriendbotNetwork {
    /// Stellar public testnet, the default.
    Testnet,
    /// Stellar Futurenet (next-protocol preview network).
    Futurenet,
    /// Stellar mainnet, which [`funding_target`] refuses.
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
pub(crate) struct FriendbotArgs {
    /// The G-strkey account to fund.
    #[arg(long, value_name = "G_STRKEY")]
    account: String,

    /// Network to target.
    ///
    /// `testnet` (default) or `futurenet`. `mainnet` is accepted by the
    /// parser but is structurally rejected at dispatch time with error
    /// `network.friendbot_mainnet_forbidden`.
    #[arg(long, default_value_t = FriendbotNetwork::Testnet, value_name = "NETWORK")]
    network: FriendbotNetwork,

    /// Override the Friendbot endpoint URL.
    ///
    /// When omitted, the default follows `--network`:
    /// `https://friendbot.stellar.org` for testnet and
    /// `https://friendbot-futurenet.stellar.org` for futurenet. The URL does
    /// not change where the funded account is verified; `--rpc-url` does.
    ///
    /// The URL must be on the allow-list (`friendbot.stellar.org`,
    /// `friendbot-futurenet.stellar.org`). `--friendbot-url-unchecked`
    /// bypasses this check for development and test use.
    #[arg(long, value_name = "URL")]
    friendbot_url: Option<String>,

    /// Bypass the Friendbot URL allow-list check (escape hatch).
    ///
    /// When set, `--friendbot-url` is used without host validation. This flag
    /// exists for development and test use, such as a local server on
    /// `http://127.0.0.1:PORT`.
    ///
    /// The MCP tool `stellar_friendbot` has no such flag and validates every
    /// URL.
    #[arg(long, default_value_t = false)]
    friendbot_url_unchecked: bool,

    /// RPC URL used to verify that Friendbot funding actually landed.
    ///
    /// After a successful Friendbot HTTP response, the command polls this RPC
    /// endpoint until the funded account is queryable before reporting
    /// success.
    ///
    /// When omitted, the default is derived from `--network` (the SDF testnet
    /// or Futurenet RPC endpoint) so the verification always queries the
    /// network the funding targeted. Supply an explicit URL for a private
    /// network or a non-SDF RPC provider.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    rpc_url: Option<String>,

    /// Output format: `json` (default) or `table`.
    #[arg(
        long,
        default_value_t = OutputFormat::DEFAULT,
        value_name = "FORMAT"
    )]
    output: OutputFormat,
}

/// Where one run asks for funds and where it verifies them.
#[derive(Debug, PartialEq, Eq)]
struct FundingTarget<'a> {
    /// Passphrase of the network selected by `--network`.
    network_passphrase: &'static str,
    /// Friendbot endpoint that receives the account.
    friendbot_url: &'a str,
    /// RPC endpoint polled for the funded account.
    rpc_url: &'a str,
}

/// Resolves the funding target of `args`.
///
/// Both endpoints default to those of `--network`, so an account is looked for
/// on the network that funds it. `--friendbot-url` and `--rpc-url` each
/// replace their own default.
///
/// # Errors
///
/// Refuses mainnet with [`NetworkError::FriendbotMainnetForbidden`], before
/// any HTTP client exists, and a network without a default Friendbot unless
/// `--friendbot-url` names one.
fn funding_target(args: &FriendbotArgs) -> Result<FundingTarget<'_>, WalletError> {
    let (network_passphrase, default_rpc_url, default_friendbot_url) = match args.network {
        FriendbotNetwork::Testnet => (
            TESTNET_PASSPHRASE,
            TESTNET_RPC_URL,
            default_friendbot_url(Caip2::Testnet),
        ),
        FriendbotNetwork::Futurenet => (
            FUTURENET_PASSPHRASE,
            FUTURENET_RPC_URL,
            Some(FUTURENET_FRIENDBOT_URL),
        ),
        FriendbotNetwork::Mainnet => {
            return Err(WalletError::Network(
                NetworkError::FriendbotMainnetForbidden,
            ));
        }
    };
    Ok(FundingTarget {
        network_passphrase,
        friendbot_url: args
            .friendbot_url
            .as_deref()
            .or(default_friendbot_url)
            .ok_or_else(|| {
                WalletError::Validation(ValidationError::ConfigInvalid {
                    component: "--friendbot-url",
                    reason: "the network has no default Friendbot; pass --friendbot-url".to_owned(),
                })
            })?,
        rpc_url: args.rpc_url.as_deref().unwrap_or(default_rpc_url),
    })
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
pub(crate) async fn run(args: &FriendbotArgs) -> i32 {
    let FundingTarget {
        network_passphrase,
        friendbot_url,
        rpc_url,
    } = match funding_target(args) {
        Ok(target) => target,
        Err(err) => {
            print_error(&Envelope::err(&err), args.output);
            return 1;
        }
    };

    let funding = if args.friendbot_url_unchecked {
        // Warn immediately when the allow-list is bypassed. The warning fires
        // before any network call and after the mainnet rejection above, so it
        // runs only for testnet/futurenet calls.
        tracing::warn!(
            "friendbot URL allow-list bypassed via --friendbot-url-unchecked; \
             proceed only in development/test environments"
        );
        fund_with_friendbot_unchecked_development(
            friendbot_url,
            &args.account,
            network_passphrase,
            rpc_url,
        )
        .await
    } else {
        fund_with_friendbot(friendbot_url, &args.account, network_passphrase, rpc_url).await
    };

    match funding {
        Ok(result) => print_success(&mut std::io::stdout(), result, args.output, render_table),
        Err(err) => {
            print_error(&Envelope::err(&err), args.output);
            1
        }
    }
}

/// Renders the funding result as one line, with the transaction hash as
/// first-8-last-8.
fn render_table(result: &FriendbotResult) -> std::io::Result<String> {
    Ok(format!(
        "Funded {} via {}; tx_hash {}",
        result.account_id,
        escape_for_terminal(&result.friendbot_url_used),
        stellar_agent_network::redact_tx_hash(&result.tx_hash)
    ))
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

    /// `--network mainnet` refuses with `network.friendbot_mainnet_forbidden`.
    /// A request to either URL below would be refused by the closed port and
    /// report `network.rpc_unreachable`.
    #[tokio::test]
    async fn mainnet_rejected_at_run_boundary_no_http_issued() {
        let args = FriendbotArgs {
            account: "GABC1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890ABCDEFGH".to_owned(),
            network: FriendbotNetwork::Mainnet,
            friendbot_url: Some("http://127.0.0.1:1".to_owned()),
            // The allow-list would refuse the URL without this flag.
            friendbot_url_unchecked: true,
            rpc_url: Some("http://127.0.0.1:1".to_owned()),
            output: OutputFormat::Json,
        };

        let exit_code = run(&args).await;

        assert_eq!(exit_code, 1, "mainnet must return exit code 1");
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1);
        assert_eq!(
            rendered[0]["error"]["code"],
            "network.friendbot_mainnet_forbidden"
        );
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

    /// The network selects both default endpoints, and each flag replaces its
    /// own default alone.
    #[test]
    fn the_network_selects_both_endpoints_and_each_flag_replaces_its_own() {
        use clap::Parser as _;
        const FUTURENET: &str = "Test SDF Future Network ; October 2022";
        const FRIENDBOT: &str = "https://friendbot.example";
        const RPC: &str = "https://rpc.example";
        let futurenet = ["--network", "futurenet"].as_slice();
        let futurenet_friendbot = "https://friendbot-futurenet.stellar.org";
        let futurenet_rpc = "https://rpc-futurenet.stellar.org";
        for (network, flags, passphrase, friendbot_url, rpc_url) in [
            (
                futurenet,
                [].as_slice(),
                FUTURENET,
                futurenet_friendbot,
                futurenet_rpc,
            ),
            (
                futurenet,
                &["--friendbot-url", FRIENDBOT],
                FUTURENET,
                FRIENDBOT,
                futurenet_rpc,
            ),
            (
                futurenet,
                &["--rpc-url", RPC],
                FUTURENET,
                futurenet_friendbot,
                RPC,
            ),
            (
                &[],
                &[],
                "Test SDF Network ; September 2015",
                "https://friendbot.stellar.org",
                "https://soroban-testnet.stellar.org",
            ),
        ] {
            let argv = [
                &["stellar-agent", "friendbot", "--account", "G"],
                network,
                flags,
            ]
            .concat();
            let crate::Commands::Friendbot(args) =
                crate::Cli::try_parse_from(&argv).unwrap().command
            else {
                unreachable!("friendbot arguments")
            };
            assert_eq!(
                funding_target(&args).unwrap(),
                FundingTarget {
                    network_passphrase: passphrase,
                    friendbot_url,
                    rpc_url
                },
                "{argv:?}"
            );
        }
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
