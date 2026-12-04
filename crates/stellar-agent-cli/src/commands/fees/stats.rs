//! `stellar-agent fees stats` subcommand.

use clap::Args;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::{ValidationError, WalletError};
use stellar_agent_core::profile::ResolvedProfileName;
use stellar_agent_network::{
    FeeStatsView, ReadEndpoint, build_read_client, fetch_fee_stats, validate_rpc_url,
};

use crate::common::network::{EndpointUrlFlag, TESTNET_RPC_URL};
use crate::common::profile_access::load_profile_reconciled;
use crate::common::render::{render_json, sanitize_for_table};
use crate::render::table::render_fee_stats_table;

/// Arguments for `stellar-agent fees stats`.
#[derive(Debug, Args)]
pub struct FeesStatsArgs {
    /// Profile name whose RPC URL should be used.
    #[arg(long, value_name = "NAME")]
    pub profile: Option<String>,

    /// Stellar RPC endpoint override.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    pub rpc_url: Option<String>,

    /// Output format: `json` (default) or `table`.
    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT")]
    pub output: OutputFormat,
}

/// Runs `stellar-agent fees stats`.
pub async fn run(args: &FeesStatsArgs) -> i32 {
    let endpoint = match resolve_rpc_url(args) {
        Ok(endpoint) => endpoint,
        Err(err) => {
            let envelope = Envelope::<()>::err(&err);
            print_error(&envelope, args.output);
            return 1;
        }
    };

    let client = match build_read_client(endpoint) {
        Ok(client) => client,
        Err(err) => {
            let envelope = Envelope::<()>::err(&err.into_wallet_error("--rpc-url"));
            print_error(&envelope, args.output);
            return 1;
        }
    };

    match fetch_fee_stats(&client).await {
        Ok(view) => {
            let envelope = Envelope::ok(view);
            print_success(&envelope, args.output);
            0
        }
        Err(err) => {
            let wallet_err = WalletError::Network(err);
            let envelope = Envelope::<()>::err(&wallet_err);
            print_error(&envelope, args.output);
            1
        }
    }
}

fn resolve_rpc_url(args: &FeesStatsArgs) -> Result<ReadEndpoint<'static>, WalletError> {
    if let Some(name) = &args.profile {
        let profile = load_profile_reconciled(&ResolvedProfileName::from_flag(name))
            .map_err(|e| e.to_wallet_error())?;
        let context = crate::common::network::network_context_for_command(
            &profile,
            name,
            crate::common::network::EndpointFlags {
                network: None,
                rpc_url: args.rpc_url.as_deref(),
                secondary_rpc_url: None,
            },
        )?;
        return Ok(ReadEndpoint::Context(context));
    }
    let url = match args.rpc_url.as_deref() {
        Some(url) => {
            validate_rpc_url_for_cli(url)?;
            url.to_owned()
        }
        None => TESTNET_RPC_URL.to_owned(),
    };
    Ok(ReadEndpoint::Standalone(url))
}

/// Refuses an `--rpc-url` without `--profile` that breaks the HTTPS-without-
/// credentials rule, naming the failed rule and never the URL.
fn validate_rpc_url_for_cli(url: &str) -> Result<(), WalletError> {
    validate_rpc_url(url).map_err(|err| {
        WalletError::Validation(ValidationError::ConfigInvalid {
            component: "--rpc-url",
            reason: err.to_string(),
        })
    })
}

fn print_success(envelope: &Envelope<FeeStatsView>, format: OutputFormat) {
    match format {
        OutputFormat::Table =>
        {
            #[allow(clippy::print_stdout, reason = "CLI binary intentional user output")]
            if let Some(view) = &envelope.data {
                println!("{}", render_fee_stats_table(view));
            }
        }
        _ => render_json(envelope),
    }
}

fn print_error(envelope: &Envelope<()>, format: OutputFormat) {
    match format {
        OutputFormat::Table =>
        {
            #[allow(clippy::print_stdout, reason = "CLI binary intentional user output")]
            if let Some(err) = &envelope.error {
                let safe_msg = sanitize_for_table(&err.message);
                println!("Error: {} - {}", err.code, safe_msg);
            }
        }
        _ => render_json(envelope),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only assertions")]

    use super::*;

    /// Without `--profile` the endpoint is the bare URL variant, the one
    /// whose client is built without a credential: no profile is loaded and
    /// no keyring entry is read, with or without `--rpc-url`.
    #[test]
    fn fees_stats_without_a_profile_sends_no_credential() {
        let default = FeesStatsArgs {
            profile: None,
            rpc_url: None,
            output: OutputFormat::DEFAULT,
        };
        assert!(
            matches!(
                resolve_rpc_url(&default).unwrap(),
                ReadEndpoint::Standalone(url) if url == TESTNET_RPC_URL
            ),
            "the testnet default without a profile"
        );
        let flag = FeesStatsArgs {
            profile: None,
            rpc_url: Some("https://custom-rpc.example".to_owned()),
            output: OutputFormat::DEFAULT,
        };
        assert!(
            matches!(
                resolve_rpc_url(&flag).unwrap(),
                ReadEndpoint::Standalone(url) if url == "https://custom-rpc.example"
            ),
            "any HTTPS flag URL without credentials works without a profile"
        );
    }

    /// A rejected `--rpc-url` without `--profile` names the failed rule and
    /// never the URL or a host list.
    #[test]
    fn a_rejected_rpc_url_names_the_rule_not_the_url() {
        use stellar_agent_test_support::rejected_value::{CREDENTIAL_MARKER, assert_no_marker};
        for (url, expected_rule) in [
            (
                format!("http://custom-rpc.example/{CREDENTIAL_MARKER}"),
                "must use https",
            ),
            (
                format!("https://user:{CREDENTIAL_MARKER}@custom-rpc.example"),
                "embedded credentials",
            ),
            (format!("{CREDENTIAL_MARKER} %%"), "invalid RPC URL"),
        ] {
            let err = resolve_rpc_url(&FeesStatsArgs {
                profile: None,
                rpc_url: Some(url),
                output: OutputFormat::DEFAULT,
            })
            .err()
            .unwrap();
            assert_eq!(err.code(), "validation.config_invalid");
            let msg = err.to_string();
            assert!(msg.contains(expected_rule), "{msg}");
            assert!(!msg.contains("allow-list"), "{msg}");
            assert!(!msg.contains("custom-rpc.example"), "{msg}");
            assert_no_marker(&err, CREDENTIAL_MARKER);
            let envelope = serde_json::to_string(&Envelope::<()>::err(&err)).unwrap();
            assert!(!envelope.contains(CREDENTIAL_MARKER), "{envelope}");
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn profile_reads_keep_protections_and_routes() {
        use stellar_agent_core::profile::{ProtectionSetting, loader, schema::Profile};
        use stellar_agent_test_support::xdr_fixtures::EchoIdResponder;
        use wiremock::{Mock, MockServer, matchers::method};

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let url = "https://fees.example/primary";
        for (name, mainnet, protected) in [
            ("standard", false, false),
            ("protected", false, true),
            ("mainnet-default", true, false),
            ("mainnet-protected", true, true),
        ] {
            let mut builder = if mainnet {
                Profile::builder_mainnet_named(
                    name,
                    url,
                    &format!("stellar-agent-signer-{name}"),
                    "default",
                    &format!("stellar-agent-nonce-{name}"),
                    "default",
                )
            } else {
                Profile::builder_testnet_named(
                    name,
                    &format!("stellar-agent-signer-{name}"),
                    "default",
                    &format!("stellar-agent-nonce-{name}"),
                    "default",
                )
                .rpc_url(url)
            };
            if protected {
                builder = builder.protections(ProtectionSetting::MainnetEquivalent);
            }
            let profile = builder.with_noop_engine().build();
            loader::save_to_dir(name, &profile, &home.path().join("profiles")).unwrap();
            let mut args = FeesStatsArgs {
                profile: Some(name.into()),
                rpc_url: Some(url.into()),
                output: OutputFormat::Json,
            };
            if protected || mainnet {
                assert_eq!(
                    resolve_rpc_url(&args).err().unwrap().code(),
                    "profile.non_overlayable_field"
                );
            }
            args.rpc_url = None;
            assert!(
                matches!(resolve_rpc_url(&args).unwrap(), ReadEndpoint::Context(context)
                if context.rpc_url == url && context.chain_id == profile.chain_id)
            );
        }

        let server = MockServer::start().await;
        let fees = serde_json::json!({
            "max": "100", "min": "100", "mode": "100", "p10": "100", "p20": "100",
            "p30": "100", "p40": "100", "p50": "100", "p60": "100", "p70": "100",
            "p80": "100", "p90": "100", "p95": "100", "p99": "100",
            "transactionCount": "10", "ledgerCount": 5
        });
        Mock::given(method("POST"))
            .respond_with(EchoIdResponder::new(serde_json::json!({
                "sorobanInclusionFee": fees, "inclusionFee": fees, "latestLedger": 12345
            })))
            .mount(&server)
            .await;
        let _routes =
            crate::common::mainnet_write::set_test_routes(&[("fees.example", &server.uri())]);
        for name in [
            "standard",
            "protected",
            "mainnet-default",
            "mainnet-protected",
        ] {
            let args = FeesStatsArgs {
                profile: Some(name.into()),
                rpc_url: None,
                output: OutputFormat::Json,
            };
            let client = build_read_client(resolve_rpc_url(&args).unwrap()).unwrap();
            assert_eq!(fetch_fee_stats(&client).await.unwrap().latest_ledger, 12345);
            assert_eq!(run(&args).await, 0);
        }
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 8);
        for request in requests {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["method"], "getFeeStats");
        }
    }
}
