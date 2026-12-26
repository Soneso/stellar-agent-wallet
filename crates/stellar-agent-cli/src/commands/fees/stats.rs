//! `stellar-agent fees stats` subcommand.

use clap::Args;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::{ValidationError, WalletError};
use stellar_agent_network::{
    FeeReadCompositionError, FeeStatsView, ReadEndpoint, read_fee_statistics, validate_rpc_url,
};

use crate::common::help;
use crate::common::network::{EndpointUrlFlag, TESTNET_RPC_URL};
use crate::common::profile_access::load_profile_reconciled;
use crate::common::render::{exit_code_after_output, render_json, write_table_error};
use crate::common::resolve_profile_name;
use crate::render::table::render_fee_stats_table;

/// Arguments for `stellar-agent fees stats`.
#[derive(Debug, Args)]
pub(super) struct FeesStatsArgs {
    /// Profile whose endpoint is asked, else the one that `STELLAR_AGENT_PROFILE` names. Without
    /// a name no profile is read.
    #[arg(long, value_name = "NAME")]
    pub(super) profile: Option<String>,

    /// RPC endpoint to ask. With a profile it replaces the profile's; standard testnet only.
    #[arg(long, value_name = "URL", value_parser = EndpointUrlFlag)]
    rpc_url: Option<String>,

    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT", help = help::OUTPUT)]
    output: OutputFormat,
}

/// Runs `stellar-agent fees stats`.
pub(super) async fn run(args: &FeesStatsArgs) -> i32 {
    let endpoint = match resolve_rpc_url(args) {
        Ok(endpoint) => endpoint,
        Err(err) => return print_error(&err, args.output),
    };

    match read_fee_statistics(endpoint).await {
        Ok(view) => print_success(view, args.output),
        Err(FeeReadCompositionError::Client(err)) => {
            print_error(&err.into_wallet_error("--rpc-url"), args.output)
        }
        Err(FeeReadCompositionError::Fetch(err)) => {
            print_error(&WalletError::Network(err), args.output)
        }
    }
}

/// Resolves the endpoint to read: that of the profile that `--profile` or
/// `STELLAR_AGENT_PROFILE` names under the shared endpoint rules, else
/// `--rpc-url` or the testnet default without a credential.
fn resolve_rpc_url(args: &FeesStatsArgs) -> Result<ReadEndpoint<'static>, WalletError> {
    let resolved = resolve_profile_name(args.profile.as_deref());
    if resolved.source.is_explicit() {
        let profile = load_profile_reconciled(&resolved).map_err(|e| e.to_wallet_error())?;
        let context = crate::common::network::network_context_for_command(
            &profile,
            &resolved.name,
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

/// Refuses an `--rpc-url` without a profile that breaks the HTTPS-without-
/// credentials rule, naming the failed rule and never the URL.
fn validate_rpc_url_for_cli(url: &str) -> Result<(), WalletError> {
    validate_rpc_url(url).map_err(|err| {
        WalletError::Validation(ValidationError::ConfigInvalid {
            component: "--rpc-url",
            reason: err.to_string(),
        })
    })
}

fn print_success(view: FeeStatsView, format: OutputFormat) -> i32 {
    match format {
        OutputFormat::Table => print_success_table_to(&mut std::io::stdout().lock(), &view),
        _ => {
            render_json(&Envelope::ok(view));
            0
        }
    }
}

fn print_success_table_to(out: &mut dyn std::io::Write, view: &FeeStatsView) -> i32 {
    exit_code_after_output(
        writeln!(out, "{}", render_fee_stats_table(view)).and_then(|()| out.flush()),
        0,
    )
}

fn print_error(err: &WalletError, format: OutputFormat) -> i32 {
    match format {
        OutputFormat::Table => {
            print_error_table_to(&mut std::io::stdout().lock(), err.code(), &err.message())
        }
        _ => {
            render_json(&Envelope::<()>::err(err));
            1
        }
    }
}

fn print_error_table_to(out: &mut dyn std::io::Write, code: &str, message: &str) -> i32 {
    exit_code_after_output(write_table_error(out, code, message), 1)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only assertions")]

    use super::*;

    /// Stores the profile `name` with the endpoint `https://{name}.example/`.
    fn save_profile(home: &std::path::Path, name: &str, mainnet: bool) {
        use stellar_agent_core::profile::{loader, schema::Profile};
        let url = format!("https://{name}.example/");
        let builder = if mainnet {
            Profile::builder_mainnet_named(name, &url, "s", "a", "n", "a")
        } else {
            Profile::builder_testnet_named(name, "s", "a", "n", "a").rpc_url(&url)
        };
        let profile = builder.with_noop_engine().build();
        loader::save_to_dir(name, &profile, &home.join("profiles")).unwrap();
    }

    /// `STELLAR_AGENT_PROFILE` selects a stored standard testnet profile when
    /// `--profile` is absent, and never a mainnet or missing one.
    #[test]
    #[serial_test::serial]
    fn the_environment_variable_selects_the_profile_after_the_flag() {
        use crate::common::test_support::EnvGuard;
        use stellar_agent_core::profile::name::PROFILE_ENV_VAR;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        for (name, mainnet) in [("env", false), ("flag", false), ("main", true)] {
            save_profile(home.path(), name, mainnet);
        }
        let endpoint = |variable: &str, flag: Option<&str>| {
            let _variable = EnvGuard::set(PROFILE_ENV_VAR.to_owned(), variable);
            resolve_rpc_url(&FeesStatsArgs {
                profile: flag.map(str::to_owned),
                rpc_url: None,
                output: OutputFormat::DEFAULT,
            })
            .map(|endpoint| match endpoint {
                ReadEndpoint::Context(context) => context.rpc_url,
                _ => "standalone".to_owned(),
            })
            .map_err(|e| e.code().to_owned())
        };
        assert_eq!(endpoint("env", None), Ok("https://env.example/".to_owned()));
        assert_eq!(
            endpoint("env", Some("flag")),
            Ok("https://flag.example/".to_owned())
        );
        for (name, code) in [
            ("main", "profile.protected_requires_explicit_profile"),
            ("absent", "validation.profile_not_found"),
        ] {
            assert_eq!(endpoint(name, None), Err(code.to_owned()), "{name}");
        }
    }

    /// Without a profile name the endpoint is the bare URL variant, the one
    /// whose client is built without a credential: no profile is loaded and
    /// no keyring entry is read, with or without `--rpc-url`, also when a
    /// profile `default` is stored.
    #[test]
    #[serial_test::serial]
    fn fees_stats_without_a_profile_sends_no_credential() {
        let _variable = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        save_profile(home.path(), "default", false);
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

    /// A rejected `--rpc-url` without a profile name names the failed rule and
    /// never the URL or a host list.
    #[test]
    #[serial_test::serial]
    fn a_rejected_rpc_url_names_the_rule_not_the_url() {
        let _variable = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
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
            crate::common::protected_write::set_test_routes(&[("fees.example", &server.uri())]);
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
            assert_eq!(
                read_fee_statistics(resolve_rpc_url(&args).unwrap())
                    .await
                    .unwrap()
                    .latest_ledger,
                12345
            );
            assert_eq!(run(&args).await, 0);
        }
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 8);
        for request in requests {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["method"], "getFeeStats");
        }
    }

    fn sample_fee_stats_view() -> FeeStatsView {
        let make = |base: u64| stellar_agent_network::FeeDistribution {
            max: base + 900,
            min: base,
            mode: base + 5,
            p10: base + 10,
            p20: base + 20,
            p30: base + 30,
            p40: base + 40,
            p50: base + 50,
            p60: base + 60,
            p70: base + 70,
            p80: base + 80,
            p90: base + 90,
            p95: base + 95,
            p99: base + 99,
            transaction_count: 12,
            ledger_count: 5,
        };
        FeeStatsView {
            inclusion_fee: make(100),
            soroban_inclusion_fee: make(1000),
            latest_ledger: 54321,
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn fee_composition_maps_each_failure_phase() {
        use stellar_agent_core::profile::{loader, schema::Profile};
        use stellar_agent_test_support::xdr_fixtures::EchoIdResponder;
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let _ = crate::common::render::take_rendered_for_test();
        let _variable = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());

        // 1. Pre-composition endpoint resolution error.
        let code = run(&FeesStatsArgs {
            profile: None,
            rpc_url: Some("http://plain.example/rpc".into()),
            output: OutputFormat::Json,
        })
        .await;
        assert_eq!(code, 1);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1);
        assert_eq!(rendered[0]["ok"], false);
        assert_eq!(rendered[0]["error"]["code"], "validation.config_invalid");

        // 2. Client construction error phase (transport refusal on a profile override).
        let bad_profile = Profile::builder_testnet_named("bad-transport", "s", "a", "n", "a")
            .rpc_url("https://primary.example/rpc")
            .with_noop_engine()
            .build();
        loader::save_to_dir("bad-transport", &bad_profile, &home.path().join("profiles")).unwrap();
        let code = run(&FeesStatsArgs {
            profile: Some("bad-transport".into()),
            rpc_url: Some("ftp://transport.invalid/rpc".into()),
            output: OutputFormat::Json,
        })
        .await;
        assert_eq!(code, 1);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1);
        assert_eq!(rendered[0]["ok"], false);
        assert_eq!(rendered[0]["error"]["code"], "network.rpc_unreachable");

        // 3. Fetch error phase: HTTP 401 -> network.rpc_credential_refused.
        let unauth_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&unauth_server)
            .await;
        let auth_profile = Profile::builder_testnet_named("auth-fail", "s", "a", "n", "a")
            .rpc_url(unauth_server.uri())
            .with_noop_engine()
            .build();
        loader::save_to_dir("auth-fail", &auth_profile, &home.path().join("profiles")).unwrap();
        let code = run(&FeesStatsArgs {
            profile: Some("auth-fail".into()),
            rpc_url: None,
            output: OutputFormat::Json,
        })
        .await;
        assert_eq!(code, 1);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1);
        assert_eq!(
            rendered[0]["error"]["code"],
            "network.rpc_credential_refused"
        );
        unauth_server.verify().await;

        // 4. Fetch error phase: malformed fee field -> network.rpc_response_malformed.
        let bad_rpc = MockServer::start().await;
        let bad_fees = serde_json::json!({
            "max": "not-a-number", "min": "100", "mode": "100", "p10": "100", "p20": "100",
            "p30": "100", "p40": "100", "p50": "100", "p60": "100", "p70": "100",
            "p80": "100", "p90": "100", "p95": "100", "p99": "100",
            "transactionCount": "10", "ledgerCount": 5
        });
        Mock::given(method("POST"))
            .respond_with(EchoIdResponder::new(serde_json::json!({
                "sorobanInclusionFee": bad_fees,
                "inclusionFee": bad_fees,
                "latestLedger": 77
            })))
            .expect(1)
            .mount(&bad_rpc)
            .await;
        let malformed_profile = Profile::builder_testnet_named("malformed", "s", "a", "n", "a")
            .rpc_url(bad_rpc.uri())
            .with_noop_engine()
            .build();
        loader::save_to_dir(
            "malformed",
            &malformed_profile,
            &home.path().join("profiles"),
        )
        .unwrap();
        let code = run(&FeesStatsArgs {
            profile: Some("malformed".into()),
            rpc_url: None,
            output: OutputFormat::Json,
        })
        .await;
        assert_eq!(code, 1);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1);
        assert_eq!(
            rendered[0]["error"]["code"],
            "network.rpc_response_malformed"
        );
        bad_rpc.verify().await;

        // 5. Success phase: exit 0 and full differing classic/Soroban DTO.
        let ok_rpc = MockServer::start().await;
        let classic = serde_json::json!({
            "max": "900", "min": "100", "mode": "100", "p10": "110", "p20": "120",
            "p30": "130", "p40": "140", "p50": "150", "p60": "160", "p70": "170",
            "p80": "180", "p90": "190", "p95": "205", "p99": "400",
            "transactionCount": "11", "ledgerCount": 4
        });
        let soroban = serde_json::json!({
            "max": "9000", "min": "1000", "mode": "1000", "p10": "1100", "p20": "1200",
            "p30": "1300", "p40": "1400", "p50": "1500", "p60": "1600", "p70": "1700",
            "p80": "1800", "p90": "1900", "p95": "2050", "p99": "4000",
            "transactionCount": "22", "ledgerCount": 8
        });
        Mock::given(method("POST"))
            .respond_with(EchoIdResponder::new(serde_json::json!({
                "inclusionFee": classic,
                "sorobanInclusionFee": soroban,
                "latestLedger": 99999
            })))
            .expect(1)
            .mount(&ok_rpc)
            .await;
        let ok_profile = Profile::builder_testnet_named("ok-fees", "s", "a", "n", "a")
            .rpc_url(ok_rpc.uri())
            .with_noop_engine()
            .build();
        loader::save_to_dir("ok-fees", &ok_profile, &home.path().join("profiles")).unwrap();
        let code = run(&FeesStatsArgs {
            profile: Some("ok-fees".into()),
            rpc_url: None,
            output: OutputFormat::Json,
        })
        .await;
        assert_eq!(code, 0);
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1);
        assert_eq!(rendered[0]["ok"], true);
        assert_eq!(rendered[0]["data"]["latest_ledger"], 99999);
        assert_eq!(rendered[0]["data"]["inclusion_fee"]["p95"], "205");
        assert_eq!(rendered[0]["data"]["soroban_inclusion_fee"]["p95"], "2050");
        ok_rpc.verify().await;
    }

    #[test]
    fn table_output_preserves_layout_and_exit_codes() {
        let view = sample_fee_stats_view();
        let expected = format!("{}\n", render_fee_stats_table(&view));
        let mut bytes = Vec::new();
        assert_eq!(print_success_table_to(&mut bytes, &view), 0);
        assert_eq!(bytes, expected.as_bytes());

        bytes.clear();
        assert_eq!(
            print_error_table_to(&mut bytes, "test.code", "raw\u{1b}[31m\nmessage"),
            1
        );
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            "Error: test.code — raw[31mmessage\n"
        );
    }

    #[test]
    fn table_success_write_or_flush_failure_exits_one() {
        let success = sample_fee_stats_view();
        struct WriteFail;
        impl std::io::Write for WriteFail {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        struct FlushFail {
            written: usize,
        }
        impl std::io::Write for FlushFail {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                self.written += data.len();
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        assert_eq!(print_success_table_to(&mut WriteFail, &success), 1);
        let mut flush_fail = FlushFail { written: 0 };
        assert_eq!(print_success_table_to(&mut flush_fail, &success), 1);
        assert!(flush_fail.written > 0);
    }

    #[test]
    fn table_error_write_or_flush_failure_exits_one() {
        let (code, message) = ("test.code", "message");
        struct WriteFail;
        impl std::io::Write for WriteFail {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        struct FlushFail {
            written: usize,
        }
        impl std::io::Write for FlushFail {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                self.written += data.len();
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }

        assert_eq!(
            write_table_error(&mut WriteFail, code, message)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::BrokenPipe
        );
        assert_eq!(print_error_table_to(&mut WriteFail, code, message), 1);

        let mut flush_fail = FlushFail { written: 0 };
        assert_eq!(
            write_table_error(&mut flush_fail, code, message)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::BrokenPipe
        );
        assert!(flush_fail.written > 0);
        let mut flush_fail_adapter = FlushFail { written: 0 };
        assert_eq!(
            print_error_table_to(&mut flush_fail_adapter, code, message),
            1
        );
        assert!(flush_fail_adapter.written > 0);
    }
}
