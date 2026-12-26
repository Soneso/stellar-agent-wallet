//! Network flags assert the chain of the loaded profile.
//!
//! Endpoint flags override standard testnet profiles and refuse protected profiles.
//! The context always starts with the loaded profile's chain and endpoints.
//!
//! # Two-layer mainnet defence
//!
//! Account deployment, smart-account writes, pool initialization, trade and vault
//! writes refuse protected profiles before checking flags. Mainnet returns
//! `network.mainnet_write_forbidden` and protected testnet returns
//! `profile.protected_writes_unavailable`. These refusals exit with code 1.
//! Staged `pay` and `claim` refuse protected profiles before endpoint flags.
//! In a build without mainnet writes, full `pay` and `claim`, sponsored
//! `accounts create` and `trustline` also refuse mainnet before endpoint
//! flags and write halt admission.
//! The submit layer also checks the endpoint and passphrase.
//! `rules verify-pins`, `signers list`, and `signers refresh` have no
//! structural refusal: they load no signing key, sign nothing, and write
//! nothing on chain.

use std::fmt;
use std::str::FromStr;

use stellar_agent_core::error::{NetworkError, WalletError};
use stellar_agent_core::profile::caip2::Caip2;
pub(crate) use stellar_agent_core::profile::caip2::TESTNET_RPC_URL;
use stellar_agent_network::submit::checked_timeout_deadline;
use stellar_agent_network::{NetworkContext, ReadEndpoint, StellarRpcClient};

/// Deployments use the built-in inclusion fee. Dry runs skip fee flags and RPC.
pub(crate) async fn deployment_fee(
    context: &NetworkContext,
    fee: Option<&str>,
    dry_run: bool,
) -> Result<stellar_agent_smart_account::deployment::ResolvedFeePerOp, WalletError> {
    use stellar_agent_core::{DEFAULT_CLASSIC_FEE_STROOPS, error::FeeSource};
    use stellar_agent_network::{
        BUILT_IN_DEFAULT_LABEL, parse_classic_fee_choice, resolve_classic_fee_selection,
    };
    use stellar_agent_smart_account::deployment::ResolvedFeePerOp;

    if dry_run {
        return Ok(ResolvedFeePerOp {
            stroops: DEFAULT_CLASSIC_FEE_STROOPS,
            percentile_label: BUILT_IN_DEFAULT_LABEL.to_owned(),
        });
    }
    let choice = parse_classic_fee_choice(fee)?;
    let selection = resolve_classic_fee_selection(
        &StellarRpcClient::new(&context.rpc_url)?,
        (DEFAULT_CLASSIC_FEE_STROOPS, FeeSource::CommandDefault),
        choice,
    )
    .await?;
    Ok(ResolvedFeePerOp {
        stroops: selection.per_op_stroops,
        percentile_label: selection.selected_fee_percentile,
    })
}

/// The network context of `profile` for a verb that reads its endpoints
/// without a mainnet write context, such as `tx receipt clear`. In a test
/// that routed hosts on this thread, the context's clients follow those
/// routes.
pub(crate) fn profile_network_context(
    profile: &stellar_agent_core::profile::Profile,
) -> NetworkContext {
    let context = NetworkContext::from_profile(profile);
    #[cfg(test)]
    if let Some(routes) = crate::common::protected_write::test_routes_on_this_thread() {
        let routes: Vec<(&str, &str)> = routes
            .iter()
            .map(|(host, url)| (host.as_str(), url.as_str()))
            .collect();
        return context.with_test_transport_routes(&routes);
    }
    context
}

/// An optional assertion that the loaded profile uses the named network.
/// Profile creation uses the value to select the new file's chain.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetNetwork {
    /// Stellar testnet.
    Testnet,
    /// Stellar mainnet.
    Mainnet,
}

impl From<TargetNetwork> for Caip2 {
    fn from(network: TargetNetwork) -> Self {
        match network {
            TargetNetwork::Testnet => Self::Testnet,
            TargetNetwork::Mainnet => Self::Mainnet,
        }
    }
}

impl TargetNetwork {
    /// Returns the CAIP-2 chain identifier for this CLI selector.
    #[must_use]
    pub(crate) fn caip2(self) -> Caip2 {
        self.into()
    }
}

impl FromStr for TargetNetwork {
    type Err = String;

    /// Parses a network name case-insensitively.
    ///
    /// # Errors
    ///
    /// Returns a `String` error if the input is not `"testnet"` or `"mainnet"`.
    /// The error names the accepted values and never the refused text.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "testnet" => Ok(Self::Testnet),
            "mainnet" => Ok(Self::Mainnet),
            _ => Err("unknown network; only 'testnet' and 'mainnet' are recognized".to_owned()),
        }
    }
}

impl fmt::Display for TargetNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Testnet => f.write_str("testnet"),
            Self::Mainnet => f.write_str("mainnet"),
        }
    }
}

/// The endpoint flags a verb accepts; every field is optional.
#[derive(Clone, Copy)]
pub(crate) struct EndpointFlags<'a> {
    pub(crate) network: Option<TargetNetwork>,
    pub(crate) rpc_url: Option<&'a str>,
    pub(crate) secondary_rpc_url: Option<&'a str>,
}

/// The network context of a command, from the loaded profile and the flags.
/// Supplied endpoints authorize signing; only both endpoints stored in the profile authorize charge closure.
pub(crate) fn network_context_for_command(
    profile: &stellar_agent_core::profile::Profile,
    profile_name: &str,
    flags: EndpointFlags<'_>,
) -> Result<stellar_agent_network::NetworkContext, stellar_agent_core::error::WalletError> {
    use stellar_agent_core::error::ValidationError;
    if let Some(network) = flags.network
        && network.caip2() != profile.chain_id
    {
        return Err(ValidationError::NetworkFlagMismatch {
            flag: network.to_string(),
            profile: profile_name.to_owned(),
            chain: profile.chain_id.caip2_str().to_owned(),
        }
        .into());
    }
    if profile.protection_requirements().is_protected() {
        for (field, value) in [
            ("rpc_url", flags.rpc_url),
            ("secondary_rpc_url", flags.secondary_rpc_url),
        ] {
            if value.is_some() {
                return Err(ValidationError::ProfileNonOverlayableField { field }.into());
            }
        }
    }
    let mut context = profile_network_context(profile);
    if let Some(url) = flags.rpc_url {
        context.rpc_url = url.to_owned();
    }
    Ok(context.with_secondary(
        flags
            .secondary_rpc_url
            .map(str::to_owned)
            .or_else(|| profile.secondary_rpc_url.clone()),
    ))
}

/// Selects the endpoint of a read that works with and without a profile.
///
/// `profile` is the value of `--profile`; without it `STELLAR_AGENT_PROFILE`
/// names the profile. A named profile supplies its endpoint, and `rpc_url`
/// replaces it under the rules of [`network_context_for_command`]. Without a
/// name no profile is loaded: the endpoint is `rpc_url`, else public testnet,
/// and its client carries no credential.
///
/// A URL without a profile is returned unchecked, because the commands differ:
/// `fees stats` requires HTTPS and `balances` accepts HTTP.
///
/// # Errors
///
/// The refusal of a named profile that cannot be loaded, and
/// `profile.non_overlayable_field` for `rpc_url` on a protected profile.
pub(crate) fn read_endpoint(
    profile: Option<&str>,
    rpc_url: Option<&str>,
) -> Result<ReadEndpoint<'static>, WalletError> {
    let resolved = super::resolve_profile_name(profile);
    if !resolved.source.is_explicit() {
        return Ok(ReadEndpoint::Standalone(
            rpc_url.unwrap_or(TESTNET_RPC_URL).to_owned(),
        ));
    }
    let profile = super::profile_access::load_profile_reconciled(&resolved)
        .map_err(|e| e.to_wallet_error())?;
    let context = network_context_for_command(
        &profile,
        &resolved.name,
        EndpointFlags {
            network: None,
            rpc_url,
            secondary_rpc_url: None,
        },
    )?;
    Ok(ReadEndpoint::Context(context))
}

/// The structural mainnet-write refusal for `chain`: `Some` on mainnet, `None`
/// otherwise.
pub(crate) fn mainnet_write_refusal(chain: Caip2) -> Option<WalletError> {
    if chain.is_mainnet() {
        Some(WalletError::Network(NetworkError::MainnetWriteForbidden))
    } else {
        None
    }
}

/// Protected writes require one invocation, even when the profile is halted.
pub(crate) fn staged_mode_refusal(
    profile: &stellar_agent_core::profile::Profile,
    name: &str,
    full: bool,
) -> Option<WalletError> {
    if full {
        return None;
    }
    stellar_agent_core::profile::protections::refuse_unsupported_write(
        name,
        profile.protection_requirements(),
    )
    .err()
}

/// Asks the endpoint of `client` which network it serves, and requires it to
/// be the network of `context`.
///
/// `pool init` runs this check on the client that it later reads and sends
/// through, before the first such read, so an endpoint serving another network
/// never supplies a value the command signs. The submit layer checks the
/// client again before the send, under a budget of its own. `timeout` is the
/// value of `--timeout-seconds` and counts from the start of this check.
///
/// The probe requires the profile's actual chain and enforces the supported
/// protocol range when its effective requirements are protected.
///
/// # Errors
///
/// `validation.config_invalid` when `timeout` cannot be represented as a
/// deadline, and the refusal of [`StellarRpcClient::probe_endpoint`]:
/// `network.endpoint_network_mismatch`, `network.mainnet_write_forbidden`,
/// `network.endpoint_identity_unavailable`,
/// `network.unsupported_protocol_version`, or
/// `network.rpc_credential_refused` when the endpoint answers HTTP 401 or 403.
pub(crate) async fn check_endpoint_identity(
    client: &StellarRpcClient,
    context: &stellar_agent_network::NetworkContext,
    requirements: stellar_agent_core::profile::ProtectionRequirements,
    timeout: std::time::Duration,
) -> Result<(), WalletError> {
    debug_assert_eq!(context.chain_id, requirements.chain());
    let deadline = checked_timeout_deadline(timeout, TIMEOUT_FLAG)?;
    client.probe_endpoint(requirements, deadline).await?;
    Ok(())
}

/// The flag a refused deadline names in the commands that wait for its value.
pub(crate) const TIMEOUT_FLAG: &str = "--timeout-seconds";

/// The profile field a refused deadline names in a command that takes its
/// timeout from the profile alone.
pub(crate) const SUBMIT_TIMEOUT_FIELD: &str = "submit_timeout_seconds";

/// The submission timeout of a value verb: `flag`, the verb's
/// `--timeout-seconds`, when given, else the profile's
/// `submit_timeout_seconds`, else 60 seconds.
///
/// It bounds the send and the confirmation poll. The endpoint checks and the
/// reads before the send run under
/// [`PRE_SEND_BUDGET`](stellar_agent_network::PRE_SEND_BUDGET) instead.
pub(crate) fn submit_timeout(
    flag: Option<u64>,
    profile: &stellar_agent_core::profile::Profile,
) -> std::time::Duration {
    flag.map_or_else(|| profile.submit_timeout(), std::time::Duration::from_secs)
}

/// Parses an RPC URL flag without echoing credentials in errors.
#[derive(Clone)]
pub(crate) struct EndpointUrlFlag;

impl clap::builder::TypedValueParser for EndpointUrlFlag {
    type Value = String;
    fn parse_ref(
        &self,
        _cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<String, clap::Error> {
        let flag = arg.and_then(clap::Arg::get_long).unwrap_or("endpoint");
        let refusal = |reason: String| super::usage_refusal(reason, arg);
        let value = value
            .to_str()
            .ok_or_else(|| refusal(format!("`--{flag}`: invalid UTF-8")))?;
        let parsed =
            url::Url::parse(value).map_err(|error| refusal(format!("`--{flag}`: {error}")))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(refusal(format!(
                "`--{flag}` {}",
                stellar_agent_core::redact::CREDENTIALED_URL_INPUT_REFUSAL
            )));
        }
        Ok(value.to_owned())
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
        reason = "test-only; panics and unwraps are acceptable in unit tests"
    )]

    use super::*;

    /// The flag wins; without it the profile's `submit_timeout_seconds`
    /// applies, then 60 seconds.
    #[test]
    #[serial_test::serial]
    fn submit_timeout_prefers_the_flag_then_the_profile_then_sixty() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut profile =
            stellar_agent_core::profile::Profile::builder_testnet("timeout", "s", "n", "a").build();
        profile.submit_timeout_seconds = Some(17);
        assert_eq!(
            submit_timeout(Some(5), &profile),
            std::time::Duration::from_secs(5)
        );
        assert_eq!(
            submit_timeout(None, &profile),
            std::time::Duration::from_secs(17)
        );
        profile.submit_timeout_seconds = None;
        assert_eq!(
            submit_timeout(Some(5), &profile),
            std::time::Duration::from_secs(5)
        );
        assert_eq!(
            submit_timeout(None, &profile),
            std::time::Duration::from_secs(60)
        );
    }

    /// A `getFeeStats` percentile above the ceiling resolves, and the
    /// deployment refuses it as its base fee before any signature.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_automatic_fee_above_the_ceiling_refuses_the_deployment() {
        use stellar_agent_network::signing::test_doubles::CountingSigner;
        use stellar_agent_smart_account::deployment::{
            DeployerKeypair, Ed25519VerifierDeployArgs, deploy_ed25519_verifier,
        };
        use stellar_xdr::{Limits, SorobanTransactionData, WriteXdr as _};

        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let signer = CountingSigner::new([0x61; 32]);
        let account = stellar_strkey::ed25519::PublicKey(signer.key_bytes()).to_string();
        let server = crate::test_rpc::ClassicRpc::testnet(&[account.as_str()])
            .with_script(|method, _, _| match method {
                "getFeeStats" => Some(crate::commands::pay::tests::fee_stats_result(
                    "100000001",
                    "999",
                )),
                "simulateTransaction" => Some(serde_json::json!({
                    "latestLedger": 1001,
                    "minResourceFee": "1000",
                    "transactionData": SorobanTransactionData::default()
                        .to_xdr_base64(Limits::none())
                        .unwrap(),
                })),
                _ => None,
            })
            .serve()
            .await;
        let context = NetworkContext::new(Caip2::Testnet, server.uri());
        let fee = deployment_fee(&context, Some("auto"), false).await.unwrap();
        assert_eq!(fee.stroops, 100_000_001);

        let error = deploy_ed25519_verifier(
            Ed25519VerifierDeployArgs {
                deployer: DeployerKeypair::from_signer(
                    "counting".to_owned(),
                    Box::new(signer.clone()),
                ),
                network_passphrase: context.network_passphrase().to_owned(),
                rpc_url: context.rpc_url.clone(),
                timeout: std::time::Duration::from_secs(5),
                fee,
                dry_run: false,
                registry_path_override: Some(storage_sandbox.path().join("networks.toml")),
            },
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.wire_code(), "sa.deployment_failed");
        assert!(
            error.to_string().contains(
                "upload simulation: the base fee exceeds the wallet's ceiling of 100000000 stroops"
            ),
            "{error}"
        );
        assert_eq!(signer.sign_calls(), 0);
    }

    #[test]
    fn target_network_from_str_round_trips() {
        assert_eq!(
            TargetNetwork::from_str("testnet").unwrap(),
            TargetNetwork::Testnet
        );
        assert_eq!(
            TargetNetwork::from_str("TESTNET").unwrap(),
            TargetNetwork::Testnet
        );
        assert_eq!(
            TargetNetwork::from_str("Testnet").unwrap(),
            TargetNetwork::Testnet
        );
        assert_eq!(
            TargetNetwork::from_str("mainnet").unwrap(),
            TargetNetwork::Mainnet
        );
        assert_eq!(
            TargetNetwork::from_str("MAINNET").unwrap(),
            TargetNetwork::Mainnet
        );
    }

    /// An unknown network name is refused by the accepted values, and the
    /// error carries none of the supplied text.
    #[test]
    fn target_network_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };

        for input in [CREDENTIAL_MARKER, "futurenet", ""] {
            let err = TargetNetwork::from_str(input).unwrap_err();
            assert_eq!(
                err,
                "unknown network; only 'testnet' and 'mainnet' are recognized"
            );
        }
        let err = TargetNetwork::from_str(CREDENTIAL_MARKER).unwrap_err();
        assert_no_marker_in_text(&err, CREDENTIAL_MARKER);
        assert_no_marker_in_text(&err, &CREDENTIAL_MARKER.to_lowercase());
    }

    #[test]
    fn target_network_display_lowercase() {
        assert_eq!(TargetNetwork::Testnet.to_string(), "testnet");
        assert_eq!(TargetNetwork::Mainnet.to_string(), "mainnet");
    }

    #[test]
    fn target_network_caip2_maps_both_variants() {
        assert_eq!(TargetNetwork::Testnet.caip2(), Caip2::Testnet);
        assert_eq!(TargetNetwork::Mainnet.caip2(), Caip2::Mainnet);
        assert_eq!(
            TargetNetwork::Mainnet.caip2().caip2_str(),
            "stellar:mainnet"
        );
    }

    /// Mainnet yields the canonical refusal; testnet yields none.
    #[test]
    fn mainnet_write_refusal_refuses_mainnet_only() {
        let err = mainnet_write_refusal(Caip2::Mainnet).expect("mainnet must refuse");
        assert!(
            matches!(
                err,
                WalletError::Network(NetworkError::MainnetWriteForbidden)
            ),
            "mainnet must yield MainnetWriteForbidden; got: {err:?}"
        );
        assert_eq!(err.code(), "network.mainnet_write_forbidden");
        assert!(
            mainnet_write_refusal(Caip2::Testnet).is_none(),
            "testnet must not refuse"
        );
    }
}

#[cfg(test)]
mod flag_rules_tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]
    use super::*;
    use stellar_agent_core::{
        error::{ValidationError, WalletError},
        profile::Profile,
    };

    fn profile(mainnet: bool) -> Profile {
        let primary = "https://primary.example";
        let mut p = if mainnet {
            Profile::builder_mainnet_named("flags", primary, "s", "a", "n", "a")
        } else {
            Profile::builder_testnet_named("flags", "s", "a", "n", "a").rpc_url(primary)
        }
        .build();
        p.secondary_rpc_url = Some("https://secondary.example".into());
        p
    }

    fn flags() -> EndpointFlags<'static> {
        EndpointFlags {
            network: None,
            rpc_url: None,
            secondary_rpc_url: None,
        }
    }

    #[test]
    #[serial_test::serial]
    fn absent_flags_copy_all_profile_fields() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = profile(false);
        let c = network_context_for_command(&p, "flags", flags()).unwrap();
        assert_eq!(c.chain_id, p.chain_id);
        assert_eq!(c.rpc_url, p.rpc_url);
        assert_eq!(c.secondary_rpc_url, p.secondary_rpc_url);
    }

    #[test]
    #[serial_test::serial]
    fn matching_testnet_flag_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert!(
            network_context_for_command(
                &profile(false),
                "flags",
                EndpointFlags {
                    network: Some(TargetNetwork::Testnet),
                    ..flags()
                }
            )
            .is_ok()
        );
    }

    #[test]
    #[serial_test::serial]
    fn testnet_profile_mainnet_flag_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let error = network_context_for_command(
            &profile(false),
            "flags",
            EndpointFlags {
                network: Some(TargetNetwork::Mainnet),
                ..flags()
            },
        )
        .unwrap_err();
        assert_eq!(error.code(), "profile.network_flag_mismatch");
    }

    #[test]
    #[serial_test::serial]
    fn mainnet_profile_testnet_flag_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let error = network_context_for_command(
            &profile(true),
            "flags",
            EndpointFlags {
                network: Some(TargetNetwork::Testnet),
                ..flags()
            },
        )
        .unwrap_err();
        assert_eq!(error.code(), "profile.network_flag_mismatch");
    }

    #[test]
    #[serial_test::serial]
    fn testnet_endpoint_flags_override_only_endpoints() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let p = profile(false);
        let c = network_context_for_command(
            &p,
            "flags",
            EndpointFlags {
                rpc_url: Some("https://override.example"),
                secondary_rpc_url: Some("https://override-secondary.example"),
                ..flags()
            },
        )
        .unwrap();
        assert_eq!(c.chain_id, p.chain_id);
        assert_eq!(c.rpc_url, "https://override.example");
        assert_eq!(
            c.secondary_rpc_url.as_deref(),
            Some("https://override-secondary.example")
        );
        let c = network_context_for_command(
            &p,
            "flags",
            EndpointFlags {
                rpc_url: Some("https://override.example"),
                ..flags()
            },
        )
        .unwrap();
        assert_eq!(c.secondary_rpc_url, p.secondary_rpc_url);
    }

    #[test]
    #[serial_test::serial]
    fn mainnet_equal_primary_flag_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert!(matches!(
            network_context_for_command(
                &profile(true),
                "flags",
                EndpointFlags {
                    rpc_url: Some("https://primary.example"),
                    ..flags()
                }
            ),
            Err(WalletError::Validation(
                ValidationError::ProfileNonOverlayableField { field: "rpc_url" }
            ))
        ));
    }

    #[test]
    #[serial_test::serial]
    fn protected_endpoint_overrides_refuse_before_build_only_effects() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let p = stellar_agent_core::profile::Profile::builder_testnet_named(
            "flags", "s", "a", "n", "a",
        )
        .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
        .rpc_url("https://primary.example")
        .build();
        for (field, override_flags) in [
            (
                "rpc_url",
                EndpointFlags {
                    rpc_url: Some("https://override.example"),
                    ..flags()
                },
            ),
            (
                "secondary_rpc_url",
                EndpointFlags {
                    secondary_rpc_url: Some("https://override.example"),
                    ..flags()
                },
            ),
        ] {
            let error = network_context_for_command(&p, "flags", override_flags).unwrap_err();
            assert_eq!(error.code(), "profile.non_overlayable_field");
            assert!(error.to_string().contains(field));
            let error = network_context_for_command(
                &p,
                "flags",
                EndpointFlags {
                    network: Some(TargetNetwork::Mainnet),
                    ..override_flags
                },
            )
            .unwrap_err();
            assert_eq!(error.code(), "profile.network_flag_mismatch");
        }
        let context = network_context_for_command(&p, "flags", flags()).unwrap();
        assert_eq!(context.chain_id, p.chain_id);
        assert_eq!(context.rpc_url, p.rpc_url);
    }

    #[test]
    #[serial_test::serial]
    fn mainnet_equal_secondary_flag_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert!(matches!(
            network_context_for_command(
                &profile(true),
                "flags",
                EndpointFlags {
                    secondary_rpc_url: Some("https://secondary.example"),
                    ..flags()
                }
            ),
            Err(WalletError::Validation(
                ValidationError::ProfileNonOverlayableField {
                    field: "secondary_rpc_url"
                }
            ))
        ));
    }

    fn rpc_url_arg() -> clap::Arg {
        clap::Arg::new("rpc_url").long("rpc-url")
    }

    #[test]
    fn endpoint_url_flag_accepts_credential_free_urls_unchanged() {
        use clap::builder::TypedValueParser;
        for value in [
            "http://127.0.0.1:8080",
            "https://soroban-testnet.stellar.org",
        ] {
            assert_eq!(
                EndpointUrlFlag
                    .parse_ref(
                        &clap::Command::new("test"),
                        Some(&rpc_url_arg()),
                        value.as_ref()
                    )
                    .unwrap(),
                value
            );
        }
    }

    #[test]
    fn endpoint_url_flag_refuses_userinfo_without_echoing_it() {
        use clap::builder::TypedValueParser;
        for value in [
            "https://loginsentinel:secret@rpc.example",
            "https://loginsentinel@rpc.example",
        ] {
            let error = EndpointUrlFlag
                .parse_ref(
                    &clap::Command::new("test"),
                    Some(&rpc_url_arg()),
                    value.as_ref(),
                )
                .unwrap_err()
                .to_string();
            assert!(!error.contains("loginsentinel"));
            assert!(!error.contains("secret"));
            assert!(error.contains("`--rpc-url` never carries credentials"));
        }
    }

    #[tokio::test]
    async fn check_endpoint_identity_preserves_protection_requirements() {
        use stellar_agent_core::profile::{ProtectionRequirements, ProtectionSetting};
        use wiremock::{Mock, MockServer, matchers::method};

        let protected_testnet = ProtectionRequirements::derive(
            Caip2::Testnet,
            Some(ProtectionSetting::MainnetEquivalent),
        )
        .unwrap();
        let standard_testnet =
            ProtectionRequirements::derive(Caip2::Testnet, Some(ProtectionSetting::Standard))
                .unwrap();
        let mainnet = ProtectionRequirements::derive(Caip2::Mainnet, None).unwrap();

        for (requirements, version, expect_ok) in [
            (protected_testnet, 28u32, false),
            (protected_testnet, 29, true),
            (protected_testnet, 30, true),
            (protected_testnet, 31, false),
            (standard_testnet, 31, true),
        ] {
            let rpc = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                    serde_json::json!({
                        "passphrase": stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                        "protocolVersion": version,
                    }),
                ))
                .mount(&rpc)
                .await;
            let context = NetworkContext::new(Caip2::Testnet, "https://rpc.example".to_owned())
                .with_test_transport_routes(&[("rpc.example", &rpc.uri())]);
            let client = context.primary_client().unwrap();
            let result = check_endpoint_identity(
                &client,
                &context,
                requirements,
                std::time::Duration::from_secs(5),
            )
            .await;
            if expect_ok {
                result.unwrap();
            } else {
                assert_eq!(
                    result.unwrap_err().code(),
                    "network.unsupported_protocol_version"
                );
            }
            assert_eq!(rpc.received_requests().await.unwrap().len(), 1);
        }

        for version in [30u32, 31] {
            let rpc = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                    serde_json::json!({
                        "passphrase": stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
                        "protocolVersion": version,
                    }),
                ))
                .mount(&rpc)
                .await;
            let context = NetworkContext::new(Caip2::Mainnet, "https://rpc.example".to_owned())
                .with_test_transport_routes(&[("rpc.example", &rpc.uri())]);
            let client = context.primary_client().unwrap();
            let result = check_endpoint_identity(
                &client,
                &context,
                mainnet,
                std::time::Duration::from_secs(5),
            )
            .await;
            if !stellar_agent_core::build_info::MAINNET_WRITE {
                assert_eq!(
                    result.unwrap_err().code(),
                    "network.mainnet_write_forbidden"
                );
                assert_eq!(rpc.received_requests().await.unwrap().len(), 0);
            } else if version == 30 {
                result.unwrap();
                assert_eq!(rpc.received_requests().await.unwrap().len(), 1);
            } else {
                assert_eq!(
                    result.unwrap_err().code(),
                    "network.unsupported_protocol_version"
                );
                assert_eq!(rpc.received_requests().await.unwrap().len(), 1);
            }
        }
    }
}

#[cfg(test)]
mod read_endpoint_tests {
    #![allow(clippy::unwrap_used, reason = "test-only assertions")]

    use super::*;
    use crate::common::test_support::{EnvGuard, save_profile};
    use stellar_agent_core::profile::name::PROFILE_ENV_VAR;

    /// `STELLAR_AGENT_PROFILE` selects a stored standard testnet profile when
    /// `--profile` is absent, and never a protected or missing one.
    #[test]
    #[serial_test::serial]
    fn the_environment_variable_selects_the_profile_after_the_flag() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        for (name, mainnet, protected) in [
            ("env", false, false),
            ("flag", false, false),
            ("main", true, false),
            ("guarded", false, true),
        ] {
            save_profile(home.path(), name, mainnet, protected);
        }
        let endpoint = |variable: &str, flag: Option<&str>| {
            let _variable = EnvGuard::set(PROFILE_ENV_VAR.to_owned(), variable);
            read_endpoint(flag, None)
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
            ("guarded", "profile.protected_requires_explicit_profile"),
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
    fn without_a_profile_name_the_endpoint_has_no_credential() {
        let _variable = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        save_profile(home.path(), "default", false, false);
        for (flag, expected) in [
            (None, TESTNET_RPC_URL),
            (
                Some("https://custom-rpc.example"),
                "https://custom-rpc.example",
            ),
            (
                Some("http://custom-rpc.example"),
                "http://custom-rpc.example",
            ),
        ] {
            assert!(
                matches!(
                    read_endpoint(None, flag).unwrap(),
                    ReadEndpoint::Standalone(url) if url == expected
                ),
                "{expected}"
            );
        }
    }

    /// `--profile` selects a profile of each kind with its own endpoint and
    /// chain, and a protected one refuses even an equal `--rpc-url`.
    #[test]
    #[serial_test::serial]
    fn a_named_profile_keeps_its_endpoint_and_protections() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        for (name, mainnet, protected) in [
            ("standard", false, false),
            ("protected", false, true),
            ("mainnet-default", true, false),
            ("mainnet-protected", true, true),
        ] {
            let profile = save_profile(home.path(), name, mainnet, protected);
            if protected || mainnet {
                assert_eq!(
                    read_endpoint(Some(name), Some(&profile.rpc_url))
                        .err()
                        .unwrap()
                        .code(),
                    "profile.non_overlayable_field",
                    "{name}"
                );
            }
            assert!(
                matches!(
                    read_endpoint(Some(name), None).unwrap(),
                    ReadEndpoint::Context(context)
                        if context.rpc_url == profile.rpc_url
                            && context.chain_id == profile.chain_id
                ),
                "{name}"
            );
        }
    }
}
