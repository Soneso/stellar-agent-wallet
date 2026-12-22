//! Network flags assert the chain of the loaded profile.
//!
//! Endpoint flags override standard testnet profiles and refuse protected profiles.
//! The context always starts with the loaded profile's chain and endpoints.
//!
//! # Two-layer mainnet defence
//!
//! Account deployment, smart-account writes, pool initialization and vault
//! writes refuse protected profiles before checking flags. Mainnet returns
//! `network.mainnet_write_forbidden` and protected testnet returns
//! `profile.protected_writes_unavailable`. Trade refuses mainnet after
//! building the network context. These refusals exit with code 1. Staged
//! `pay` and `claim` refuse mainnet before endpoint flags.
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
use stellar_agent_network::operational::{OperationalReport, operational_check};
use stellar_agent_network::{NetworkContext, StellarRpcClient};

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
    if let Some(routes) = crate::common::mainnet_write::test_routes_on_this_thread() {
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

/// The structural mainnet-write refusal for `chain`: `Some` on mainnet, `None`
/// otherwise.
///
/// Trade checks the context before signer access or RPC.
pub(crate) fn mainnet_write_refusal(chain: Caip2) -> Option<WalletError> {
    if chain.is_mainnet() {
        Some(WalletError::Network(NetworkError::MainnetWriteForbidden))
    } else {
        None
    }
}

/// The refusal of a staged mode on `chain`: `Some` on mainnet unless
/// `full_mode`, `None` otherwise.
///
/// A mainnet write runs build, confirmation, signing and submission in one
/// invocation, so `--build-only`, `--sign-only` and `--submit-only` are
/// refused before the write context is built. The check reads no file, no
/// keyring entry and no environment variable.
pub(crate) fn mainnet_mode_refusal(chain: Caip2, full_mode: bool) -> Option<WalletError> {
    mainnet_write_refusal(chain).filter(|_| !full_mode)
}

/// Asks the endpoint of `client` which network it serves, and requires it to
/// be the network of `context`.
///
/// A value verb reads the fee, the sequence, and the policy views it signs
/// against through one client, and sends through that same client. It runs
/// this check on that client before the first such read, so an endpoint
/// serving another network never supplies a value the verb signs. The submit
/// layer checks the sending client again before the send. Each check gets its
/// own budget, `timeout` from the moment it starts. The value verbs `pay`,
/// `claim`, `accounts create` and `trustline` pass
/// [`PRE_SEND_BUDGET`](stellar_agent_network::PRE_SEND_BUDGET), so their
/// `--timeout-seconds` bounds only the send and the confirmation poll; `pool
/// init` passes its own flag.
///
/// The probe requires the profile's actual chain and enforces the supported
/// protocol range when its effective requirements are protected.
///
/// # Errors
///
/// Returns the refusal of [`StellarRpcClient::probe_endpoint`]:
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
    let deadline = tokio::time::Instant::now() + timeout;
    client.probe_endpoint(requirements, deadline).await?;
    Ok(())
}

/// Checks that the endpoint of `client` is healthy and current, under
/// `deadline`.
///
/// A value verb runs this check after [`check_endpoint_identity`] on the same
/// client and before the first account read, on every network, so the
/// sequence, the fee, and the policy views it signs against come from an
/// endpoint whose latest ledger closed within 60 seconds of the host clock.
/// A mainnet build reads the account it signs against under the same
/// `deadline` through
/// [`stellar_agent_network::operational::read_within_readiness_deadline`],
/// and a mainnet write hands the report to its summary. The value verbs set
/// `deadline` a fresh
/// [`PRE_SEND_BUDGET`](stellar_agent_network::PRE_SEND_BUDGET) ahead; a check
/// that outlasts it refuses with `network.endpoint_not_ready`.
///
/// # Errors
///
/// Returns the refusal of
/// [`stellar_agent_network::operational::operational_check`]:
/// `network.endpoint_not_ready`, or `wallet.clock_error` when the host clock
/// cannot be read.
pub(crate) async fn check_endpoint_ready(
    client: &StellarRpcClient,
    deadline: tokio::time::Instant,
) -> Result<OperationalReport, WalletError> {
    operational_check(client, deadline).await
}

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
