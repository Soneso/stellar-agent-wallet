//! Stellar RPC `getFeeStats` typed wrapper for `stellar-agent-network`.
//!
//! Provides fee-stats fetching, percentile selection, and classic-fee
//! resolution for transaction construction.
//! Selects verified contract total fee bounds and checks full transaction totals.

use serde::{Deserialize, Serialize};
use stellar_agent_core::error::{
    DerivedFee, FeeSource, NetworkError, ValidationError, WalletError,
};
use stellar_agent_core::profile::schema::{Profile, ProviderRole};
use stellar_agent_core::{
    mainnet::verified_policy::VerifiedPolicy,
    policy::v1::schema::DEFAULT_CONTRACT_TRANSFER_MAX_FEE_STROOPS,
    profile::{ProtectionRequirements, caip2::Caip2},
    sac_payment::{ContractTransferFeeCap, SacPaymentError},
};
use stellar_rpc_client::{FeeStat, GetFeeStatsResponse};

use crate::client::StellarRpcClient;
use crate::rpc_endpoint::{ReadClientError, ReadEndpoint, build_read_client};

/// Operation count of the single-operation classic envelopes built by the
/// CLI and MCP handlers and accepted by the staged decoder.
pub const CLASSIC_SINGLE_OPERATION_COUNT: u32 = 1;

/// Errors returned by [`validate_rpc_url`] and [`validate_profile_rpc_url`].
///
/// Each variant names the rule the URL breaks and never the URL or any part
/// of it, because an RPC URL can carry a credential.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RpcUrlError {
    /// The URL could not be parsed as an absolute URL with a host.
    #[error("invalid RPC URL: it must be an absolute URL with a host")]
    InvalidUrl,
    /// The URL scheme is not HTTPS.
    #[error("non-HTTPS RPC URL not allowed: the URL must use https")]
    NonHttps,
    /// The URL contains embedded credentials.
    #[error("RPC URL must not contain embedded credentials")]
    CredentialsInUrl,
    /// The URL does not match any endpoint configured on the active profile.
    #[error("RPC URL is not a configured endpoint of the active profile")]
    NotConfiguredEndpoint,
}

/// Per-fee-class distribution returned by `getFeeStats`. Stroops are
/// per-operation, not per-transaction.
///
/// Every fee-denominated field (`max`, `min`, `mode`, `p10`..`p99`) is
/// encoded as a decimal string on the wire (`serde(with =
/// "stellar_agent_core::wire_stroops::u64")`): a JSON number backed by
/// `f64` cannot represent a `u64` stroop amount exactly once it exceeds
/// `2^53`. `transaction_count` and `ledger_count` are counts, not
/// stroop amounts, and stay plain JSON numbers. The Rust field types stay
/// `u64` throughout — `select()`/`from_rpc` arithmetic is unaffected — only
/// the wire encoding changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeeDistribution {
    /// Maximum fee observed.
    #[serde(with = "stellar_agent_core::wire_stroops::u64")]
    pub max: u64,
    /// Minimum fee observed.
    #[serde(with = "stellar_agent_core::wire_stroops::u64")]
    pub min: u64,
    /// Most frequently observed fee.
    #[serde(with = "stellar_agent_core::wire_stroops::u64")]
    pub mode: u64,
    /// 10th percentile.
    #[serde(with = "stellar_agent_core::wire_stroops::u64")]
    pub p10: u64,
    /// 20th percentile.
    #[serde(with = "stellar_agent_core::wire_stroops::u64")]
    pub p20: u64,
    /// 30th percentile.
    #[serde(with = "stellar_agent_core::wire_stroops::u64")]
    pub p30: u64,
    /// 40th percentile.
    #[serde(with = "stellar_agent_core::wire_stroops::u64")]
    pub p40: u64,
    /// 50th percentile.
    #[serde(with = "stellar_agent_core::wire_stroops::u64")]
    pub p50: u64,
    /// 60th percentile.
    #[serde(with = "stellar_agent_core::wire_stroops::u64")]
    pub p60: u64,
    /// 70th percentile.
    #[serde(with = "stellar_agent_core::wire_stroops::u64")]
    pub p70: u64,
    /// 80th percentile.
    #[serde(with = "stellar_agent_core::wire_stroops::u64")]
    pub p80: u64,
    /// 90th percentile.
    #[serde(with = "stellar_agent_core::wire_stroops::u64")]
    pub p90: u64,
    /// 95th percentile.
    #[serde(with = "stellar_agent_core::wire_stroops::u64")]
    pub p95: u64,
    /// 99th percentile.
    #[serde(with = "stellar_agent_core::wire_stroops::u64")]
    pub p99: u64,
    /// Transactions included in the distribution.
    pub transaction_count: u64,
    /// Consecutive ledgers included in the distribution.
    pub ledger_count: u64,
}

/// Resolved view of `getFeeStats`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeeStatsView {
    /// Classic inclusion fee distribution.
    pub inclusion_fee: FeeDistribution,
    /// Soroban inclusion fee distribution.
    pub soroban_inclusion_fee: FeeDistribution,
    /// Latest ledger used by the RPC server.
    pub latest_ledger: u32,
}

impl FeeStatsView {
    /// Maps the upstream RPC response into the wallet view.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::RpcResponseMalformed`] if any string fee field
    /// fails to parse as a `u64`.
    pub(crate) fn from_rpc(response: &GetFeeStatsResponse) -> Result<Self, NetworkError> {
        Ok(Self {
            inclusion_fee: FeeDistribution::from_rpc(&response.inclusion_fee)?,
            soroban_inclusion_fee: FeeDistribution::from_rpc(&response.soroban_inclusion_fee)?,
            latest_ledger: response.latest_ledger,
        })
    }
}

impl FeeDistribution {
    fn from_rpc(stat: &FeeStat) -> Result<Self, NetworkError> {
        Ok(Self {
            max: parse_fee_field("max", &stat.max)?,
            min: parse_fee_field("min", &stat.min)?,
            mode: parse_fee_field("mode", &stat.mode)?,
            p10: parse_fee_field("p10", &stat.p10)?,
            p20: parse_fee_field("p20", &stat.p20)?,
            p30: parse_fee_field("p30", &stat.p30)?,
            p40: parse_fee_field("p40", &stat.p40)?,
            p50: parse_fee_field("p50", &stat.p50)?,
            p60: parse_fee_field("p60", &stat.p60)?,
            p70: parse_fee_field("p70", &stat.p70)?,
            p80: parse_fee_field("p80", &stat.p80)?,
            p90: parse_fee_field("p90", &stat.p90)?,
            p95: parse_fee_field("p95", &stat.p95)?,
            p99: parse_fee_field("p99", &stat.p99)?,
            transaction_count: u64::from(stat.transaction_count),
            ledger_count: u64::from(stat.ledger_count),
        })
    }
}

/// Fee percentile selector for a supplied classic or Soroban distribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeePercentile {
    /// p10.
    P10,
    /// p20.
    P20,
    /// p30.
    P30,
    /// p40.
    P40,
    /// p50.
    P50,
    /// p60.
    P60,
    /// p70.
    P70,
    /// p80.
    P80,
    /// p90.
    P90,
    /// p95.
    P95,
    /// p99.
    P99,
}

impl FeePercentile {
    /// Returns the wire label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::P10 => "p10",
            Self::P20 => "p20",
            Self::P30 => "p30",
            Self::P40 => "p40",
            Self::P50 => "p50",
            Self::P60 => "p60",
            Self::P70 => "p70",
            Self::P80 => "p80",
            Self::P90 => "p90",
            Self::P95 => "p95",
            Self::P99 => "p99",
        }
    }

    /// Selects this percentile from the supplied fee distribution.
    #[must_use]
    pub fn select(self, distribution: &FeeDistribution) -> u64 {
        match self {
            Self::P10 => distribution.p10,
            Self::P20 => distribution.p20,
            Self::P30 => distribution.p30,
            Self::P40 => distribution.p40,
            Self::P50 => distribution.p50,
            Self::P60 => distribution.p60,
            Self::P70 => distribution.p70,
            Self::P80 => distribution.p80,
            Self::P90 => distribution.p90,
            Self::P95 => distribution.p95,
            Self::P99 => distribution.p99,
        }
    }
}

/// Parsed classic fee choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassicFeeChoice {
    /// Use profile/default fee.
    ProfileDefault,
    /// Use an explicit per-op fee.
    Explicit(u32),
    /// Fetch `getFeeStats` and use a percentile.
    Auto(FeePercentile),
}

/// Resolved classic fee selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassicFeeSelection {
    /// Selected per-operation fee in stroops.
    ///
    /// Encoded as a decimal string on the wire (`serde(with =
    /// "stellar_agent_core::wire_stroops::u32")`). The Rust field type
    /// stays `u32` — arithmetic call sites are unaffected.
    #[serde(with = "stellar_agent_core::wire_stroops::u32")]
    pub per_op_stroops: u32,
    /// Selection label (`explicit`, `profile_default`, or percentile label).
    pub selected_fee_percentile: String,
}

/// The argument a refused fee choice names; the rejected text never appears.
const FEE_FIELD: &str = "--fee";

/// Parses `<integer>`, `auto`, `auto:pNN`, or `None`.
///
/// # Errors
///
/// Returns [`WalletError::Validation`] for unknown grammar or invalid numeric
/// values.
pub fn parse_classic_fee_choice(raw: Option<&str>) -> Result<ClassicFeeChoice, WalletError> {
    let Some(raw) = raw else {
        return Ok(ClassicFeeChoice::ProfileDefault);
    };
    let value = raw.trim();
    if value == "auto" {
        return Ok(ClassicFeeChoice::Auto(FeePercentile::P95));
    }
    if let Some(percentile) = value.strip_prefix("auto:") {
        return parse_percentile(percentile).map(ClassicFeeChoice::Auto);
    }
    value
        .parse::<u32>()
        .map(ClassicFeeChoice::Explicit)
        .map_err(|_| {
            WalletError::Validation(ValidationError::AmountMalformed {
                field: FEE_FIELD.into(),
            })
        })
}

/// Resolves a parsed fee choice.
///
/// # Errors
///
/// Returns a typed validation error when a percentile does not fit in `u32`.
pub async fn resolve_classic_fee_selection(
    client: &StellarRpcClient,
    default_per_op_stroops: u32,
    choice: ClassicFeeChoice,
) -> Result<ClassicFeeSelection, WalletError> {
    match choice {
        ClassicFeeChoice::ProfileDefault => Ok(ClassicFeeSelection {
            per_op_stroops: default_per_op_stroops,
            selected_fee_percentile: "profile_default".to_owned(),
        }),
        ClassicFeeChoice::Explicit(per_op_stroops) => Ok(ClassicFeeSelection {
            per_op_stroops,
            selected_fee_percentile: "explicit".to_owned(),
        }),
        ClassicFeeChoice::Auto(percentile) => {
            let stats = fetch_fee_stats(client).await?;
            let selected = percentile.select(&stats.inclusion_fee);
            let per_op_stroops = u32::try_from(selected).map_err(|_| {
                WalletError::Validation(ValidationError::AmountOutOfRange {
                    field: "the selected percentile fee".into(),
                })
            })?;
            Ok(ClassicFeeSelection {
                per_op_stroops,
                selected_fee_percentile: percentile.label().to_owned(),
            })
        }
    }
}

/// Names the source of the per-operation fee a parsed choice resolves to,
/// for the fee-cap refusals of [`check_classic_fee_cap`] and of
/// [`rebuild_canonical`](crate::operation_entry::rebuild_canonical).
///
/// `default_source` is the source of the fee a [`ClassicFeeChoice::ProfileDefault`]
/// choice resolves to: [`FeeSource::ProfileDefault`] for a stage that reads
/// `classic_fee_per_op_stroops`, [`FeeSource::CommandDefault`] for a stage
/// that uses its built-in default fee, [`FeeSource::Envelope`] for a stage
/// that pays a prepared envelope's fee. The rebuild takes it from the
/// request's `default_fee_source`.
#[must_use]
pub fn classic_fee_source(choice: ClassicFeeChoice, default_source: FeeSource) -> FeeSource {
    match choice {
        ClassicFeeChoice::ProfileDefault => default_source,
        ClassicFeeChoice::Explicit(_) => FeeSource::Explicit,
        ClassicFeeChoice::Auto(percentile) => FeeSource::Selected {
            percentile: percentile.label().to_owned(),
        },
    }
}

/// Like [`classic_fee_source`], naming `explicit_argument` when the caller
/// passed an explicit per-operation fee (for example `"fee"` over MCP).
#[must_use]
pub fn classic_fee_source_for_argument(
    choice: ClassicFeeChoice,
    default_source: FeeSource,
    explicit_argument: &'static str,
) -> FeeSource {
    match classic_fee_source(choice, default_source) {
        FeeSource::Explicit => FeeSource::ExplicitArgument {
            argument: explicit_argument,
        },
        other => other,
    }
}

/// Checks a built CLI envelope's resolved fee against the profile cap.
///
/// A [`ClassicFeeChoice::ProfileDefault`] choice is reported as
/// [`FeeSource::CommandDefault`], because the CLI build uses its built-in fee
/// and does not read `classic_fee_per_op_stroops`.
///
/// # Errors
///
/// Returns the refusal of [`check_classic_fee_cap`].
pub fn check_built_fee_cap(
    per_op: u32,
    choice: ClassicFeeChoice,
    profile: &Profile,
) -> Result<(), WalletError> {
    check_classic_fee_cap(
        per_op,
        classic_fee_source(choice, FeeSource::CommandDefault),
        profile,
    )
}

/// Selects the signed full transaction fee bound for contract transfers.
///
/// This chain-only compatibility entry applies default protections for `chain`.
/// Profile-aware callers use [`contract_transfer_fee_cap_for_requirements`].
///
/// # Errors
/// Returns `validation.contract_transfer_fee_cap_required` on mainnet without
/// a cap in the verified policy.
pub fn contract_transfer_fee_cap(
    chain: Caip2,
    policy: Option<&VerifiedPolicy>,
) -> Result<ContractTransferFeeCap, WalletError> {
    contract_transfer_fee_cap_for_protected(chain.is_mainnet(), policy)
}

/// Selects the signed full transaction fee bound for contract transfers under `requirements`.
///
/// Standard testnet uses the default when verified metadata has no cap. Protected
/// profiles require owner-verified consent in both builds.
///
/// # Errors
/// Returns `validation.contract_transfer_fee_cap_required` on protected profiles
/// without a verified cap.
pub fn contract_transfer_fee_cap_for_requirements(
    requirements: ProtectionRequirements,
    policy: Option<&VerifiedPolicy>,
) -> Result<ContractTransferFeeCap, WalletError> {
    contract_transfer_fee_cap_for_protected(requirements.is_protected(), policy)
}

fn contract_transfer_fee_cap_for_protected(
    protected: bool,
    policy: Option<&VerifiedPolicy>,
) -> Result<ContractTransferFeeCap, WalletError> {
    match policy.and_then(VerifiedPolicy::contract_transfer_max_fee_stroops) {
        Some(stroops) => Ok(ContractTransferFeeCap {
            stroops,
            signed: true,
        }),
        None if protected => Err(SacPaymentError::FeeConsentRequired.into()),
        None => Ok(ContractTransferFeeCap {
            stroops: DEFAULT_CONTRACT_TRANSFER_MAX_FEE_STROOPS,
            signed: false,
        }),
    }
}

/// Checks the full transaction fee, including resources and restoration.
///
/// Equality passes. This arithmetic check accepts caller-supplied bounds;
/// the cap's descriptive `signed` flag grants no authority.
///
/// # Errors
/// Returns `validation.contract_transfer_fee_exceeded` above the cap.
pub fn check_contract_transfer_fee_cap(
    total_stroops: u64,
    cap: ContractTransferFeeCap,
) -> Result<(), WalletError> {
    if total_stroops > u64::from(cap.stroops) {
        return Err(SacPaymentError::FeeExceeded.into());
    }
    Ok(())
}

/// Checks a classic per-operation fee against the profile's
/// `classic_max_fee_per_op_stroops` before a stage signs or sends.
///
/// A fee equal to the cap passes. Standard testnet may omit the cap. Protected
/// profiles (mainnet and protected testnet) require a stored cap in both builds.
///
/// # Errors
///
/// - [`ValidationError::MainnetFeeCapRequired`] for a protected profile that
///   sets no cap.
/// - [`ValidationError::FeeAboveCap`] for a fee above the cap; its text names
///   `fee_source`.
pub fn check_classic_fee_cap(
    per_op: u32,
    fee_source: FeeSource,
    profile: &Profile,
) -> Result<(), WalletError> {
    match profile.classic_max_fee_per_op_stroops {
        None if profile.protection_requirements().is_protected() => Err(WalletError::Validation(
            ValidationError::MainnetFeeCapRequired,
        )),
        Some(cap) if per_op > cap => Err(WalletError::Validation(ValidationError::FeeAboveCap {
            per_op: DerivedFee::new(per_op, &fee_source),
            cap,
            fee_source,
        })),
        _ => Ok(()),
    }
}

/// Returns the tighter stored and signed classic fee cap.
#[must_use]
pub fn effective_classic_fee_cap(profile: &Profile, signed: u32) -> u32 {
    profile
        .classic_max_fee_per_op_stroops
        .map_or(signed, |cap| cap.min(signed))
}

/// Selects the effective classic per-operation fee cap for signed write enforcement.
///
/// Protected profiles require a signed cap even when `classic_max_fee_per_op_stroops`
/// is set; when both exist, the smaller bound governs. Standard profiles accept
/// either cap or none.
///
/// # Errors
/// Returns [`ValidationError::MainnetFeeCapRequired`] on a protected profile
/// without a signed cap.
pub fn select_signed_classic_fee_cap(
    profile: &Profile,
    signed: Option<u32>,
) -> Result<Option<u32>, WalletError> {
    if profile.protection_requirements().is_protected() && signed.is_none() {
        return Err(WalletError::Validation(
            ValidationError::MainnetFeeCapRequired,
        ));
    }
    if let (Some(profile_cap), Some(signed_cap)) = (profile.classic_max_fee_per_op_stroops, signed)
        && profile_cap > signed_cap
    {
        tracing::warn!("profile classic fee cap exceeds signed cap; using signed cap");
    }
    Ok(match signed {
        Some(signed) => Some(effective_classic_fee_cap(profile, signed)),
        None => profile.classic_max_fee_per_op_stroops,
    })
}

/// Checks the tighter of the signed and profile classic fee caps.
///
/// Protected profiles require a signed cap through [`select_signed_classic_fee_cap`].
///
/// # Errors
/// Refuses a fee above the effective cap or a protected profile without a signed cap.
pub fn check_classic_fee_cap_signed(
    per_op: u32,
    fee_source: FeeSource,
    profile: &Profile,
    signed: Option<u32>,
) -> Result<(), WalletError> {
    match select_signed_classic_fee_cap(profile, signed)? {
        Some(cap) if per_op > cap => Err(WalletError::Validation(ValidationError::FeeAboveCap {
            per_op: DerivedFee::new(per_op, &fee_source),
            cap,
            fee_source,
        })),
        _ => Ok(()),
    }
}

/// Fetches fee stats through a [`StellarRpcClient`].
///
/// # Errors
///
/// Returns [`NetworkError::RpcCredentialRejected`] when the endpoint answers
/// HTTP 401 or 403, [`NetworkError::RpcUnreachable`] on other RPC failures,
/// or [`NetworkError::RpcResponseMalformed`] on parse failures.
pub async fn fetch_fee_stats(client: &StellarRpcClient) -> Result<FeeStatsView, NetworkError> {
    client.get_fee_stats().await
}

/// Phase-distinguishing failures returned by [`read_fee_statistics`].
///
/// Separates endpoint input/client construction failures from `getFeeStats`
/// fetch failures so CLI and MCP adapters preserve their existing error
/// channels and redaction contracts.
#[derive(Debug, thiserror::Error)]
pub enum FeeReadCompositionError {
    /// Endpoint override validation or client construction failed in `build_read_client`.
    #[error("{0}")]
    Client(ReadClientError),
    /// The `getFeeStats` RPC call or response parse failed in [`fetch_fee_stats`].
    #[error("{0}")]
    Fetch(NetworkError),
}

/// Constructs a client from `endpoint` and fetches Stellar RPC fee statistics once.
///
/// Endpoint provenance is supplied explicitly via [`ReadEndpoint`]. This helper
/// performs no profile resolution, policy evaluation, fee selection, percentile
/// choice, retry, or signing-key access.
///
/// # Order and side effects
///
/// 1. Calls `build_read_client` once to admit any profile override origin and
///    construct one client with exact primary credential binding.
/// 2. Calls [`fetch_fee_stats`] once and returns the resulting [`FeeStatsView`]
///    unchanged.
///
/// # Errors
///
/// - [`FeeReadCompositionError::Client`] when `build_read_client` rejects an
///   override input, credential, or transport URL before sending any request.
/// - [`FeeReadCompositionError::Fetch`] when [`fetch_fee_stats`] fails with
///   HTTP 401/403 credential rejection, transport/RPC failure, or malformed
///   response fields.
pub async fn read_fee_statistics(
    endpoint: ReadEndpoint<'_>,
) -> Result<FeeStatsView, FeeReadCompositionError> {
    let client = build_read_client(endpoint).map_err(FeeReadCompositionError::Client)?;
    fetch_fee_stats(&client)
        .await
        .map_err(FeeReadCompositionError::Fetch)
}

/// Validates an explicit RPC URL override as an HTTPS URL without credentials.
///
/// # Errors
///
/// Returns [`RpcUrlError`] if the URL is malformed, non-HTTPS, or credentialed.
pub fn validate_rpc_url(url: &str) -> Result<(), RpcUrlError> {
    validate_rpc_url_inner(url, false)
}

/// Validates that `url` carries no credentials and has the same scheme, host,
/// and port as an endpoint configured on `profile` (`rpc_url`,
/// `secondary_rpc_url`, or `oracle_provider_url`).
///
/// # Errors
///
/// Returns [`RpcUrlError::InvalidUrl`] when `url` is not an absolute URL with a
/// host, [`RpcUrlError::CredentialsInUrl`] when `url` carries embedded
/// credentials, or [`RpcUrlError::NotConfiguredEndpoint`] when no endpoint
/// configured on `profile` shares its scheme, host, and port.
pub fn validate_profile_rpc_url(url: &str, profile: &Profile) -> Result<(), RpcUrlError> {
    let parsed = url::Url::parse(url).map_err(|_| RpcUrlError::InvalidUrl)?;
    if parsed.username() != "" || parsed.password().is_some() {
        return Err(RpcUrlError::CredentialsInUrl);
    }
    let target = url_origin(&parsed).ok_or(RpcUrlError::InvalidUrl)?;
    let configured = [
        ProviderRole::Primary,
        ProviderRole::Secondary,
        ProviderRole::Oracle,
    ]
    .into_iter()
    .filter_map(|role| profile.role_url(role))
    .filter_map(|configured_url| url::Url::parse(configured_url).ok())
    .any(|configured_url| url_origin(&configured_url) == Some(target));
    if configured {
        Ok(())
    } else {
        Err(RpcUrlError::NotConfiguredEndpoint)
    }
}

/// Validates an RPC URL override, additionally allowing loopback addresses.
#[cfg(any(test, feature = "test-loopback"))]
#[doc(hidden)]
pub fn validate_rpc_url_allowing_loopback(url: &str) -> Result<(), RpcUrlError> {
    validate_rpc_url_inner(url, true)
}

fn parse_fee_field(field: &'static str, raw: &str) -> Result<u64, NetworkError> {
    raw.parse::<u64>()
        .map_err(|e| NetworkError::RpcResponseMalformed {
            method: "getFeeStats".to_owned(),
            detail: format!("field {field}: {e}"),
        })
}

fn parse_percentile(raw: &str) -> Result<FeePercentile, WalletError> {
    match raw {
        "p10" => Ok(FeePercentile::P10),
        "p20" => Ok(FeePercentile::P20),
        "p30" => Ok(FeePercentile::P30),
        "p40" => Ok(FeePercentile::P40),
        "p50" => Ok(FeePercentile::P50),
        "p60" => Ok(FeePercentile::P60),
        "p70" => Ok(FeePercentile::P70),
        "p80" => Ok(FeePercentile::P80),
        "p90" => Ok(FeePercentile::P90),
        "p95" => Ok(FeePercentile::P95),
        "p99" => Ok(FeePercentile::P99),
        _ => Err(WalletError::Validation(ValidationError::AmountMalformed {
            field: FEE_FIELD.into(),
        })),
    }
}

fn url_origin(url: &url::Url) -> Option<(&str, &str, Option<u16>)> {
    url.host_str()
        .map(|host| (url.scheme(), host, url.port_or_known_default()))
}

fn validate_rpc_url_inner(url: &str, allow_loopback: bool) -> Result<(), RpcUrlError> {
    let parsed = url::Url::parse(url).map_err(|_| RpcUrlError::InvalidUrl)?;
    if parsed.username() != "" || parsed.password().is_some() {
        return Err(RpcUrlError::CredentialsInUrl);
    }

    let host = parsed.host_str().ok_or(RpcUrlError::InvalidUrl)?;

    // `url::Url::host_str` returns IPv6 hosts in bracketed form (`[::1]`), so the
    // loopback set matches that form rather than a bare `::1`.
    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "[::1]");
    if allow_loopback && is_loopback {
        return Ok(());
    }

    if parsed.scheme() != "https" {
        return Err(RpcUrlError::NonHttps);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::unwrap_used, reason = "test assertions")]

    use super::*;

    #[test]
    #[serial_test::serial]
    fn contract_fee_lookup_uses_only_verified_metadata() {
        use crate::{check_contract_transfer_fee_cap, contract_transfer_fee_cap};
        use ed25519_dalek::SigningKey;
        use stellar_agent_core::policy::v1::{
            PolicyEngineV1,
            canonical::canonical_bytes,
            criteria::state_store::PolicyStateStore,
            loader::load_signed_policy_text,
            signature::{digest, sign},
            verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
        };

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        let window = dir.path().join("state.window");
        let key = SigningKey::from_bytes(&[31; 32]);
        let public = key.verifying_key().to_bytes();
        let profile = testnet(Some(100));
        assert_eq!(
            contract_transfer_fee_cap(Caip2::Testnet, None).unwrap(),
            ContractTransferFeeCap {
                stroops: 1_000_000,
                signed: false
            }
        );
        assert_eq!(
            contract_transfer_fee_cap(mainnet(Some(100)).chain_id, None)
                .unwrap_err()
                .code(),
            "validation.contract_transfer_fee_cap_required"
        );
        for version in [1, 2] {
            for cap in [None, Some(0), Some(1_000_000), Some(u32::MAX)] {
                let sequence = if version == 2 { "sequence = 1\n" } else { "" };
                let field = cap.map_or_else(String::new, |value| {
                    format!("contract_transfer_max_fee_stroops = {value}\n")
                });
                let body =
                    format!("version = {version}\nscope = \"profile:fees\"\n{sequence}{field}");
                let signed = format!(
                    "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                    stellar_strkey::ed25519::PublicKey(public),
                    stellar_agent_core::hex::encode(&sign(
                        &digest(&canonical_bytes(&body).unwrap()),
                        &key
                    ))
                );
                std::fs::write(&path, &signed).unwrap();
                let policy = load_verified_policy(
                    &PolicyLoad {
                        path: &path,
                        profile: &profile,
                        profile_name: "fees",
                        owner_pubkey: &public,
                        owner_source: OwnerKeySource::Keyring,
                        window_path: &window,
                    },
                    PolicyStateStore::new(),
                    PinMode::CompareOnly,
                )
                .unwrap();
                let selected = contract_transfer_fee_cap(profile.chain_id, Some(&policy)).unwrap();
                assert_eq!(
                    selected,
                    ContractTransferFeeCap {
                        stroops: cap.unwrap_or(DEFAULT_CONTRACT_TRANSFER_MAX_FEE_STROOPS),
                        signed: cap.is_some()
                    }
                );
                match cap {
                    Some(value) => {
                        assert_eq!(
                            contract_transfer_fee_cap(Caip2::Mainnet, Some(&policy))
                                .unwrap()
                                .stroops,
                            value
                        );
                        assert!(
                            check_contract_transfer_fee_cap(u64::from(value), selected).is_ok()
                        );
                    }
                    None => assert_eq!(
                        contract_transfer_fee_cap(Caip2::Mainnet, Some(&policy))
                            .unwrap_err()
                            .code(),
                        "validation.contract_transfer_fee_cap_required"
                    ),
                }
                let document =
                    load_signed_policy_text(&signed, "fees", &public, &profile.network_passphrase)
                        .unwrap();
                let descriptive = VerifiedPolicy::for_test(
                    [0; 32],
                    std::sync::Arc::new(PolicyEngineV1::new(document, "fees".into())),
                );
                assert_eq!(
                    contract_transfer_fee_cap(Caip2::Mainnet, Some(&descriptive))
                        .unwrap_err()
                        .code(),
                    "validation.contract_transfer_fee_cap_required"
                );
            }
        }
    }

    #[test]
    fn contract_fee_checker_preserves_total_width() {
        for signed in [false, true] {
            for cap in [0, 1_000_000, u32::MAX] {
                let bound = ContractTransferFeeCap {
                    stroops: cap,
                    signed,
                };
                assert!(crate::check_contract_transfer_fee_cap(u64::from(cap), bound).is_ok());
                for total in [u64::from(cap) + 1, u64::from(u32::MAX) + 1, u64::MAX] {
                    assert_eq!(
                        crate::check_contract_transfer_fee_cap(total, bound)
                            .unwrap_err()
                            .code(),
                        "validation.contract_transfer_fee_exceeded"
                    );
                }
            }
        }
    }

    fn testnet(cap: Option<u32>) -> Profile {
        Profile::builder_testnet_named("fees", "signer", "fees", "nonce", "fees")
            .classic_max_fee_per_op_stroops(cap)
            .build()
    }

    fn mainnet(cap: Option<u32>) -> Profile {
        Profile::builder_mainnet_named(
            "fees",
            "https://rpc.example",
            "signer",
            "fees",
            "nonce",
            "fees",
        )
        .classic_max_fee_per_op_stroops(cap)
        .build()
    }

    fn above_cap_text(result: Result<(), WalletError>) -> String {
        match result {
            Err(WalletError::Validation(ValidationError::FeeAboveCap { cap: 500, .. })) => {
                result.unwrap_err().to_string()
            }
            other => panic!("expected FeeAboveCap for 501 over 500, got {other:?}"),
        }
    }

    #[test]
    #[serial_test::serial]
    fn mainnet_without_cap_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let error = check_classic_fee_cap(100, FeeSource::Explicit, &mainnet(None)).unwrap_err();
        assert_eq!(error.code(), "validation.mainnet_fee_cap_required");
    }

    #[test]
    #[serial_test::serial]
    fn mainnet_with_cap_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert!(check_classic_fee_cap(100, FeeSource::Explicit, &mainnet(Some(10_000))).is_ok());
    }

    #[test]
    #[serial_test::serial]
    fn testnet_without_cap_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert!(check_classic_fee_cap(u32::MAX, FeeSource::Explicit, &testnet(None)).is_ok());
    }

    #[test]
    #[serial_test::serial]
    fn fee_equal_to_cap_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert!(check_classic_fee_cap(500, FeeSource::Envelope, &testnet(Some(500))).is_ok());
        assert!(check_classic_fee_cap(500, FeeSource::Envelope, &mainnet(Some(500))).is_ok());
    }

    #[test]
    #[serial_test::serial]
    fn fee_above_cap_names_its_source() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = testnet(Some(500));
        let selected = FeeSource::Selected {
            percentile: "p95".to_owned(),
        };
        let check = |source| check_classic_fee_cap(501, source, &profile);
        assert_eq!(
            check(selected.clone()).unwrap_err().code(),
            "fees.percentile_exceeds_cap"
        );
        assert!(above_cap_text(check(selected)).starts_with("auto-selected per-operation fee 501"));
        assert_eq!(
            above_cap_text(check(FeeSource::Explicit)),
            "--fee must be a per-operation stroop amount within classic_max_fee_per_op_stroops; \
             lower --fee or raise classic_max_fee_per_op_stroops."
        );
        assert_eq!(
            above_cap_text(check(FeeSource::ProfileDefault)),
            "classic_fee_per_op_stroops must not exceed classic_max_fee_per_op_stroops; lower \
             classic_fee_per_op_stroops or raise classic_max_fee_per_op_stroops."
        );
        assert!(above_cap_text(check(FeeSource::CommandDefault)).starts_with("the default"));
        assert!(above_cap_text(check(FeeSource::Envelope)).starts_with("the envelope's"));
        let mainnet = mainnet(Some(500));
        assert!(
            above_cap_text(check_classic_fee_cap(501, FeeSource::Explicit, &mainnet))
                .starts_with("--fee must be")
        );
    }

    #[test]
    fn fee_source_follows_the_choice() {
        assert_eq!(
            classic_fee_source(ClassicFeeChoice::Explicit(5), FeeSource::CommandDefault),
            FeeSource::Explicit
        );
        assert_eq!(
            classic_fee_source(
                ClassicFeeChoice::Auto(FeePercentile::P90),
                FeeSource::ProfileDefault
            ),
            FeeSource::Selected {
                percentile: "p90".to_owned()
            }
        );
        assert_eq!(
            classic_fee_source(ClassicFeeChoice::ProfileDefault, FeeSource::CommandDefault),
            FeeSource::CommandDefault
        );
        assert_eq!(
            classic_fee_source(ClassicFeeChoice::ProfileDefault, FeeSource::ProfileDefault),
            FeeSource::ProfileDefault
        );
    }

    #[test]
    #[serial_test::serial]
    fn fee_source_for_argument_names_explicit_surface_argument() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        assert_eq!(
            classic_fee_source_for_argument(
                ClassicFeeChoice::Explicit(200),
                FeeSource::ProfileDefault,
                "fee",
            ),
            FeeSource::ExplicitArgument { argument: "fee" }
        );
        assert_eq!(
            classic_fee_source_for_argument(
                ClassicFeeChoice::Auto(FeePercentile::P95),
                FeeSource::ProfileDefault,
                "fee",
            ),
            FeeSource::Selected {
                percentile: "p95".to_owned(),
            }
        );
        assert_eq!(
            classic_fee_source_for_argument(
                ClassicFeeChoice::ProfileDefault,
                FeeSource::ProfileDefault,
                "fee",
            ),
            FeeSource::ProfileDefault
        );

        let profile = testnet(Some(500));
        let err = check_classic_fee_cap(
            501,
            FeeSource::ExplicitArgument { argument: "fee" },
            &profile,
        )
        .unwrap_err();
        assert_eq!(err.code(), "fees.percentile_exceeds_cap");
        assert_eq!(
            err.to_string(),
            "fee must be a per-operation stroop amount within classic_max_fee_per_op_stroops; \
             lower fee or raise classic_max_fee_per_op_stroops."
        );
        stellar_agent_test_support::rejected_value::assert_no_marker(&err, "501");
        assert_eq!(
            DerivedFee::new(424_242, &FeeSource::ExplicitArgument { argument: "fee" }).stroops(),
            None
        );
    }
    #[test]
    #[serial_test::serial]
    fn effective_fee_cap_is_tighter_cap() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut profile = Profile::builder_mainnet_named(
            "fees",
            "https://rpc.example.invalid",
            "s",
            "a",
            "n",
            "a",
        )
        .build();
        for (configured, expected) in [(None, 500), (Some(900), 500), (Some(200), 200)] {
            profile.classic_max_fee_per_op_stroops = configured;
            assert_eq!(effective_classic_fee_cap(&profile, 500), expected);
            assert!(
                check_classic_fee_cap_signed(expected, FeeSource::Envelope, &profile, Some(500))
                    .is_ok()
            );
            assert_eq!(
                check_classic_fee_cap_signed(
                    expected + 1,
                    FeeSource::Envelope,
                    &profile,
                    Some(500)
                )
                .unwrap_err()
                .code(),
                "fees.percentile_exceeds_cap"
            );
        }
    }

    fn protected_testnet(cap: Option<u32>) -> Profile {
        Profile::builder_testnet_named("fees", "signer", "fees", "nonce", "fees")
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .rpc_url("https://rpc.example")
            .classic_max_fee_per_op_stroops(cap)
            .build()
    }

    #[test]
    #[serial_test::serial]
    fn protected_classic_cap_matrix() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let sources = [
            FeeSource::Selected {
                percentile: "p95".to_owned(),
            },
            FeeSource::Explicit,
            FeeSource::ExplicitArgument { argument: "fee" },
            FeeSource::ProfileDefault,
            FeeSource::CommandDefault,
            FeeSource::Envelope,
        ];

        for build_profile in [protected_testnet, mainnet] {
            // Stored-cap checks refuse absent stored cap in both builds.
            let missing = build_profile(None);
            for source in &sources {
                let err = check_classic_fee_cap(100, source.clone(), &missing).unwrap_err();
                assert_eq!(err.code(), "validation.mainnet_fee_cap_required");
                assert!(
                    err.to_string().contains("protected profile"),
                    "truthful protected diagnostic: {err}"
                );
            }
            for choice in [
                ClassicFeeChoice::ProfileDefault,
                ClassicFeeChoice::Explicit(100),
                ClassicFeeChoice::Auto(FeePercentile::P95),
            ] {
                let err = check_built_fee_cap(100, choice, &missing).unwrap_err();
                assert_eq!(err.code(), "validation.mainnet_fee_cap_required");
            }

            // Stored-cap check accepts equality and refuses cap + 1, including u32::MAX.
            let bounded = build_profile(Some(500));
            for source in &sources {
                assert!(check_classic_fee_cap(500, source.clone(), &bounded).is_ok());
                let err = check_classic_fee_cap(501, source.clone(), &bounded).unwrap_err();
                assert_eq!(err.code(), "fees.percentile_exceeds_cap");
            }
            assert!(check_built_fee_cap(500, ClassicFeeChoice::ProfileDefault, &bounded).is_ok());
            assert_eq!(
                check_built_fee_cap(501, ClassicFeeChoice::ProfileDefault, &bounded)
                    .unwrap_err()
                    .code(),
                "fees.percentile_exceeds_cap"
            );
            let max_cap = build_profile(Some(u32::MAX));
            assert!(check_classic_fee_cap(u32::MAX, FeeSource::Envelope, &max_cap).is_ok());

            // Signed helper: signed-only passes; both uses min; missing or stored-only refuses.
            for (stored, signed, effective) in [
                (None, Some(300), 300),
                (Some(500), Some(300), 300),
                (Some(300), Some(500), 300),
                (Some(300), Some(300), 300),
                (None, Some(u32::MAX), u32::MAX),
            ] {
                let profile = build_profile(stored);
                for source in &sources {
                    assert!(
                        check_classic_fee_cap_signed(effective, source.clone(), &profile, signed)
                            .is_ok()
                    );
                    if let Some(over) = effective.checked_add(1) {
                        let err =
                            check_classic_fee_cap_signed(over, source.clone(), &profile, signed)
                                .unwrap_err();
                        assert_eq!(err.code(), "fees.percentile_exceeds_cap");
                    }
                }
            }
        }

        // Standard testnet retains optional cap and fallback behavior.
        let std_none = testnet(None);
        assert!(check_classic_fee_cap(u32::MAX, FeeSource::Explicit, &std_none).is_ok());
        assert!(check_built_fee_cap(u32::MAX, ClassicFeeChoice::ProfileDefault, &std_none).is_ok());
        assert!(
            check_classic_fee_cap_signed(u32::MAX, FeeSource::Envelope, &std_none, None).is_ok()
        );
        let std_stored = testnet(Some(200));
        assert!(check_classic_fee_cap_signed(200, FeeSource::Envelope, &std_stored, None).is_ok());
        assert_eq!(
            check_classic_fee_cap_signed(201, FeeSource::Envelope, &std_stored, None)
                .unwrap_err()
                .code(),
            "fees.percentile_exceeds_cap"
        );
    }

    #[test]
    #[serial_test::serial]
    fn protected_signed_cap_fallback_contract() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        // Protected profiles require a signed cap even when a stored cap exists.
        for profile in [
            protected_testnet(None),
            protected_testnet(Some(100)),
            mainnet(None),
            mainnet(Some(100)),
        ] {
            let err =
                check_classic_fee_cap_signed(100, FeeSource::Envelope, &profile, None).unwrap_err();
            assert_eq!(err.code(), "validation.mainnet_fee_cap_required");
        }
    }

    #[test]
    #[serial_test::serial]
    fn protected_contract_cap_requires_verified_consent() {
        use ed25519_dalek::SigningKey;
        use stellar_agent_core::policy::v1::{
            PolicyEngineV1,
            canonical::canonical_bytes,
            criteria::state_store::PolicyStateStore,
            loader::load_signed_policy_text,
            signature::{digest, sign},
            verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
        };
        use stellar_agent_core::profile::ProtectionSetting;

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        let window = dir.path().join("state.window");
        let key = SigningKey::from_bytes(&[31; 32]);
        let public = key.verifying_key().to_bytes();

        let standard_testnet =
            ProtectionRequirements::derive(Caip2::Testnet, Some(ProtectionSetting::Standard))
                .unwrap();
        let prot_testnet = ProtectionRequirements::derive(
            Caip2::Testnet,
            Some(ProtectionSetting::MainnetEquivalent),
        )
        .unwrap();
        let prot_mainnet = ProtectionRequirements::derive(Caip2::Mainnet, None).unwrap();

        // Standard testnet defaults without verified policy.
        assert_eq!(
            contract_transfer_fee_cap_for_requirements(standard_testnet, None).unwrap(),
            ContractTransferFeeCap {
                stroops: DEFAULT_CONTRACT_TRANSFER_MAX_FEE_STROOPS,
                signed: false,
            }
        );

        // Protected testnet and mainnet both refuse without verified policy in both builds.
        for req in [prot_testnet, prot_mainnet] {
            assert_eq!(
                contract_transfer_fee_cap_for_requirements(req, None)
                    .unwrap_err()
                    .code(),
                "validation.contract_transfer_fee_cap_required"
            );
        }

        let load_profile = testnet(Some(100));
        for cap in [None, Some(0), Some(750_000), Some(u32::MAX)] {
            let field = cap.map_or_else(String::new, |value| {
                format!("contract_transfer_max_fee_stroops = {value}\n")
            });
            let body = format!("version = 2\nscope = \"profile:fees\"\nsequence = 1\n{field}");
            let signed = format!(
                "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                stellar_strkey::ed25519::PublicKey(public),
                stellar_agent_core::hex::encode(&sign(
                    &digest(&canonical_bytes(&body).unwrap()),
                    &key
                ))
            );
            std::fs::write(&path, &signed).unwrap();
            let verified = load_verified_policy(
                &PolicyLoad {
                    path: &path,
                    profile: &load_profile,
                    profile_name: "fees",
                    owner_pubkey: &public,
                    owner_source: OwnerKeySource::Keyring,
                    window_path: &window,
                },
                PolicyStateStore::new(),
                PinMode::CompareOnly,
            )
            .unwrap();
            let document =
                load_signed_policy_text(&signed, "fees", &public, &load_profile.network_passphrase)
                    .unwrap();
            let descriptive = VerifiedPolicy::for_test(
                [0; 32],
                std::sync::Arc::new(PolicyEngineV1::new(document, "fees".into())),
            );

            for req in [prot_testnet, prot_mainnet] {
                assert_eq!(
                    contract_transfer_fee_cap_for_requirements(req, Some(&descriptive))
                        .unwrap_err()
                        .code(),
                    "validation.contract_transfer_fee_cap_required"
                );
                match cap {
                    Some(expected) => {
                        let selected =
                            contract_transfer_fee_cap_for_requirements(req, Some(&verified))
                                .unwrap();
                        assert_eq!(
                            selected,
                            ContractTransferFeeCap {
                                stroops: expected,
                                signed: true,
                            }
                        );
                        assert!(
                            check_contract_transfer_fee_cap(u64::from(expected), selected).is_ok()
                        );
                        assert_eq!(
                            check_contract_transfer_fee_cap(u64::from(expected) + 1, selected)
                                .unwrap_err()
                                .code(),
                            "validation.contract_transfer_fee_exceeded"
                        );
                    }
                    None => assert_eq!(
                        contract_transfer_fee_cap_for_requirements(req, Some(&verified))
                            .unwrap_err()
                            .code(),
                        "validation.contract_transfer_fee_cap_required"
                    ),
                }
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn fee_read_composition_preserves_result_and_failure_phase() {
        use stellar_agent_test_support::xdr_fixtures::EchoIdResponder;
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let server = MockServer::start().await;
        let classic = serde_json::json!({
            "max": "900", "min": "100", "mode": "105",
            "p10": "110", "p20": "120", "p30": "130", "p40": "140",
            "p50": "150", "p60": "160", "p70": "170", "p80": "180",
            "p90": "190", "p95": "205", "p99": "400",
            "transactionCount": "14", "ledgerCount": "6"
        });
        let soroban = serde_json::json!({
            "max": "9000", "min": "1000", "mode": "1050",
            "p10": "1100", "p20": "1200", "p30": "1300", "p40": "1400",
            "p50": "1500", "p60": "1600", "p70": "1700", "p80": "1800",
            "p90": "1900", "p95": "2050", "p99": "4000",
            "transactionCount": "28", "ledgerCount": "7"
        });
        Mock::given(method("POST"))
            .respond_with(EchoIdResponder::new(serde_json::json!({
                "inclusionFee": classic,
                "sorobanInclusionFee": soroban,
                "latestLedger": 987_654
            })))
            .mount(&server)
            .await;

        let view = read_fee_statistics(ReadEndpoint::Standalone(server.uri()))
            .await
            .unwrap();
        assert_eq!(view.latest_ledger, 987_654);
        assert_eq!(view.inclusion_fee.min, 100);
        assert_eq!(view.inclusion_fee.max, 900);
        assert_eq!(view.inclusion_fee.mode, 105);
        assert_eq!(view.inclusion_fee.p10, 110);
        assert_eq!(view.inclusion_fee.p20, 120);
        assert_eq!(view.inclusion_fee.p30, 130);
        assert_eq!(view.inclusion_fee.p40, 140);
        assert_eq!(view.inclusion_fee.p50, 150);
        assert_eq!(view.inclusion_fee.p60, 160);
        assert_eq!(view.inclusion_fee.p70, 170);
        assert_eq!(view.inclusion_fee.p80, 180);
        assert_eq!(view.inclusion_fee.p90, 190);
        assert_eq!(view.inclusion_fee.p95, 205);
        assert_eq!(view.inclusion_fee.p99, 400);
        assert_eq!(view.inclusion_fee.transaction_count, 14);
        assert_eq!(view.inclusion_fee.ledger_count, 6);
        assert_eq!(view.soroban_inclusion_fee.min, 1000);
        assert_eq!(view.soroban_inclusion_fee.max, 9000);
        assert_eq!(view.soroban_inclusion_fee.mode, 1050);
        assert_eq!(view.soroban_inclusion_fee.p10, 1100);
        assert_eq!(view.soroban_inclusion_fee.p20, 1200);
        assert_eq!(view.soroban_inclusion_fee.p30, 1300);
        assert_eq!(view.soroban_inclusion_fee.p40, 1400);
        assert_eq!(view.soroban_inclusion_fee.p50, 1500);
        assert_eq!(view.soroban_inclusion_fee.p60, 1600);
        assert_eq!(view.soroban_inclusion_fee.p70, 1700);
        assert_eq!(view.soroban_inclusion_fee.p80, 1800);
        assert_eq!(view.soroban_inclusion_fee.p90, 1900);
        assert_eq!(view.soroban_inclusion_fee.p95, 2050);
        assert_eq!(view.soroban_inclusion_fee.p99, 4000);
        assert_eq!(view.soroban_inclusion_fee.transaction_count, 28);
        assert_eq!(view.soroban_inclusion_fee.ledger_count, 7);

        let wire = serde_json::to_value(&view).unwrap();
        assert_eq!(wire["inclusion_fee"]["p95"], serde_json::json!("205"));
        assert_eq!(
            wire["soroban_inclusion_fee"]["p95"],
            serde_json::json!("2050")
        );
        assert_eq!(wire["inclusion_fee"]["transaction_count"], 14);
        assert_eq!(wire["soroban_inclusion_fee"]["ledger_count"], 7);
        assert_eq!(wire["latest_ledger"], 987_654);

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let req_body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(req_body["method"], "getFeeStats");

        // Input refusal: zero client constructions and zero HTTP requests.
        let profile = Profile::builder_testnet("s", "a", "n", "a")
            .rpc_url(server.uri())
            .build();
        let context = crate::NetworkContext::from_profile(&profile);
        #[cfg(feature = "test-hooks")]
        let before = crate::client::constructions_on_this_thread();
        let err = read_fee_statistics(ReadEndpoint::ProfileFee {
            context: &context,
            profile: &profile,
            rpc_url: Some("https://unconfigured.example/rpc"),
        })
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            FeeReadCompositionError::Client(ReadClientError::InvalidInput(
                RpcUrlError::NotConfiguredEndpoint
            ))
        ));
        #[cfg(feature = "test-hooks")]
        assert_eq!(crate::client::constructions_on_this_thread(), before);
        assert_eq!(server.received_requests().await.unwrap().len(), 1);

        // Transport construction failure stays Client(Construction), zero requests.
        let err = read_fee_statistics(ReadEndpoint::Standalone("ftp://bad.invalid".into()))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            FeeReadCompositionError::Client(ReadClientError::Construction(ref e))
                if e.code() == "network.rpc_unreachable"
        ));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);

        // Fetch failures: HTTP 401 and 403 stay Fetch(RpcCredentialRejected), 1 request each.
        for status in [401_u16, 403_u16] {
            let auth_server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(status))
                .expect(1)
                .mount(&auth_server)
                .await;
            let err = read_fee_statistics(ReadEndpoint::Standalone(auth_server.uri()))
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                FeeReadCompositionError::Fetch(NetworkError::RpcCredentialRejected {
                    status: actual,
                    ..
                }) if actual == status
            ));
            auth_server.verify().await;
        }

        // Malformed fee string stays Fetch(RpcResponseMalformed) with fixed field detail.
        let bad_server = MockServer::start().await;
        let mut malformed_classic = classic.clone();
        malformed_classic["p95"] = serde_json::json!("not-a-u64");
        Mock::given(method("POST"))
            .respond_with(EchoIdResponder::new(serde_json::json!({
                "inclusionFee": malformed_classic,
                "sorobanInclusionFee": soroban,
                "latestLedger": 987_654
            })))
            .expect(1)
            .mount(&bad_server)
            .await;
        let err = read_fee_statistics(ReadEndpoint::Standalone(bad_server.uri()))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            FeeReadCompositionError::Fetch(NetworkError::RpcResponseMalformed {
                ref method,
                ref detail,
            }) if method == "getFeeStats" && detail.contains("field p95")
        ));
        bad_server.verify().await;
    }
}
