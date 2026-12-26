//! Cross-check witnesses: a second endpoint, the oracle, confirms what the
//! primary reported before the wallet acts on it.
//!
//! A primary that reports a false balance, sequence, or simulation could
//! otherwise steer the decision alone. A required comparison that disagrees or
//! cannot run refuses the action. [`stellar_agent_core::cross_check`] decides
//! when a comparison is required. The oracle's answer is only compared; it
//! never replaces the primary's.

mod bound;
mod classic;
mod digest;
pub mod inputs;
mod soroban;
#[cfg(test)]
pub(crate) use bound::tests::{contract_inputs, contract_payment, envelope_of, testnet_profile};
pub use bound::{
    BoundSorobanInputs, BoundSorobanOutcome, obtain_classic_witness_bound,
    obtain_soroban_witness_bound, obtain_soroban_witness_bound_with_ledger,
};
pub use inputs::*;
#[cfg(test)]
pub(crate) use soroban::tests::entry_with;

use crate::{
    account::{AccountView, AssetType},
    client::StellarRpcClient,
    context::NetworkContext,
    redact_url_authority,
    retry::rejected_status,
    rpc_endpoint::{is_credential_error, profile_rpc_client},
};
use serde::{Deserialize, Serialize};
use std::{future::Future, time::Duration};
use stellar_agent_core::{
    StellarAmount,
    audit_log::CrossCheckRecord,
    cross_check::{
        CrossCheckRequirement, CrossCheckSkip, CrossCheckValue, ThresholdSet, WitnessEntry,
        cross_check_requirement_for_requirements,
    },
    error::{NetworkError, ValidationError, WalletError, WitnessUnavailableReason as Reason},
    profile::{
        ProtectionRequirements,
        caip2::Caip2,
        name::profile_name_for_approval,
        schema::{
            Profile, ProviderRole, check_profile_role_provider, same_provider_host,
            same_provider_operator,
        },
    },
};
use stellar_rpc_client::SimulateTransactionResponse;
use stellar_xdr::TransactionEnvelope;
use tokio::time::{Instant, sleep, timeout_at};

/// The time for one read attempt. The first attempt's budget also covers the
/// identity check.
const WITNESS_ATTEMPT_BUDGET: Duration = Duration::from_secs(15);
const WITNESS_READ_ATTEMPTS: u32 = 3;
/// The wait between two attempts. With three attempts of 15 seconds, one
/// witness takes at most 59 seconds.
const WITNESS_RETRY_BACKOFF: Duration = Duration::from_secs(7);

/// Evidence that an identified oracle's answer passed the comparison with the
/// primary's observations.
///
/// Outside this crate's tests only this module's producers build one:
///
/// ```compile_fail,E0451
/// use stellar_agent_network::cross_check::CrossCheckWitness;
/// fn forge(p: CrossCheckWitness) -> CrossCheckWitness { CrossCheckWitness { ..p } }
/// ```
///
/// No public test constructor exists:
///
/// ```compile_fail,E0599
/// use stellar_agent_network::cross_check::CrossCheckWitness;
/// fn main() { let _ = CrossCheckWitness::for_tests("https://oracle.example.invalid", 1, [0;32],
/// vec![]); }
/// ```
///
/// The import and the getters resolve:
///
/// ```
/// use stellar_agent_network::cross_check::CrossCheckWitness;
/// fn inspect(p: &CrossCheckWitness) -> (Option<[u8; 32]>, u32) { (p.subject(), p.oracle_ledger())
/// }
/// let _ = inspect;
/// ```
///
/// The witness implements none of `Serialize`, `Deserialize`, or `Default`:
///
/// ```compile_fail,E0277
/// use stellar_agent_network::cross_check::CrossCheckWitness;
/// fn need<T: serde::Serialize>() {}
/// need::<CrossCheckWitness>();
/// ```
///
/// ```compile_fail,E0277
/// use stellar_agent_network::cross_check::CrossCheckWitness;
/// fn need<T: serde::de::DeserializeOwned>() {}
/// need::<CrossCheckWitness>();
/// ```
///
/// ```compile_fail,E0277
/// use stellar_agent_network::cross_check::CrossCheckWitness;
/// fn need<T: Default>() {}
/// need::<CrossCheckWitness>();
/// ```
///
/// The `subject` field cannot be projected outside this crate:
///
/// ```compile_fail,E0616
/// use stellar_agent_network::cross_check::CrossCheckWitness;
/// fn inspect(p: &CrossCheckWitness) { let _ = &p.subject; }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossCheckWitness {
    authority: String,
    oracle_ledger: u32,
    inputs_digest: [u8; 32],
    kinds: Vec<WitnessEntry>,
    subject: Option<[u8; 32]>,
    source: Option<Box<WitnessedSource>>,
    claim: Option<Box<WitnessedClaim>>,
}

/// The source account of a compared classic operation as both endpoints
/// reported it.
///
/// A balance limit reads the account again on the primary after the
/// comparison. `careful_account` bounds that later read by this one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessedSource {
    account: AccountObservation,
    /// `None` when the inputs hold none; `careful_account` then keeps no issued
    /// line.
    trustline: Option<TrustlineObservation>,
    /// The witness's [`CrossCheckWitness::oracle_ledger`].
    ledger: u32,
}

impl WitnessedSource {
    pub(crate) fn ledger(&self) -> u32 {
        self.ledger
    }

    /// The more careful of the confirmed account and the primary's `later`
    /// read of it: the lower native balance, the higher of each part of the
    /// reserve and of the selling liabilities, and a trustline only where both
    /// show it. The amounts of that trustline are those of `later`.
    ///
    /// The maximum holds for each part alone, so a later read cannot hide a
    /// rise of one part behind a fall of another.
    ///
    /// # Errors
    /// The refusals of [`AccountObservation::from_view`] for `later`.
    pub(crate) fn careful_account(&self, later: &AccountView) -> Result<AccountView, WalletError> {
        let read = AccountObservation::from_view(later)?;
        let balance = read.native_balance.min(self.account.native_balance);
        let selling = read
            .selling_liabilities
            .max(self.account.selling_liabilities);
        let confirmed = self
            .trustline
            .as_ref()
            .filter(|line| line.state.is_some())
            .map(|line| line.asset.to_string());
        let mut account = later.clone();
        account.subentry_count = read.subentry_count.max(self.account.subentry_count);
        account.net_sponsoring = read.net_sponsoring.max(self.account.net_sponsoring);
        account.balances.retain_mut(|entry| {
            if entry.asset.asset_type == AssetType::Native {
                entry.balance = StellarAmount::from_stroops(balance).as_xlm_decimal_string();
                entry.selling_liabilities =
                    StellarAmount::from_stroops(selling).as_xlm_decimal_string();
                return true;
            }
            let line = entry.asset.code.as_ref().zip(entry.asset.issuer.as_ref());
            line.is_some_and(|(code, issuer)| confirmed == Some(format!("{code}:{issuer}")))
        });
        Ok(account)
    }
}

/// The present claimable balance both endpoints reported, kept by a passed
/// envelope-bound claim witness. Its balance ID and source are the envelope's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WitnessedClaim {
    balance_id: stellar_xdr::ClaimableBalanceId,
    source: String,
    entry: stellar_xdr::ClaimableBalanceEntry,
}

/// Builds the issued-asset trustline observation of a claim witness from the
/// balance's ledger asset and fetched trustline entry. XLM and an asset that
/// `source` issues need none.
///
/// # Errors
///
/// Returns `protocol.xdr_codec_failed` when `asset` is not canonical, or the
/// canonical-asset or observation construction error.
pub fn claim_trustline_observation(
    source: &str,
    asset: &stellar_xdr::Asset,
    entry: Option<&stellar_xdr::TrustLineEntry>,
) -> Result<Option<TrustlineObservation>, WalletError> {
    match crate::checked::canonical::require_exact_claim_asset(asset)? {
        stellar_agent_core::approval::IntentAsset::Issued { code, issuer } => {
            let asset = crate::Asset::Credit { code, issuer };
            crate::payment::payer_line(&asset, source)
                .map(|line| TrustlineObservation::from_entry(source, line.to_canonical()?, entry))
                .transpose()
        }
        stellar_agent_core::approval::IntentAsset::Native => Ok(None),
    }
}

impl WitnessedClaim {
    #[must_use]
    pub(crate) fn balance_id(&self) -> &stellar_xdr::ClaimableBalanceId {
        &self.balance_id
    }
    #[must_use]
    pub(crate) fn source(&self) -> &str {
        &self.source
    }
    #[must_use]
    pub(crate) fn entry(&self) -> &stellar_xdr::ClaimableBalanceEntry {
        &self.entry
    }
}

impl CrossCheckWitness {
    #[cfg(test)]
    pub(crate) fn claim_for_crate_tests(
        mut self,
        source: &str,
        entry: stellar_xdr::ClaimableBalanceEntry,
        subject: [u8; 32],
    ) -> Self {
        self.subject = Some(subject);
        self.claim = Some(Box::new(WitnessedClaim {
            balance_id: entry.balance_id.clone(),
            source: source.to_owned(),
            entry,
        }));
        self
    }

    /// Creates synthetic evidence for this crate's tests without an oracle
    /// request.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn for_crate_tests(
        authority: &str,
        oracle_ledger: u32,
        inputs_digest: [u8; 32],
        kinds: Vec<WitnessEntry>,
    ) -> Self {
        let mut kinds = kinds;
        kinds.sort();
        kinds.dedup();
        Self {
            authority: redact_url_authority(authority),
            oracle_ledger,
            inputs_digest,
            kinds,
            subject: None,
            source: None,
            claim: None,
        }
    }

    /// Attaches the source both endpoints reported to a test witness.
    #[cfg(test)]
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    pub(crate) fn source_for_crate_tests(
        mut self,
        account: &AccountView,
        trustline: Option<TrustlineObservation>,
    ) -> Self {
        self.source = Some(Box::new(WitnessedSource {
            account: AccountObservation::from_view(account).unwrap(),
            trustline,
            ledger: self.oracle_ledger,
        }));
        self
    }

    /// Attaches a checked envelope subject to a test witness.
    #[cfg(test)]
    pub(crate) fn bound_for_crate_tests(mut self, subject: [u8; 32]) -> Self {
        self.subject = Some(subject);
        self
    }

    /// The transaction the comparison is bound to: the network transaction hash
    /// of a classic envelope, or the Soroban intent digest of a payment.
    ///
    /// `None` from the producers that take no such binding. That witness does not
    /// show which transaction it is for, and authorization refuses it.
    #[must_use]
    pub fn subject(&self) -> Option<[u8; 32]> {
        self.subject
    }

    /// The source both endpoints reported, from a comparison bound to a classic
    /// envelope, a contract payment included.
    ///
    /// `None` for a pool initialization, a Soroban witness, and an unbound one.
    /// Such a witness bounds no later account read, and the checked resolver of
    /// classic operations refuses it.
    #[must_use]
    pub(crate) fn source(&self) -> Option<&WitnessedSource> {
        self.source.as_deref()
    }

    /// The balance record of a bound claim witness; `None` for every other
    /// witness and for a claim whose inputs hold no present record.
    #[must_use]
    pub(crate) fn claim(&self) -> Option<&WitnessedClaim> {
        self.claim.as_deref()
    }

    /// The fact digest under `stellar-agent-authz-fact:witness:v1`.
    ///
    /// Fields, in order: `lp(authority)`, `u32be(oracle_ledger)`, the 32-byte
    /// inputs digest, `u32be(count)` and the one-byte tag of each entry kind
    /// in ascending order, and the optional 32-byte subject.
    #[must_use]
    pub(crate) fn fact_digest(&self) -> [u8; 32] {
        use stellar_agent_core::protected::fact::{FACT_LABEL_WITNESS, FactDigest};
        let mut digest = FactDigest::new(FACT_LABEL_WITNESS);
        digest
            .bytes(self.authority.as_bytes())
            .u32(self.oracle_ledger)
            .fixed(&self.inputs_digest)
            .u32(u32::try_from(self.kinds.len()).unwrap_or(u32::MAX));
        for kind in &self.kinds {
            digest.tag(*kind as u8);
        }
        digest.opt_fixed32(self.subject.as_ref());
        digest.finish()
    }

    /// The oracle's scheme, host, and port.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }
    /// The ledger the oracle reported. A contract payment has two oracle answers;
    /// this is the older ledger.
    #[must_use]
    pub fn oracle_ledger(&self) -> u32 {
        self.oracle_ledger
    }
    #[must_use]
    fn inputs_digest_hex(&self) -> String {
        crate::submit::bytes_to_hex(&self.inputs_digest)
    }
    /// The distinct entry kinds the comparison covers, in ascending tag order.
    #[must_use]
    pub fn kinds(&self) -> &[WitnessEntry] {
        &self.kinds
    }
    /// The form the audit log stores, with a bounded provider text.
    #[must_use]
    pub fn record(&self) -> CrossCheckRecord {
        CrossCheckRecord {
            provider: self
                .authority
                .chars()
                .take(stellar_agent_core::audit_log::schema::RECORDED_STR_MAX)
                .collect(),
            ledger: self.oracle_ledger,
            inputs_digest: self.inputs_digest_hex(),
            kinds: self.kinds.clone(),
        }
    }
}

/// The result of applying the requirement rule and obtaining any required witness.
#[derive(Debug, Clone)]
pub enum CrossCheckOutcome {
    /// The oracle's answer passed the comparison rules for the supplied
    /// observations. Some rules bound a value and do not require equality, such as
    /// those for fees and ledgers.
    Passed(CrossCheckWitness),
    /// Standard testnet continues without a comparison for this reason.
    Skipped(CrossCheckSkip),
    /// The value is below threshold and no memo observation requires comparison.
    NotRequired,
}

impl CrossCheckOutcome {
    /// The witness, if an oracle comparison passed.
    #[must_use]
    pub fn witness(&self) -> Option<&CrossCheckWitness> {
        match self {
            Self::Passed(witness) => Some(witness),
            _ => None,
        }
    }
    /// The operator-facing result representation.
    #[must_use]
    pub fn view(&self) -> CrossCheckView {
        let (status, reason, provider, ledger) = match self {
            Self::Passed(w) => (
                "passed",
                None,
                Some(w.authority.clone()),
                Some(w.oracle_ledger),
            ),
            Self::Skipped(reason) => (
                "skipped",
                Some(match reason {
                    CrossCheckSkip::OracleNotConfigured => "oracle_not_configured",
                    CrossCheckSkip::NoThresholdForAsset => "no_threshold_for_asset",
                }),
                None,
                None,
            ),
            Self::NotRequired => ("not_required", Some("below_threshold"), None, None),
        };
        CrossCheckView {
            status: status.to_owned(),
            reason: reason.map(str::to_owned),
            provider,
            ledger,
        }
    }
}

/// JSON and text view of a cross-check outcome.
///
/// The view owns its strings, so a result that carries it deserializes from
/// its own JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossCheckView {
    /// `passed`, `skipped`, or `not_required`.
    pub status: String,
    /// Why no comparison took place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Redacted oracle authority when the comparison passed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Checked oracle ledger.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger: Option<u32>,
}

impl CrossCheckView {
    /// Renders the outcome as one operator-facing line.
    #[must_use]
    pub fn text_line(&self) -> String {
        match (
            self.status.as_str(),
            self.reason.as_deref(),
            self.provider.as_deref(),
            self.ledger,
        ) {
            ("passed", _, Some(authority), Some(n)) => {
                format!("Cross-check: passed (oracle {authority}, ledger {n})")
            }
            ("skipped", Some("no_threshold_for_asset"), _, _) => {
                "Cross-check: skipped (no threshold for asset)".to_owned()
            }
            ("skipped", _, _, _) => "Cross-check: skipped (oracle not configured)".to_owned(),
            _ => "Cross-check: not required (below threshold)".to_owned(),
        }
    }
}

/// An oracle client with the protection requirements and the primary URL of
/// the profile it was built from.
pub struct OracleEndpoint {
    client: StellarRpcClient,
    authority: String,
    requirements: ProtectionRequirements,
    primary_rpc_url: String,
}

impl OracleEndpoint {
    /// Builds the oracle client of `profile` without sending a request.
    ///
    /// Returns `Ok(None)` when the profile names no oracle. A protected profile's
    /// URLs and provider records are checked before the credential is read.
    ///
    /// # Errors
    /// - `network.mainnet_write_forbidden` for a mainnet profile in a build
    ///   without `mainnet-write`, before any other check.
    /// - `validation.config_invalid` when the passphrase is not the chain's.
    /// - The URL and provider refusals of a protected profile.
    /// - The credential errors of [`profile_rpc_client`], and
    ///   `network.witness_unavailable` when the client cannot be built.
    pub fn from_profile(profile: &Profile) -> Result<Option<Self>, WalletError> {
        let requirements = profile.protection_requirements();
        guard_mainnet_write_evidence(requirements)?;
        if profile.network_passphrase != profile.chain_id.network_passphrase() {
            return Err(invalid_context(
                "profile network passphrase does not match profile chain_id",
            ));
        }
        let Some(url) = &profile.oracle_provider_url else {
            return Ok(None);
        };
        check_oracle_provider(profile, url.as_str())?;
        Self::build_from_profile(profile, url.as_str(), requirements).map(Some)
    }

    fn build_from_profile(
        profile: &Profile,
        url: &str,
        requirements: ProtectionRequirements,
    ) -> Result<Self, WalletError> {
        let authority = redact_url_authority(url);
        let client = profile_rpc_client(profile, ProviderRole::Oracle, url).map_err(|error| {
            if is_credential_error(&error) {
                error
            } else {
                unavailable(Reason::ClientConstruction {
                    authority: authority.clone(),
                })
            }
        })?;
        Ok(Self {
            client,
            authority,
            requirements,
            primary_rpc_url: profile.rpc_url.clone(),
        })
    }

    /// Builds the oracle of `profile` for read-only outcome recovery, over the
    /// test transport routes of `context`.
    ///
    /// It applies none of the checks of [`Self::from_context_for_write`]: the
    /// build guard, the context agreement, and the provider rules. A caller that
    /// settles a protected operation verifies the profile's enablement first.
    ///
    /// # Errors
    /// Credential refusals and client construction failures.
    pub(crate) fn from_context(
        profile: &Profile,
        context: &NetworkContext,
    ) -> Result<Option<Self>, WalletError> {
        let Some(url) = &profile.oracle_provider_url else {
            return Ok(None);
        };
        let requirements = profile.protection_requirements();
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(client) = context.test_transport_routes().client(url.as_str()) {
            return Ok(Some(Self {
                client: client?,
                authority: redact_url_authority(url.as_str()),
                requirements,
                primary_rpc_url: profile.rpc_url.clone(),
            }));
        }
        #[cfg(not(any(test, feature = "test-hooks")))]
        let _ = context;
        Self::build_from_profile(profile, url.as_str(), requirements).map(Some)
    }

    /// Builds a write-evidence oracle client after enforcing the build guard,
    /// context agreement, and protected provider preflight before client effects.
    pub(crate) fn from_context_for_write(
        profile: &Profile,
        context: &NetworkContext,
    ) -> Result<Option<Self>, WalletError> {
        let requirements = profile.protection_requirements();
        guard_mainnet_write_evidence(requirements)?;
        check_profile_context(profile, context)?;
        let Some(url) = &profile.oracle_provider_url else {
            return Ok(None);
        };
        check_oracle_provider(profile, url.as_str())?;
        Self::from_context(profile, context)
    }

    /// The oracle's client, for a caller that reads the oracle directly.
    pub(crate) fn into_client(self) -> StellarRpcClient {
        self.client
    }
}

fn guard_mainnet_write_evidence(requirements: ProtectionRequirements) -> Result<(), WalletError> {
    if requirements.chain().is_mainnet() && !stellar_agent_core::build_info::MAINNET_WRITE {
        return Err(NetworkError::MainnetWriteForbidden.into());
    }
    Ok(())
}

fn invalid_context(reason: &'static str) -> WalletError {
    ValidationError::ConfigInvalid {
        component: "network_context",
        reason: reason.to_owned(),
    }
    .into()
}

/// Checks that `context` names the profile's chain and, for a protected
/// profile, its primary URL. The provider rules compare the oracle with the
/// profile's primary, so another primary in the context would escape them.
fn check_context_binding(
    requirements: ProtectionRequirements,
    primary_rpc_url: &str,
    context: &NetworkContext,
) -> Result<(), WalletError> {
    if context.chain_id != requirements.chain()
        || context.network_passphrase() != requirements.chain().network_passphrase()
    {
        return Err(invalid_context(
            "network context does not match the profile chain or passphrase",
        ));
    }
    if requirements.is_protected() && context.rpc_url != primary_rpc_url {
        return Err(invalid_context(
            "network context primary RPC URL does not match the protected profile",
        ));
    }
    Ok(())
}

fn check_profile_context(profile: &Profile, context: &NetworkContext) -> Result<(), WalletError> {
    if profile.network_passphrase != profile.chain_id.network_passphrase() {
        return Err(invalid_context(
            "profile network passphrase does not match profile chain_id",
        ));
    }
    check_context_binding(profile.protection_requirements(), &profile.rpc_url, context)
}

fn check_oracle_context(
    oracle: &OracleEndpoint,
    context: &NetworkContext,
) -> Result<(), WalletError> {
    check_context_binding(oracle.requirements, &oracle.primary_rpc_url, context)
}

fn check_oracle_provider(profile: &Profile, oracle_url: &str) -> Result<(), WalletError> {
    if !profile.protection_requirements().is_protected() {
        return Ok(());
    }
    check_profile_role_provider(profile, ProviderRole::Oracle, oracle_url).map_err(|error| {
        error
            .to_validation_error(&profile_name_for_approval(profile))
            .into()
    })
}

#[derive(Clone, Copy)]
struct WitnessTiming {
    attempt_budget: Duration,
    retry_backoff: Duration,
}

/// The production attempt budget of 15 seconds without a pause between
/// attempts. A test that does not hold the clock has these 15 seconds of real
/// time for each attempt.
#[cfg(test)]
fn timing_without_backoff() -> WitnessTiming {
    WitnessTiming {
        attempt_budget: WITNESS_ATTEMPT_BUDGET,
        retry_backoff: Duration::ZERO,
    }
}

fn unavailable(reason: Reason) -> WalletError {
    NetworkError::WitnessUnavailable { reason }.into()
}

/// Turns an identity refusal into a witness refusal that names the oracle.
///
/// On testnet `MainnetWriteForbidden` means that the oracle serves mainnet. On
/// mainnet it is the wallet's own refusal and passes through unchanged.
pub(crate) fn identity_error(error: WalletError, authority: &str, chain: Caip2) -> WalletError {
    let authority = authority.to_owned();
    match error {
        WalletError::Network(NetworkError::EndpointNetworkMismatch { .. }) => {
            unavailable(Reason::IdentityNetworkMismatch { authority })
        }
        WalletError::Network(NetworkError::EndpointIdentityUnavailable { .. }) => {
            unavailable(Reason::IdentityUnavailable { authority })
        }
        WalletError::Network(NetworkError::UnsupportedProtocolVersion { .. }) => {
            unavailable(Reason::IdentityProtocolUnsupported { authority })
        }
        WalletError::Network(NetworkError::MainnetWriteForbidden) if chain != Caip2::Mainnet => {
            unavailable(Reason::IdentityNetworkMismatch { authority })
        }
        other => other,
    }
}

/// How a failed oracle read ends the attempt loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadFailure {
    /// HTTP 401 or 403: the oracle refused the credential, and the same
    /// request gets the same answer.
    Credential(u16),
    /// A connection failure, timeout, HTTP 429 or 5xx, or full simulation queue
    /// permits another attempt.
    Transport,
    /// The oracle returns an unusable answer. Examples include a body that is not
    /// JSON or exceeds the size limit, a JSON-RPC error other than a busy answer,
    /// a mismatched response id, or any other status. Repeating the request only
    /// spends the deadline on the same answer.
    InvalidAnswer,
}

impl ReadFailure {
    fn label(self) -> &'static str {
        match self {
            Self::Credential(_) => "credential",
            Self::Transport => "transport",
            Self::InvalidAnswer => "invalid_answer",
        }
    }
}

fn classify_read(error: &stellar_rpc_client::Error) -> ReadFailure {
    use jsonrpsee_core::{ClientError, http_helpers::HttpError};
    use jsonrpsee_http_client::transport::Error as HttpTransportError;
    if let Some(status) = rejected_status(error) {
        return match status {
            401 | 403 => ReadFailure::Credential(status),
            429 | 500..=599 => ReadFailure::Transport,
            _ => ReadFailure::InvalidAnswer,
        };
    }
    match error {
        error if crate::retry::is_preflight_busy(error) => ReadFailure::Transport,
        // The HTTP transport reads the body before the JSON-RPC layer sees it. It
        // reports `Malformed` unless the first non-whitespace byte is `{` or `[`
        // and lies within 128 bytes of the first data frame. An oversized body is
        // `TooLarge` when its declared length fits a `u32`, and a stream error
        // when it passes the limit while it streams. All are unusable answers.
        stellar_rpc_client::Error::JsonRpc(ClientError::Transport(source)) => {
            match source.downcast_ref::<HttpTransportError>() {
                Some(HttpTransportError::Http(HttpError::Malformed | HttpError::TooLarge)) => {
                    ReadFailure::InvalidAnswer
                }
                Some(HttpTransportError::Http(HttpError::Stream(error)))
                    if crate::retry::stream_is_length_limit(error.as_ref()) =>
                {
                    ReadFailure::InvalidAnswer
                }
                _ => ReadFailure::Transport,
            }
        }
        stellar_rpc_client::Error::JsonRpc(ClientError::RequestTimeout)
        | stellar_rpc_client::Error::TransactionSubmissionTimeout => ReadFailure::Transport,
        _ => ReadFailure::InvalidAnswer,
    }
}

/// Applies the requirement rule and, when it requires a comparison, compares
/// the observations in `inputs` with the oracle.
///
/// The witness has no [`CrossCheckWitness::subject`]. On mainnet a required
/// comparison refuses here, because this entry's identity probe refuses an
/// oracle that serves mainnet; use [`obtain_classic_witness_bound`] there.
///
/// # Errors
/// - `simulation.divergence` when a compared field differs, and
///   `network.rpc_divergence` when the SEP-29 memo flag differs.
/// - `network.witness_unavailable` when a protected profile lacks the oracle or
///   the asset's threshold, or when the oracle gives no usable answer.
/// - `network.rpc_credential_refused` when the oracle answers HTTP 401 or 403.
/// - `validation.config_invalid` when `context` does not match the profile.
/// - `protocol.xdr_codec_failed` when an observed address is not valid.
/// - `network.mainnet_write_forbidden` as described above, and for a mainnet
///   profile in a build without `mainnet-write`.
/// - The provider and credential errors of building the oracle client.
pub async fn obtain_classic_witness(
    profile: &Profile,
    context: &NetworkContext,
    value: CrossCheckValue<'_>,
    inputs: impl Into<ClassicInputs>,
    tool: &'static str,
) -> Result<CrossCheckOutcome, WalletError> {
    obtain_classic_witness_with_timing(
        profile,
        context,
        value,
        inputs.into(),
        tool,
        WitnessTiming {
            attempt_budget: WITNESS_ATTEMPT_BUDGET,
            retry_backoff: WITNESS_RETRY_BACKOFF,
        },
    )
    .await
}

async fn obtain_classic_witness_with_timing(
    profile: &Profile,
    context: &NetworkContext,
    value: CrossCheckValue<'_>,
    inputs: ClassicInputs,
    tool: &'static str,
    timing: WitnessTiming,
) -> Result<CrossCheckOutcome, WalletError> {
    classic_witness(
        profile,
        context,
        value,
        &inputs,
        &ThresholdSet::from_profile(profile),
        None,
        tool,
        timing,
    )
    .await
}

/// Applies the requirement rule under `thresholds` and, when a comparison is
/// required, compares the observations with the oracle; a passed witness
/// carries `subject`.
#[allow(
    clippy::too_many_arguments,
    reason = "the shared body of the bound and the unbound classic producers"
)]
async fn classic_witness(
    profile: &Profile,
    context: &NetworkContext,
    value: CrossCheckValue<'_>,
    inputs: &ClassicInputs,
    thresholds: &ThresholdSet<'_>,
    subject: Option<[u8; 32]>,
    tool: &'static str,
    timing: WitnessTiming,
) -> Result<CrossCheckOutcome, WalletError> {
    let requirements = profile.protection_requirements();
    guard_mainnet_write_evidence(requirements)?;
    check_profile_context(profile, context)?;
    match cross_check_requirement_for_requirements(
        requirements,
        value,
        thresholds,
        profile.oracle_provider_url.is_some(),
        inputs.memo_check(),
    )? {
        CrossCheckRequirement::NotRequired => return Ok(CrossCheckOutcome::NotRequired),
        CrossCheckRequirement::Skipped(reason) => {
            warn_skipped(tool, reason);
            return Ok(CrossCheckOutcome::Skipped(reason));
        }
        CrossCheckRequirement::Required => {}
    }
    let oracle = required_oracle(profile, context, tool)?;
    let observations = inputs.observations()?;
    let keys = classic::keys(&observations);
    let client = &oracle.client;
    let keys = keys.as_slice();
    let contract = match inputs {
        ClassicInputs::ContractPay(v) => {
            Some((v, crate::sac_payment::recording_envelope(&v.payment)?))
        }
        _ => None,
    };
    let recording = contract.as_ref().map(|(_, envelope)| envelope);
    let (answer, simulation) = read_with_identity(
        &oracle,
        context,
        timing,
        tool,
        subject.is_some(),
        || async {
            let answer = client.witness_ledger_entries(keys).await?;
            let simulation = match recording {
                Some(envelope) => Some(client.witness_simulate(envelope).await?),
                None => None,
            };
            Ok((answer, simulation))
        },
    )
    .await?;
    let mut ledger = classic::compare_answer(&observations, keys, answer, &oracle.authority)?;
    let mut kinds: Vec<_> = observations.iter().map(|o| o.kind).collect();
    kinds.dedup();
    let inputs_digest = if let (Some((v, envelope)), Some(simulation)) = (&contract, &simulation) {
        let data = soroban::compare_source_simulation(&v.payment, simulation)?;
        for oracle_ledger in [ledger, simulation.latest_ledger] {
            soroban::check_ledger_lag(v.primary_ledger, oracle_ledger)?;
        }
        let digest = digest::inputs_digest(
            &observations,
            Some(&digest::SacAnswer {
                envelope,
                data: data.transaction_data(),
                entries_ledger: ledger,
                simulation_ledger: simulation.latest_ledger,
            }),
        )?;
        kinds.push(WitnessEntry::SorobanSimulation);
        // The older of the two reads bounds the submission's oracle ledger.
        ledger = ledger.min(simulation.latest_ledger);
        digest
    } else {
        digest::inputs_digest(&observations, None)?
    };
    Ok(CrossCheckOutcome::Passed(CrossCheckWitness {
        authority: oracle.authority,
        oracle_ledger: ledger,
        inputs_digest,
        kinds,
        subject,
        source: None,
        claim: None,
    }))
}

fn warn_skipped(tool: &'static str, reason: CrossCheckSkip) {
    tracing::warn!(target: "policy.cross_check", tool, ?reason,
        "cross-check skipped; configure the oracle and asset threshold in the profile");
}

/// Builds the oracle of a required witness, enforcing protected provider rules
/// before client effects and warning on degraded standard-testnet configurations.
///
/// # Errors
/// Protected build/context/URL/provider preflight refusals, credential refusals,
/// client construction failures, or `network.witness_unavailable` when absent.
fn required_oracle(
    profile: &Profile,
    context: &NetworkContext,
    tool: &'static str,
) -> Result<OracleEndpoint, WalletError> {
    let oracle = OracleEndpoint::from_context_for_write(profile, context)?
        .ok_or_else(|| unavailable(Reason::OracleNotConfigured))?;
    if !oracle.requirements.is_protected() {
        if same_provider_host(
            profile
                .oracle_provider_url
                .as_ref()
                .map_or("", |url| url.as_str()),
            &context.rpc_url,
        ) {
            tracing::warn!(target: "policy.cross_check", tool,
                "oracle_provider_url shares the provider host of rpc_url; \
                 cross-check is degraded to single-RPC verification");
        }
        if let Some(providers) = &profile.providers
            && let (Some(primary), Some(oracle_record)) = (&providers.primary, &providers.oracle)
            && same_provider_operator(&oracle_record.operator, &primary.operator)
        {
            tracing::warn!(target: "policy.cross_check", tool,
                "oracle provider record names the primary's operator; cross-check is degraded \
                 to single-RPC verification");
        }
    }
    Ok(oracle)
}

/// Checks the oracle's identity once, then runs `read` until it succeeds,
/// fails for good, or the attempts run out.
///
/// The identity check runs before the first read and shares its budget. A
/// protected testnet oracle, and a mainnet oracle for a bound witness, must
/// also run a supported protocol. An unbound mainnet witness keeps the ordinary
/// probe, which refuses an oracle that serves mainnet before any data read.
async fn read_with_identity<T, F, Fut>(
    oracle: &OracleEndpoint,
    context: &NetworkContext,
    timing: WitnessTiming,
    tool: &'static str,
    admitted_bound: bool,
    mut read: F,
) -> Result<T, WalletError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, stellar_rpc_client::Error>>,
{
    guard_mainnet_write_evidence(oracle.requirements)?;
    check_oracle_context(oracle, context)?;
    let mut deadline = Instant::now() + timing.attempt_budget;
    let identity = if oracle.requirements.is_protected()
        && (!oracle.requirements.chain().is_mainnet() || admitted_bound)
    {
        oracle
            .client
            .probe_endpoint(oracle.requirements, deadline)
            .await
    } else {
        oracle
            .client
            .endpoint_identity(context.network_passphrase(), deadline)
            .await
    };
    identity
        .map_err(|error| identity_error(error, &oracle.authority, oracle.requirements.chain()))?;
    let mut attempt = 1;
    loop {
        let response = timeout_at(deadline, read()).await.map_err(|_| {
            unavailable(Reason::DeadlineExhausted {
                authority: oracle.authority.clone(),
                seconds: timing.attempt_budget.as_secs(),
            })
        })?;
        let error = match response {
            Ok(answer) => return Ok(answer),
            Err(error) => error,
        };
        let failure = classify_read(&error);
        let status = rejected_status(&error);
        tracing::debug!(tool, authority = %oracle.authority, classification = failure.label(),
            ?status, attempt, "oracle witness read failed");
        match failure {
            ReadFailure::Credential(status) => {
                return Err(NetworkError::RpcCredentialRejected {
                    url: oracle.authority.clone(),
                    status,
                }
                .into());
            }
            ReadFailure::InvalidAnswer => {
                return Err(unavailable(Reason::InvalidAnswer {
                    authority: oracle.authority.clone(),
                }));
            }
            ReadFailure::Transport if attempt >= WITNESS_READ_ATTEMPTS => {
                return Err(unavailable(Reason::Transport {
                    authority: oracle.authority.clone(),
                    attempts: attempt,
                }));
            }
            ReadFailure::Transport => {}
        }
        sleep(timing.retry_backoff).await;
        attempt += 1;
        deadline = Instant::now() + timing.attempt_budget;
    }
}

/// Reads the oracle's latest ledger on a protected profile and bounds the
/// primary's simulation ledger and the signature expiration with it.
///
/// The read verifies the oracle's actual-chain identity and supported protocol
/// first, then queries `getLatestLedger` and applies [`soroban::compare_ledger`].
///
/// # Errors
/// `simulation.divergence` with `LedgerSkew` or `Expiration`;
/// `network.witness_unavailable` and `network.rpc_credential_refused` as the
/// witness read reports them; the identity check's mainnet refusal.
async fn oracle_ledger_bound(
    oracle: &OracleEndpoint,
    context: &NetworkContext,
    inputs: &SorobanWitnessInputs<'_>,
    timing: WitnessTiming,
    tool: &'static str,
) -> Result<u32, WalletError> {
    let client = &oracle.client;
    let answer = read_with_identity(oracle, context, timing, tool, true, move || {
        client.witness_latest_ledger()
    })
    .await?;
    soroban::compare_ledger(
        inputs.primary.latest_ledger,
        answer.sequence,
        inputs.expiration_ledger,
    )?;
    Ok(answer.sequence)
}

/// The witness requirement of one Soroban payment, prepared before the
/// signer is read.
///
/// A `Required` value holds the oracle client, built from the profile without
/// a request, so a payment flow that receives it builds no client of its own.
/// The variants carry the outcome without a request where no comparison runs.
#[allow(
    clippy::large_enum_variant,
    reason = "one value per payment, built once and borrowed by the flow; a box adds an \
              allocation and no saving"
)]
pub enum SorobanCrossCheck {
    /// The value is below its threshold.
    NotRequired,
    /// Standard testnet continues without a comparison for this reason.
    Skipped(CrossCheckSkip),
    /// The oracle simulates the payment before it is signed.
    Required {
        /// The oracle client and its safe authority.
        oracle: OracleEndpoint,
        /// The chain and the passphrase the oracle's identity is checked
        /// against.
        context: NetworkContext,
        /// Tool name for the log events of the witness.
        tool: &'static str,
    },
}

/// The primary's simulation of one unsigned Soroban transaction, which the
/// oracle simulates again.
#[derive(Clone, Copy)]
pub struct SorobanWitnessInputs<'a> {
    /// The unsigned envelope the primary simulated.
    pub envelope: &'a TransactionEnvelope,
    /// The primary's answer. It holds exactly one result, and its
    /// `latest_ledger` is the ledger the payment's expiration derives from.
    pub primary: &'a SimulateTransactionResponse,
    /// The signature expiration ledger derived from the primary's ledger.
    pub expiration_ledger: u32,
    /// The highest minimum resource fee the flow accepts, in stroops.
    pub resource_fee_ceiling: u64,
}

impl SorobanCrossCheck {
    /// Applies the requirement rule to `value` and builds the oracle client
    /// when the witness is required, without sending a request.
    ///
    /// A skipped witness logs its reason on the `policy.cross_check` target.
    /// Standard profiles log a warning there when a required oracle shares the
    /// primary's host or operator. Protected profiles refuse shared providers.
    ///
    /// # Errors
    /// Mainnet without `mainnet-write` refuses before credential or client effects.
    /// Mainnet and protected testnet refuse missing required oracles or asset thresholds.
    /// Context chain or passphrase mismatches refuse, as does a protected primary URL mismatch.
    /// A required protected oracle also refuses invalid URLs or provider attestations.
    /// An oracle client construction failure returns `network.witness_unavailable`
    /// with `ClientConstruction`. Oracle credential errors retain their own codes.
    pub fn prepare(
        profile: &Profile,
        context: &NetworkContext,
        value: CrossCheckValue<'_>,
        tool: &'static str,
    ) -> Result<Self, WalletError> {
        let requirements = profile.protection_requirements();
        guard_mainnet_write_evidence(requirements)?;
        check_profile_context(profile, context)?;
        match cross_check_requirement_for_requirements(
            requirements,
            value,
            &ThresholdSet::from_profile(profile),
            profile.oracle_provider_url.is_some(),
            false,
        )? {
            CrossCheckRequirement::NotRequired => Ok(Self::NotRequired),
            CrossCheckRequirement::Skipped(reason) => {
                warn_skipped(tool, reason);
                Ok(Self::Skipped(reason))
            }
            CrossCheckRequirement::Required => Ok(Self::Required {
                oracle: required_oracle(profile, context, tool)?,
                context: context.clone(),
                tool,
            }),
        }
    }

    /// Obtains the witness: the oracle simulates the same unsigned envelope,
    /// and its answer is compared with the primary's.
    ///
    /// `NotRequired` and `Skipped` return their outcome without a request.
    /// The oracle's answer is never signed and never replaces the primary's.
    ///
    /// The witness has no [`CrossCheckWitness::subject`], and a required
    /// comparison refuses on mainnet as [`obtain_classic_witness`] does. Use
    /// [`obtain_soroban_witness_bound`] there.
    ///
    /// # Errors
    /// `simulation.divergence` when the answers disagree;
    /// `network.witness_unavailable` and `network.rpc_credential_refused` as
    /// the classic witness reports them.
    pub async fn witness(
        &self,
        inputs: SorobanWitnessInputs<'_>,
    ) -> Result<CrossCheckOutcome, WalletError> {
        self.witness_with_timing(
            inputs,
            WitnessTiming {
                attempt_budget: WITNESS_ATTEMPT_BUDGET,
                retry_backoff: WITNESS_RETRY_BACKOFF,
            },
        )
        .await
    }

    async fn witness_with_timing(
        &self,
        inputs: SorobanWitnessInputs<'_>,
        timing: WitnessTiming,
    ) -> Result<CrossCheckOutcome, WalletError> {
        self.witness_with_subject(inputs, timing, None).await
    }

    /// The oracle comparison of [`Self::witness_with_timing`]; a passed
    /// witness carries `subject`.
    async fn witness_with_subject(
        &self,
        inputs: SorobanWitnessInputs<'_>,
        timing: WitnessTiming,
        subject: Option<[u8; 32]>,
    ) -> Result<CrossCheckOutcome, WalletError> {
        let (oracle, context, tool) = match self {
            Self::NotRequired => return Ok(CrossCheckOutcome::NotRequired),
            Self::Skipped(reason) => return Ok(CrossCheckOutcome::Skipped(*reason)),
            Self::Required {
                oracle,
                context,
                tool,
            } => (oracle, context, *tool),
        };
        guard_mainnet_write_evidence(oracle.requirements)?;
        check_oracle_context(oracle, context)?;
        let primary = soroban::Primary::decode(&inputs)?;
        let client = &oracle.client;
        let envelope = inputs.envelope;
        let answer = read_with_identity(
            oracle,
            context,
            timing,
            tool,
            subject.is_some(),
            move || client.witness_simulate(envelope),
        )
        .await?;
        soroban::compare(&primary, &inputs, &answer, &oracle.authority)?;
        Ok(CrossCheckOutcome::Passed(CrossCheckWitness {
            authority: oracle.authority.clone(),
            oracle_ledger: answer.latest_ledger,
            inputs_digest: digest::soroban_inputs_digest(
                inputs.envelope,
                &primary.auth,
                inputs.primary.latest_ledger,
            )?,
            kinds: vec![WitnessEntry::SorobanSimulation],
            subject,
            source: None,
            claim: None,
        }))
    }
}

/// Log capture for the witness tests.
#[cfg(test)]
pub(super) mod log_capture {
    use std::future::Future;
    use tracing::instrument::WithSubscriber;

    /// Runs `future` under a fmt subscriber at `level` that writes into a
    /// buffer, and returns the output with the captured text.
    ///
    /// `tracing` caches each callsite's interest for the whole process. With
    /// one registered dispatcher, `tracing` computes a callsite's interest
    /// from the first thread that reaches it. A neighboring test without a
    /// subscriber can therefore cache the callsite as disabled before this
    /// capture. An inert dispatcher kept alive for the whole capture makes
    /// `tracing` compute every interest from the registered dispatchers, which
    /// include this capture's; the rebuild refreshes callsites cached before
    /// the capture registered.
    pub(crate) async fn capture_logs<F: Future>(
        level: tracing::Level,
        future: F,
    ) -> (F::Output, String) {
        let capture = stellar_agent_test_support::CaptureWriter::new();
        let inert = stellar_agent_test_support::inert_dispatcher();
        let dispatch = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(capture.clone())
                .with_ansi(false)
                .without_time()
                .with_max_level(level)
                .finish(),
        );
        tracing::callsite::rebuild_interest_cache();
        let output = future.with_subscriber(dispatch).await;
        drop(inert);
        (output, capture.captured_str())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]
    use super::*;

    /// The judged account takes each part from the read that allows less.
    #[test]
    fn the_careful_account_takes_the_stricter_part_of_each_read() {
        use crate::account::{AssetView, BalanceView, ThresholdsView};
        let issuer = stellar_strkey::ed25519::PublicKey([9; 32])
            .to_string()
            .to_string();
        let usd = stellar_agent_core::asset_id::CanonicalAsset::classic("USD", &issuer).unwrap();
        // The balance, the subentries, the net sponsoring, the selling
        // liabilities, and whether the trustline exists.
        type Parts = (i64, u32, i64, i64, bool);
        let view = |(balance, subentries, sponsoring, selling, line): Parts| {
            let amount = |stroops| StellarAmount::from_stroops(stroops).as_xlm_decimal_string();
            let entry = |asset, balance, selling| {
                BalanceView::new(asset, balance, None, amount(0), selling)
            };
            let mut balances = vec![entry(AssetView::native(), amount(balance), amount(selling))];
            if line {
                balances.push(entry(
                    AssetView::credit("USD", issuer.clone()),
                    amount(1),
                    amount(0),
                ));
            }
            let mut view = AccountView::new(
                "GACCOUNT".into(),
                1,
                subentries,
                balances,
                ThresholdsView::new(1, 0, 0, 0),
                vec![],
                None,
                None,
            );
            view.net_sponsoring = sponsoring;
            view
        };
        let careful = |confirmed: Parts, later: Parts| {
            let line = confirmed.4.then_some((1, 10, 1));
            let account = WitnessedSource {
                account: AccountObservation::from_view(&view(confirmed)).unwrap(),
                trustline: Some(TrustlineObservation {
                    account_id: "GACCOUNT".into(),
                    asset: usd.clone(),
                    state: line,
                }),
                ledger: 100,
            }
            .careful_account(&view(later))
            .unwrap();
            let read = AccountObservation::from_view(&account).unwrap();
            (
                read.native_balance,
                read.subentry_count,
                read.net_sponsoring,
                read.selling_liabilities,
                account.balances.len() == 2,
            )
        };
        let base = (1_000, 3, 2, 50, true);
        assert_eq!(careful(base, base), base);
        for (changed, expected) in [
            ((900, 3, 2, 50, true), (900, 3, 2, 50, true)),
            ((1_000, 4, 2, 50, true), (1_000, 4, 2, 50, true)),
            ((1_000, 3, 3, 50, true), (1_000, 3, 3, 50, true)),
            ((1_000, 3, 2, 60, true), (1_000, 3, 2, 60, true)),
            ((1_000, 3, 2, 50, false), (1_000, 3, 2, 50, false)),
        ] {
            assert_eq!(careful(base, changed), expected, "only the later read");
            assert_eq!(careful(changed, base), expected, "only the confirmed read");
        }
        assert_eq!(
            careful((900, 4, 1, 60, true), (1_000, 3, 2, 50, true)),
            (900, 4, 2, 60, true),
            "a fall of one part hides no rise of another"
        );
    }

    async fn busy_witness(
        busy: u64,
        divergent: bool,
        refusal: bool,
    ) -> (Result<CrossCheckOutcome, WalletError>, usize) {
        use stellar_baselib::{
            account::{Account, AccountBehavior},
            transaction::TransactionBehavior,
            transaction_builder::{TransactionBuilder, TransactionBuilderBehavior},
        };
        use stellar_xdr::{
            AccountId, InvokeContractArgs, Limits, PublicKey, ScAddress, ScSymbol, ScVal,
            SorobanAddressCredentials, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
            SorobanAuthorizedInvocation, SorobanCredentials, Uint256, VecM, WriteXdr,
        };
        let account = |byte| {
            ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                [byte; 32],
            ))))
        };
        let entry = SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: account(7),
                nonce: 1,
                signature_expiration_ledger: 0,
                signature: ScVal::Void,
            }),
            root_invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                    contract_address: account(9),
                    function_name: ScSymbol::try_from("transfer").unwrap(),
                    args: VecM::default(),
                }),
                sub_invocations: VecM::default(),
            },
        };
        let response = |entry: &SorobanAuthorizationEntry| {
            serde_json::json!({
                "latestLedger": 100, "minResourceFee": "100",
                "results": [{"auth": [entry.to_xdr_base64(Limits::none()).unwrap()], "xdr": "AAAAAQ=="}]
            })
        };
        let primary = serde_json::from_value(response(&entry)).unwrap();
        let mut oracle_entry = entry.clone();
        if divergent && let SorobanCredentials::Address(credentials) = &mut oracle_entry.credentials
        {
            credentials.address = account(8);
        }
        let mut oracle_answer = response(&oracle_entry);
        if refusal {
            oracle_answer["error"] = serde_json::json!("preflight queue full");
        }
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::body_partial_json(
            serde_json::json!({"method": "getNetwork"}),
        ))
        .respond_with(stellar_agent_test_support::EchoIdResponder::new(
            stellar_agent_test_support::signed_envelope::get_network_result(
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            ),
        ))
        .mount(&server)
        .await;
        wiremock::Mock::given(wiremock::matchers::body_partial_json(
            serde_json::json!({"method": "simulateTransaction"}),
        ))
        .respond_with(stellar_agent_test_support::EchoIdResponder::new(response(
            &entry,
        )))
        .mount(&server)
        .await;
        wiremock::Mock::given(wiremock::matchers::body_partial_json(
            serde_json::json!({"method": "simulateTransaction"}),
        ))
        .respond_with(stellar_agent_test_support::EchoIdResponder::new(
            oracle_answer,
        ))
        .with_priority(2)
        .up_to_n_times(1)
        .mount(&server)
        .await;
        wiremock::Mock::given(wiremock::matchers::body_partial_json(
            serde_json::json!({"method": "simulateTransaction"}),
        ))
        .respond_with(|request: &wiremock::Request| {
            let body: serde_json::Value = request.body_json().unwrap();
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0", "id": body["id"],
                "error": {"code": crate::retry::PREFLIGHT_BUSY_CODE, "message": "preflight queue full"}
            }))
        })
        .with_priority(1)
        .up_to_n_times(busy)
        .mount(&server)
        .await;
        let profile = Profile::builder_testnet("signer", "witness", "nonce", "witness")
            .rpc_url(server.uri())
            .oracle_provider_url(server.uri().parse::<url::Url>().unwrap())
            .build();
        let check = SorobanCrossCheck::prepare(
            &profile,
            &NetworkContext::from_profile(&profile),
            CrossCheckValue::Unvalued,
            "busy_witness",
        )
        .unwrap();
        let source = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
        let mut source = Account::new(&source, "0").unwrap();
        let envelope = TransactionBuilder::new(
            &mut source,
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            None,
        )
        .fee(100_u32)
        .add_operation(stellar_xdr::Operation {
            source_account: None,
            body: stellar_xdr::OperationBody::Inflation,
        })
        .build_for_simulation()
        .to_envelope()
        .unwrap();
        let result = check
            .witness_with_timing(
                SorobanWitnessInputs {
                    envelope: &envelope,
                    primary: &primary,
                    expiration_ledger: 110,
                    resource_fee_ceiling: 1000,
                },
                timing_without_backoff(),
            )
            .await;
        (
            result,
            stellar_agent_test_support::rpc_request_count(&server, "simulateTransaction").await,
        )
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn witness_retries_a_busy_oracle() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        assert_eq!(WITNESS_ATTEMPT_BUDGET, Duration::from_secs(15));
        assert_eq!(WITNESS_READ_ATTEMPTS, 3);
        let error = stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::Call(
            serde_json::from_value(serde_json::json!({
                "code": crate::retry::PREFLIGHT_BUSY_CODE,
                "message": "preflight queue full"
            }))
            .unwrap(),
        ));
        assert_eq!(classify_read(&error), ReadFailure::Transport);
        assert_eq!(ReadFailure::Transport.label(), "transport");
        assert_eq!(ReadFailure::InvalidAnswer.label(), "invalid_answer");
        let (result, requests) = busy_witness(1, false, false).await;
        assert!(
            matches!(result, Ok(CrossCheckOutcome::Passed(_))),
            "{result:?}"
        );
        assert_eq!(requests, 2);
        let (result, requests) = busy_witness(u64::from(WITNESS_READ_ATTEMPTS), false, false).await;
        assert!(
            matches!(
                result,
                Err(WalletError::Network(NetworkError::WitnessUnavailable {
                    reason: Reason::Transport {
                        attempts: WITNESS_READ_ATTEMPTS,
                        ..
                    }
                }))
            ),
            "{result:?}"
        );
        assert_eq!(requests, usize::try_from(WITNESS_READ_ATTEMPTS).unwrap());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn busy_never_turns_divergence_into_agreement() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        let (result, requests) = busy_witness(1, true, false).await;
        assert!(
            matches!(
                result,
                Err(WalletError::Network(NetworkError::WitnessDivergence { .. }))
            ),
            "{result:?}"
        );
        assert_eq!(requests, 2);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn witness_stops_on_a_simulation_refusal() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        let (result, requests) = busy_witness(1, false, true).await;
        assert!(
            matches!(
                result,
                Err(WalletError::Network(NetworkError::WitnessDivergence { .. }))
            ),
            "{result:?}"
        );
        assert_eq!(requests, 2);
    }
    #[test]
    fn text_line_renders_the_four_forms() {
        let passed = CrossCheckOutcome::Passed(CrossCheckWitness {
            authority: "https://oracle.example:8443".to_owned(),
            oracle_ledger: 4_242,
            inputs_digest: [0; 32],
            kinds: vec![WitnessEntry::SourceAccount],
            subject: None,
            source: None,
            claim: None,
        });
        let cases = [
            (
                passed,
                "Cross-check: passed (oracle https://oracle.example:8443, ledger 4242)",
                serde_json::json!({"status": "passed",
                    "provider": "https://oracle.example:8443", "ledger": 4_242}),
            ),
            (
                CrossCheckOutcome::Skipped(CrossCheckSkip::OracleNotConfigured),
                "Cross-check: skipped (oracle not configured)",
                serde_json::json!({"status": "skipped", "reason": "oracle_not_configured"}),
            ),
            (
                CrossCheckOutcome::Skipped(CrossCheckSkip::NoThresholdForAsset),
                "Cross-check: skipped (no threshold for asset)",
                serde_json::json!({"status": "skipped", "reason": "no_threshold_for_asset"}),
            ),
            (
                CrossCheckOutcome::NotRequired,
                "Cross-check: not required (below threshold)",
                serde_json::json!({"status": "not_required", "reason": "below_threshold"}),
            ),
        ];
        for (outcome, line, json) in cases {
            let view = outcome.view();
            assert_eq!(view.text_line(), line);
            assert_eq!(serde_json::to_value(&view).unwrap(), json);
            let back: CrossCheckView = serde_json::from_value(json).unwrap();
            assert_eq!(back, view);
            assert_eq!(back.text_line(), line);
            assert_eq!(
                outcome.witness().is_some(),
                matches!(outcome, CrossCheckOutcome::Passed(_))
            );
        }
    }

    /// Captures the WARN lines one witness decision emits on a testnet profile
    /// without an oracle.
    async fn skip_warnings(value: CrossCheckValue<'_>) -> (CrossCheckOutcome, String) {
        let profile = Profile::builder_testnet("signer", "witness", "nonce", "witness").build();
        assert!(profile.oracle_provider_url.is_none());
        let source = AccountObservation {
            account_id: stellar_strkey::ed25519::PublicKey([7; 32])
                .to_string()
                .to_string(),
            sequence: 42,
            native_balance: 100_000_000_000,
            subentry_count: 0,
            net_sponsoring: 0,
            selling_liabilities: 0,
            flags: None,
        };
        let (outcome, logs) = log_capture::capture_logs(
            tracing::Level::WARN,
            obtain_classic_witness(
                &profile,
                &NetworkContext::from_profile(&profile),
                value,
                CreateAccountWitnessInputs { source },
                "test_witness",
            ),
        )
        .await;
        (outcome.unwrap(), logs)
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn skipped_outcome_warns_with_the_reason() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let text = "cross-check skipped; configure the oracle and asset threshold in the profile";
        let (outcome, logs) = skip_warnings(CrossCheckValue::Unvalued).await;
        assert!(matches!(
            outcome,
            CrossCheckOutcome::Skipped(CrossCheckSkip::OracleNotConfigured)
        ));
        assert_eq!(logs.lines().count(), 1, "{logs}");
        for expected in [
            " WARN ",
            "policy.cross_check",
            text,
            "tool=\"test_witness\"",
            "reason=OracleNotConfigured",
        ] {
            assert!(logs.contains(expected), "{expected}: {logs}");
        }
        let credit = stellar_agent_core::asset_id::CanonicalAsset::classic(
            "USD",
            &stellar_strkey::ed25519::PublicKey([9; 32]).to_string(),
        )
        .unwrap();
        let (outcome, logs) = skip_warnings(CrossCheckValue::Amount {
            asset: &credit,
            base_units: i128::MAX,
        })
        .await;
        assert!(matches!(
            outcome,
            CrossCheckOutcome::Skipped(CrossCheckSkip::NoThresholdForAsset)
        ));
        assert_eq!(logs.lines().count(), 1, "{logs}");
        for expected in ["policy.cross_check", text, "reason=NoThresholdForAsset"] {
            assert!(logs.contains(expected), "{expected}: {logs}");
        }
        let (outcome, logs) = skip_warnings(CrossCheckValue::Amount {
            asset: &stellar_agent_core::asset_id::CanonicalAsset::Native,
            base_units: 1,
        })
        .await;
        assert!(matches!(outcome, CrossCheckOutcome::NotRequired));
        assert!(logs.is_empty(), "{logs}");
    }

    fn transport_error(
        error: jsonrpsee_http_client::transport::Error,
    ) -> stellar_rpc_client::Error {
        stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::Transport(Box::new(error)))
    }

    #[test]
    fn read_classification_separates_answers_from_transport_faults() {
        use jsonrpsee_core::http_helpers::HttpError;
        use jsonrpsee_http_client::transport::Error as HttpTransportError;
        let rejected = |status_code| transport_error(HttpTransportError::Rejected { status_code });
        let cases = [
            (rejected(401), ReadFailure::Credential(401)),
            (rejected(403), ReadFailure::Credential(403)),
            (rejected(429), ReadFailure::Transport),
            (rejected(500), ReadFailure::Transport),
            (rejected(503), ReadFailure::Transport),
            (rejected(404), ReadFailure::InvalidAnswer),
            (
                transport_error(HttpTransportError::Http(HttpError::Malformed)),
                ReadFailure::InvalidAnswer,
            ),
            (
                transport_error(HttpTransportError::Http(HttpError::TooLarge)),
                ReadFailure::InvalidAnswer,
            ),
            (
                transport_error(HttpTransportError::Http(HttpError::Stream(Box::new(
                    std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
                )))),
                ReadFailure::Transport,
            ),
            (
                stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::RequestTimeout),
                ReadFailure::Transport,
            ),
            (
                stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::ParseError(
                    serde_json::from_str::<serde_json::Value>("hostile-body").unwrap_err(),
                )),
                ReadFailure::InvalidAnswer,
            ),
            (
                stellar_rpc_client::Error::InvalidResponse,
                ReadFailure::InvalidAnswer,
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(classify_read(&error), expected, "{error:?}");
        }
    }

    #[test]
    fn unsupported_identity_protocol_maps_to_witness_unavailable() {
        let error = identity_error(
            NetworkError::UnsupportedProtocolVersion {
                protocol_version: 99,
                supported_min: 1,
                supported_max: 28,
            }
            .into(),
            "https://oracle.example",
            Caip2::Testnet,
        );
        assert!(matches!(
            error,
            WalletError::Network(NetworkError::WitnessUnavailable {
                reason: Reason::IdentityProtocolUnsupported { .. }
            })
        ));
        let error = identity_error(
            NetworkError::MainnetWriteForbidden.into(),
            "https://oracle.example",
            Caip2::Mainnet,
        );
        assert!(matches!(
            error,
            WalletError::Network(NetworkError::MainnetWriteForbidden)
        ));
    }

    #[test]
    fn the_fact_digest_covers_a_bound_subject() {
        let witness = CrossCheckWitness {
            authority: "oracle.example".to_owned(),
            oracle_ledger: 42,
            inputs_digest: [3; 32],
            kinds: vec![],
            subject: Some([4; 32]),
            source: None,
            claim: None,
        };
        assert_eq!(
            stellar_agent_core::hex::encode(&witness.fact_digest()),
            "0d0e52291f1d9645c008ed98f82e0febad912a6306d0b820e1b36cc27e967f18"
        );
    }
}
