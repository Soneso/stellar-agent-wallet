//! What an RPC endpoint reports about itself, and the protocol rule the wallet
//! applies to that report.
//!
//! Client probes ask the endpoint `getNetwork` and return an [`EndpointIdentity`]
//! after shared passphrase and protocol validation. The requirements-aware
//! [`StellarRpcClient::probe_endpoint`](crate::StellarRpcClient::probe_endpoint)
//! enforces the supported range on protected testnet and mainnet.
//! The legacy passphrase probe warns outside the range on matching non-mainnet networks.
//! Holding a value means its probe's checks passed through the client it names.

use std::ops::RangeInclusive;

use stellar_agent_core::error::NetworkError;
use stellar_agent_core::profile::caip2::Caip2;

/// The Stellar protocol versions this release supports.
///
/// A release adds a version to this range only after its testnet acceptance
/// tests ran against that version. [`check_protocol_version`] refuses a
/// mainnet endpoint outside the range and logs a warning for any other
/// network. Profile-aware probes enforce the range on protected testnet too.
pub const SUPPORTED_PROTOCOL_VERSIONS: RangeInclusive<u32> = 29..=30;

/// The first protocol version that admits CAP-84 muxed contract addresses.
pub const MUXED_CONTRACT_MIN_PROTOCOL: u32 = 30;

/// Evidence that a checked endpoint admits muxed contract addresses.
/// Only [`EndpointIdentity::muxed_contract_admission`] constructs this value.
#[derive(Debug)]
pub struct MuxedContractAdmission {
    _private: (),
}

/// What an RPC endpoint reports about itself, after the wallet checks it.
///
/// The endpoint's passphrase matches the one the caller expects, and its
/// protocol version passes [`check_protocol_version`]. The type has no public
/// constructor, and two independent barriers keep it from being forged
/// outside this crate: it is `#[non_exhaustive]`, and its fields are private.
///
/// ```compile_fail,E0639
/// use stellar_agent_network::EndpointIdentity;
/// fn forge(p: EndpointIdentity) -> EndpointIdentity { EndpointIdentity { ..p } }
/// ```
///
/// Each field is private on its own:
///
/// ```compile_fail,E0616
/// use stellar_agent_network::EndpointIdentity;
/// fn inspect(p: &EndpointIdentity) { let _ = &p.authority; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_network::EndpointIdentity;
/// fn inspect(p: &EndpointIdentity) { let _ = &p.chain_id; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_network::EndpointIdentity;
/// fn inspect(p: &EndpointIdentity) { let _ = &p.protocol_version; }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_network::EndpointIdentity;
/// fn inspect(p: &EndpointIdentity) { let _ = &p.client_id; }
/// ```
///
/// No test constructor exists:
///
/// ```compile_fail,E0599
/// use stellar_agent_network::EndpointIdentity;
/// fn main() { let _ = EndpointIdentity::for_tests(None, 29, "https://rpc.example.invalid"); }
/// ```
///
/// The import and the getters resolve, so the snippets above fail on the
/// barrier they name and not on the path:
///
/// ```
/// use stellar_agent_network::EndpointIdentity;
/// fn inspect(p: &EndpointIdentity) -> (u64, &str, u32) {
///     (p.client_id(), p.authority(), p.protocol_version())
/// }
/// let _ = inspect;
/// ```
///
/// The identity implements none of `Serialize`, `Deserialize`, or `Default`:
///
/// ```compile_fail,E0277
/// use stellar_agent_network::EndpointIdentity;
/// fn need<T: serde::Serialize>() {}
/// need::<EndpointIdentity>();
/// ```
///
/// ```compile_fail,E0277
/// use stellar_agent_network::EndpointIdentity;
/// fn need<T: serde::de::DeserializeOwned>() {}
/// need::<EndpointIdentity>();
/// ```
///
/// ```compile_fail,E0277
/// use stellar_agent_network::EndpointIdentity;
/// fn need<T: Default>() {}
/// need::<EndpointIdentity>();
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointIdentity {
    chain_id: Option<Caip2>,
    protocol_version: u32,
    authority: String,
    client_id: u64,
}

impl EndpointIdentity {
    /// Builds the identity of an endpoint whose answer passed every check,
    /// through the client whose identity is `client_id`.
    pub(crate) fn checked(
        chain_id: Option<Caip2>,
        protocol_version: u32,
        authority: String,
        client_id: u64,
    ) -> Self {
        Self {
            chain_id,
            protocol_version,
            authority,
            client_id,
        }
    }

    /// The identity of the client the checks ran through, as
    /// [`StellarRpcClient::id`](crate::StellarRpcClient::id) reports it.
    #[must_use]
    pub fn client_id(&self) -> u64 {
        self.client_id
    }

    /// The fact digest under `stellar-agent-authz-fact:endpoint:v1`.
    ///
    /// Fields, in order: the optional chain as its CAIP-2 text
    /// (`lp(chain)`), `u32be(protocol_version)`, `lp(authority)`, and
    /// `u64be(client_id)`.
    #[must_use]
    pub fn fact_digest(&self) -> [u8; 32] {
        use stellar_agent_core::mainnet::fact::{FACT_LABEL_ENDPOINT, FactDigest};
        let mut digest = FactDigest::new(FACT_LABEL_ENDPOINT);
        digest.present(self.chain_id.is_some());
        if let Some(chain) = self.chain_id {
            digest.bytes(chain.caip2_str().as_bytes());
        }
        digest
            .u32(self.protocol_version)
            .bytes(self.authority.as_bytes())
            .u64(self.client_id);
        digest.finish()
    }

    /// The chain the endpoint's passphrase names: `Some` for testnet and
    /// mainnet, `None` for any other network.
    #[must_use]
    pub fn chain_id(&self) -> Option<Caip2> {
        self.chain_id
    }

    /// The protocol version the endpoint reported.
    #[must_use]
    pub fn protocol_version(&self) -> u32 {
        self.protocol_version
    }

    /// Whether the endpoint's protocol admits CAP-84 muxed contract addresses.
    #[must_use]
    pub fn admits_muxed_contract(&self) -> bool {
        self.protocol_version() >= MUXED_CONTRACT_MIN_PROTOCOL
    }

    /// Admits muxed contract signing when the checked protocol supports it.
    #[must_use]
    pub fn muxed_contract_admission(&self) -> Option<MuxedContractAdmission> {
        self.admits_muxed_contract()
            .then_some(MuxedContractAdmission { _private: () })
    }

    /// The endpoint's scheme, host, and port, the form every RPC error
    /// carries. It never holds userinfo, a path, or a query.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }
}

/// One endpoint's latest ledger, read through the client whose checked
/// identity the observation carries.
///
/// [`PreparedSigningLedgerRead::read`](crate::PreparedSigningLedgerRead::read)
/// is the only constructor outside this crate's tests.
/// [`StellarRpcClient::prepare_signing_ledger_observation`](crate::StellarRpcClient::prepare_signing_ledger_observation)
/// runs
/// [`StellarRpcClient::endpoint_identity`](crate::StellarRpcClient::endpoint_identity)
/// once, and each read asks `getLatestLedger` through the same client under
/// the same deadline. Holding a value means the height came from an endpoint
/// that passed the identity checks. The height itself is the endpoint's
/// claim; a signing path compares it with another endpoint's observation
/// before it relies on it.
///
/// ```compile_fail,E0639
/// use stellar_agent_network::SigningLedgerObservation;
/// fn forge(p: SigningLedgerObservation) -> SigningLedgerObservation {
///     SigningLedgerObservation { ..p }
/// }
/// ```
///
/// ```compile_fail,E0616
/// use stellar_agent_network::SigningLedgerObservation;
/// fn inspect(p: &SigningLedgerObservation) { let _ = &p.ledger; }
/// ```
///
/// The import and the getters resolve, so the snippets above fail on the
/// barrier they name and not on the path:
///
/// ```
/// use stellar_agent_network::SigningLedgerObservation;
/// fn inspect(p: &SigningLedgerObservation) -> (u32, &str) {
///     (p.ledger(), p.identity().authority())
/// }
/// let _ = inspect;
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningLedgerObservation {
    identity: EndpointIdentity,
    ledger: u32,
    observed_at: tokio::time::Instant,
    arrived_at_ms: u64,
}

impl SigningLedgerObservation {
    /// Builds the observation of a height read through the client `identity`
    /// names, at `observed_at`.
    pub(crate) fn checked(
        identity: EndpointIdentity,
        ledger: u32,
        observed_at: tokio::time::Instant,
        arrived_at_ms: u64,
    ) -> Self {
        Self {
            identity,
            ledger,
            observed_at,
            arrived_at_ms,
        }
    }

    /// The local arrival time in store clock milliseconds.
    #[must_use]
    pub fn arrived_at_ms(&self) -> u64 {
        self.arrived_at_ms
    }

    /// The checked identity of the endpoint that reported the height.
    #[must_use]
    pub fn identity(&self) -> &EndpointIdentity {
        &self.identity
    }

    /// The latest ledger the endpoint reported, as received.
    #[must_use]
    pub fn ledger(&self) -> u32 {
        self.ledger
    }

    /// The local instant the answer arrived.
    #[must_use]
    pub fn observed_at(&self) -> tokio::time::Instant {
        self.observed_at
    }
}

/// The protection requirements of mainnet, which is always protected.
pub(crate) const MAINNET_REQUIREMENTS: stellar_agent_core::profile::ProtectionRequirements =
    match stellar_agent_core::profile::ProtectionRequirements::derive(Caip2::Mainnet, None) {
        Ok(requirements) => requirements,
        Err(_) => panic!("mainnet derives protected requirements"),
    };

/// An oracle client whose endpoint reported the actual chain of the
/// requirements it was checked under and passed their protocol rule.
///
/// It is a read view: it grants no write, signing or submission authority.
/// [`ReadOracle::verify`] is the only public constructor, and the crate's
/// single-request form of it is the only other one. Both ask the endpoint
/// `getNetwork` through the client. Mainnet requires the mainnet passphrase
/// and a supported protocol in both builds. Testnet refuses an endpoint that
/// reports mainnet or another passphrase; a protected testnet requirement
/// also refuses an unsupported protocol. The view proves the endpoint's chain
/// only, not a signed oracle host or an independent provider.
///
/// ```compile_fail,E0451
/// use stellar_agent_core::profile::ProtectionRequirements;
/// use stellar_agent_network::{ReadOracle, StellarRpcClient};
/// fn forge(client: &StellarRpcClient, requirements: ProtectionRequirements) -> ReadOracle<'_> {
///     ReadOracle { client, requirements }
/// }
/// ```
#[derive(Clone, Copy)]
pub struct ReadOracle<'a> {
    client: &'a crate::StellarRpcClient,
    requirements: stellar_agent_core::profile::ProtectionRequirements,
}

impl<'a> ReadOracle<'a> {
    /// Checks that `client`'s endpoint serves the actual chain of
    /// `requirements` under their protocol rule, with the identity probe's
    /// retries bounded by `deadline`.
    ///
    /// # Errors
    ///
    /// `network.witness_unavailable` naming the oracle when the endpoint
    /// reports another network, an unsupported protocol version under a
    /// protected requirement, or no identity before `deadline`;
    /// `network.rpc_credential_refused` when it answers HTTP 401 or 403.
    pub async fn verify(
        client: &'a crate::StellarRpcClient,
        requirements: stellar_agent_core::profile::ProtectionRequirements,
        deadline: tokio::time::Instant,
    ) -> Result<Self, stellar_agent_core::error::WalletError> {
        client
            .read_identity(requirements, deadline)
            .await
            .map_err(|error| {
                crate::cross_check::identity_error(
                    error,
                    &client.url.authority(),
                    requirements.chain(),
                )
            })?;
        Ok(Self {
            client,
            requirements,
        })
    }

    /// [`Self::verify`] with exactly one `getNetwork` request and no retry,
    /// for a caller that charges every request it sends against an
    /// allowance.
    ///
    /// # Errors
    ///
    /// As [`Self::verify`].
    pub(crate) async fn verify_once(
        client: &'a crate::StellarRpcClient,
        requirements: stellar_agent_core::profile::ProtectionRequirements,
        deadline: tokio::time::Instant,
    ) -> Result<Self, crate::client::RecoveryReadError> {
        use crate::client::RecoveryReadError;
        let result = tokio::time::timeout_at(deadline, client.recovery_identity_for(requirements))
            .await
            .map_err(|_| {
                RecoveryReadError::from(stellar_rpc_client::Error::JsonRpc(
                    jsonrpsee_core::ClientError::RequestTimeout,
                ))
            })?;
        result.map_err(|error| match error {
            RecoveryReadError::Validation(error) => {
                RecoveryReadError::Validation(crate::cross_check::identity_error(
                    error,
                    &client.url.authority(),
                    requirements.chain(),
                ))
            }
            other => other,
        })?;
        Ok(Self {
            client,
            requirements,
        })
    }

    /// The verified client.
    #[must_use]
    pub fn client(self) -> &'a crate::StellarRpcClient {
        self.client
    }

    /// The requirements whose actual chain the endpoint reported.
    #[must_use]
    pub fn requirements(self) -> stellar_agent_core::profile::ProtectionRequirements {
        self.requirements
    }
}

impl std::fmt::Debug for ReadOracle<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadOracle")
            .field("authority", &self.client.url.authority())
            .field("chain", &self.requirements.chain())
            .field("protected", &self.requirements.is_protected())
            .finish()
    }
}

/// An oracle client whose endpoint reported the mainnet passphrase and a
/// protocol version the protocol rule accepts for mainnet: the
/// [`ReadOracle`] of mainnet requirements.
///
/// [`MainnetOracle::verify`] is the only public constructor, and the
/// crate's single-request form of it is the only other one. Both run the
/// [`ReadOracle`] check under mainnet requirements, in both builds.
/// Outcome recovery verifies both endpoint identities before collecting evidence for a committed recovery decision.
/// The type proves the endpoint's chain only, not a signed oracle host or an
/// independent provider. Authorized submission confirms a negative answer
/// through a separate crate-private verifier bound to the authorization's
/// signed oracle host, on Mainnet and protected Testnet.
///
/// ```compile_fail,E0451
/// use stellar_agent_network::{MainnetOracle, StellarRpcClient};
/// fn forge(client: &StellarRpcClient) -> MainnetOracle<'_> { MainnetOracle { client } }
/// ```
#[derive(Clone, Copy)]
pub struct MainnetOracle<'a> {
    client: &'a crate::StellarRpcClient,
}

impl<'a> MainnetOracle<'a> {
    /// Checks that `client`'s endpoint serves mainnet, with the identity
    /// probe's retries bounded by `deadline`.
    ///
    /// # Errors
    ///
    /// `network.witness_unavailable` naming the oracle when the endpoint
    /// reports another network, an unsupported protocol version, or no
    /// identity before `deadline`; `network.rpc_credential_refused` when it
    /// answers HTTP 401 or 403.
    pub async fn verify(
        client: &'a crate::StellarRpcClient,
        deadline: tokio::time::Instant,
    ) -> Result<Self, stellar_agent_core::error::WalletError> {
        ReadOracle::verify(client, MAINNET_REQUIREMENTS, deadline).await?;
        Ok(Self { client })
    }

    /// [`Self::verify`] with exactly one `getNetwork` request and no retry,
    /// for a caller that charges every request it sends against an
    /// allowance.
    ///
    /// # Errors
    ///
    /// As [`Self::verify`].
    pub(crate) async fn verify_once(
        client: &'a crate::StellarRpcClient,
        deadline: tokio::time::Instant,
    ) -> Result<Self, crate::client::RecoveryReadError> {
        ReadOracle::verify_once(client, MAINNET_REQUIREMENTS, deadline).await?;
        Ok(Self { client })
    }

    /// The verified client.
    #[must_use]
    pub fn client(self) -> &'a crate::StellarRpcClient {
        self.client
    }
}

impl std::fmt::Debug for MainnetOracle<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MainnetOracle")
            .field("authority", &self.client.url.authority())
            .finish()
    }
}

/// The oracle client an authorized submission consults about a primary
/// `FAILED` answer, admitted against the authorization's
/// [`OracleScope`](crate::mainnet::authorization::OracleScope).
///
/// [`Self::bind`] is the only constructor. It checks only local facts, so
/// it sends no request and never refuses the submission: an oracle outside
/// the scope leaves every negative answer unconfirmed. [`Self::transaction`]
/// then reads through the same client, under the submission's remaining send
/// deadline. The write-evidence probe applies here only; [`MainnetOracle`]
/// keeps its read semantics.
#[derive(Clone, Copy)]
pub(crate) struct SubmitOracle<'a> {
    client: &'a crate::StellarRpcClient,
    requirements: stellar_agent_core::profile::ProtectionRequirements,
}

#[cfg(test)]
tokio::task_local! {
    /// The entries of [`SubmitOracle::transaction`] in a test's scope.
    pub(crate) static SUBMIT_ORACLE_READS: std::cell::Cell<usize>;
    /// Clock barriers around the real oracle lookup in deadline tests.
    pub(crate) static SUBMIT_ORACLE_TIMING: (std::time::Duration, i64);
    /// Counts polling starts, including requests cut off before reaching loopback.
    pub(crate) static SUBMIT_ORACLE_LOOKUP_STARTS: std::cell::Cell<usize>;
}

impl<'a> SubmitOracle<'a> {
    /// Admits `oracle` when the authorization's `scope` exists, the client's
    /// endpoint normalizes to the scope's signed host, nondefault port
    /// included, and the checked `profile` accepts it as its oracle provider
    /// under
    /// [`check_profile_role_provider`](stellar_agent_core::profile::schema::check_profile_role_provider):
    /// HTTPS, the attested host and operator, and independence from the
    /// primary endpoint's host, whatever the port.
    ///
    /// # Errors
    ///
    /// Why no answer of the oracle can count, as fixed text.
    pub(crate) fn bind(
        oracle: Option<&'a crate::StellarRpcClient>,
        scope: Option<&crate::mainnet::authorization::OracleScope>,
        profile: &stellar_agent_core::profile::schema::Profile,
    ) -> Result<Self, &'static str> {
        let client = oracle.ok_or("the profile names no oracle")?;
        let scope = scope.ok_or("the authorization binds no signed oracle host")?;
        if !stellar_agent_core::mainnet::enablement::normalize_endpoint_host(client.url())
            .is_ok_and(|host| host == scope.host())
        {
            return Err("the oracle is not at the authorization's signed oracle host");
        }
        stellar_agent_core::profile::schema::check_profile_role_provider(
            profile,
            stellar_agent_core::profile::schema::ProviderRole::Oracle,
            client.url(),
        )
        .map_err(|_| "the oracle does not pass the profile's provider rules")?;
        Ok(Self {
            client,
            requirements: scope.requirements(),
        })
    }

    /// The verifier over `client` under `requirements`, without a signed
    /// scope, for the `test-hooks` acceptance entry.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn unscoped_for_test(
        client: &'a crate::StellarRpcClient,
        requirements: stellar_agent_core::profile::ProtectionRequirements,
    ) -> Self {
        Self {
            client,
            requirements,
        }
    }

    /// Checks that the oracle serves the scope's chain under its protected
    /// protocol rule, then reads its `FAILED` answer for `hash`, both
    /// strictly before `deadline`.
    ///
    /// No request starts at or after `deadline`, a request in flight is cut
    /// at it, and an answer that completes at or after it does not count. The
    /// identity probe retries within the same deadline. The transaction is
    /// read only after the identity passes.
    ///
    /// # Errors
    ///
    /// Why the oracle confirms nothing, as non-secret text: no identity
    /// before the deadline, an identity of another chain, an unsupported
    /// protocol or a credential refusal, no answer before the deadline, a
    /// read error, or a status other than `FAILED`.
    pub(crate) async fn transaction(
        self,
        hash: &stellar_xdr::Hash,
        deadline: tokio::time::Instant,
    ) -> Result<crate::transaction_record::TransactionRecord, String> {
        #[cfg(test)]
        let _ = SUBMIT_ORACLE_READS.try_with(|count| count.set(count.get() + 1));
        let chain = self.requirements.chain();
        crate::operational::await_before_deadline(
            deadline,
            self.client.probe_endpoint(self.requirements, deadline),
        )
        .await
        .ok_or("the oracle did not establish its identity before the submission deadline")?
        .map_err(|error| {
            let error =
                crate::cross_check::identity_error(error, &self.client.url.authority(), chain);
            format!("the oracle did not establish that it serves {chain}: {error}")
        })?;
        #[cfg(test)]
        if let Ok((remaining, _)) = SUBMIT_ORACLE_TIMING.try_with(|timing| *timing) {
            tokio::time::pause();
            tokio::time::advance((deadline - remaining) - tokio::time::Instant::now()).await;
        }
        let record = crate::operational::await_before_deadline(deadline, async {
            #[cfg(test)]
            let _ = SUBMIT_ORACLE_LOOKUP_STARTS.try_with(|count| count.set(count.get() + 1));
            let record = self.client.get_transaction_record(hash).await;
            #[cfg(test)]
            if let Ok((_, offset_ms)) = SUBMIT_ORACLE_TIMING.try_with(|timing| *timing) {
                let offset = std::time::Duration::from_millis(offset_ms.unsigned_abs());
                let arrival = if offset_ms < 0 {
                    deadline - offset
                } else {
                    deadline + offset
                };
                tokio::time::advance(arrival - tokio::time::Instant::now()).await;
            }
            record
        })
        .await
        .ok_or("the oracle did not answer before the submission deadline")?
        .map_err(|error| {
            format!(
                "the oracle could not be read: {}",
                self.client.url.scrub_display(&error)
            )
        })?;
        if record.status() != "FAILED" {
            return Err(format!(
                "the oracle reported {}",
                self.client.url.scrub(record.status())
            ));
        }
        Ok(record)
    }
}

/// Applies the protocol rule to the version an endpoint reported.
///
/// A version inside [`SUPPORTED_PROTOCOL_VERSIONS`] passes. Outside it, a
/// mainnet endpoint is refused: mainnet value must not move under a protocol
/// the release was not tested against. Any other network, testnet or one whose
/// passphrase names no known chain, passes with one warning that carries the
/// version and the range. Testnet upgrades ahead of mainnet, and a test
/// network stays usable through that window.
/// This chain-only compatibility entry cannot infer profile protection.
/// [`StellarRpcClient::probe_endpoint`](crate::StellarRpcClient::probe_endpoint)
/// enforces the same range on protected testnet.
///
/// # Errors
///
/// [`NetworkError::UnsupportedProtocolVersion`] when `chain` is mainnet and
/// `version` is outside [`SUPPORTED_PROTOCOL_VERSIONS`].
///
/// # Examples
///
/// ```
/// use stellar_agent_core::profile::caip2::Caip2;
/// use stellar_agent_network::{SUPPORTED_PROTOCOL_VERSIONS, check_protocol_version};
///
/// let supported = *SUPPORTED_PROTOCOL_VERSIONS.end();
/// assert!(check_protocol_version(Some(Caip2::Mainnet), supported).is_ok());
/// assert!(check_protocol_version(Some(Caip2::Mainnet), supported + 1).is_err());
/// assert!(check_protocol_version(Some(Caip2::Testnet), supported + 1).is_ok());
/// ```
pub fn check_protocol_version(chain: Option<Caip2>, version: u32) -> Result<(), NetworkError> {
    check_protocol_version_for_protection(chain, version, chain.is_some_and(Caip2::is_mainnet))
}

/// Applies the same protocol verdict to actual-chain evidence and profile protection.
pub(crate) fn check_protocol_version_for_protection(
    chain: Option<Caip2>,
    version: u32,
    protected: bool,
) -> Result<(), NetworkError> {
    if SUPPORTED_PROTOCOL_VERSIONS.contains(&version) {
        return Ok(());
    }
    let supported_min = *SUPPORTED_PROTOCOL_VERSIONS.start();
    let supported_max = *SUPPORTED_PROTOCOL_VERSIONS.end();
    if protected {
        return Err(NetworkError::UnsupportedProtocolVersion {
            protocol_version: version,
            supported_min,
            supported_max,
        });
    }
    tracing::warn!(
        protocol_version = version,
        supported_min,
        supported_max,
        chain = chain.map_or("other", Caip2::caip2_str),
        "the RPC endpoint runs a protocol version outside the supported range; \
         continuing because the probe uses standard protections"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics and unwraps are acceptable in unit tests"
    )]

    use std::collections::BTreeMap;

    #[tokio::test]
    async fn oracle_verify_once_issues_one_identity_request() {
        use super::MainnetOracle;
        for status in [200, 500] {
            let rpc = wiremock::MockServer::start().await;
            let mock = wiremock::Mock::given(wiremock::matchers::method("POST"));
            if status == 200 {
                mock.respond_with(stellar_agent_test_support::EchoIdResponder::new(serde_json::json!({"passphrase":stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,"protocolVersion":30}))).mount(&rpc).await;
            } else {
                mock.respond_with(wiremock::ResponseTemplate::new(status))
                    .mount(&rpc)
                    .await;
            }
            let client = crate::StellarRpcClient::new(&rpc.uri()).unwrap();
            let result = MainnetOracle::verify_once(
                &client,
                tokio::time::Instant::now() + std::time::Duration::from_secs(1),
            )
            .await;
            assert_eq!(result.is_ok(), status == 200);
            assert_eq!(rpc.received_requests().await.unwrap().len(), 1);
        }
    }

    /// A mock endpoint reporting `passphrase` and `protocol` to `getNetwork`.
    async fn identity_endpoint(passphrase: &str, protocol: u32) -> wiremock::MockServer {
        let rpc = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({"passphrase": passphrase, "protocolVersion": protocol}),
            ))
            .mount(&rpc)
            .await;
        rpc
    }

    /// The witness reason a refused identity check names.
    fn identity_reason(error: &stellar_agent_core::error::WalletError) -> &'static str {
        use stellar_agent_core::error::{NetworkError, WalletError, WitnessUnavailableReason as R};
        match error {
            WalletError::Network(NetworkError::WitnessUnavailable { reason, .. }) => match reason {
                R::IdentityNetworkMismatch { .. } => "network",
                R::IdentityProtocolUnsupported { .. } => "protocol",
                R::IdentityUnavailable { .. } => "unavailable",
                _ => "other witness",
            },
            _ => "other",
        }
    }

    /// The read view admits an oracle only on the actual chain of the
    /// requirements it is asked under: mainnet and protected testnet refuse
    /// another chain and an unsupported protocol, standard testnet refuses
    /// another chain and only warns on the protocol. The one-request form
    /// sends exactly one `getNetwork` and agrees with the retrying form.
    /// `MainnetOracle` keeps its mainnet-only answer in both builds.
    #[tokio::test]
    async fn read_oracle_binds_requested_chain() {
        use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
        use stellar_agent_core::profile::{ProtectionRequirements, ProtectionSetting};

        let mainnet = ProtectionRequirements::derive(Caip2::Mainnet, None).unwrap();
        let protected = ProtectionRequirements::derive(
            Caip2::Testnet,
            Some(ProtectionSetting::MainnetEquivalent),
        )
        .unwrap();
        let standard = ProtectionRequirements::derive(Caip2::Testnet, None).unwrap();
        let supported = *SUPPORTED_PROTOCOL_VERSIONS.end();
        let unsupported = supported + 1;
        let custom = "Custom Network ; 2026";
        // (requirements, reported passphrase, protocol, expected refusal)
        let cases = [
            (mainnet, MAINNET_PASSPHRASE, supported, None),
            (mainnet, TESTNET_PASSPHRASE, supported, Some("network")),
            (mainnet, custom, supported, Some("network")),
            (mainnet, MAINNET_PASSPHRASE, unsupported, Some("protocol")),
            (protected, TESTNET_PASSPHRASE, supported, None),
            (protected, MAINNET_PASSPHRASE, supported, Some("network")),
            (protected, custom, supported, Some("network")),
            (protected, TESTNET_PASSPHRASE, unsupported, Some("protocol")),
            (standard, TESTNET_PASSPHRASE, supported, None),
            (standard, MAINNET_PASSPHRASE, supported, Some("network")),
            (standard, custom, supported, Some("network")),
            (standard, TESTNET_PASSPHRASE, unsupported, None),
        ];
        let deadline = || tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        for (requirements, passphrase, protocol, refused) in cases {
            let label = format!(
                "{:?} protected={} reported={passphrase} protocol={protocol}",
                requirements.chain(),
                requirements.is_protected()
            );
            let rpc = identity_endpoint(passphrase, protocol).await;
            let client = crate::StellarRpcClient::new(&rpc.uri()).unwrap();

            let verified = ReadOracle::verify(&client, requirements, deadline()).await;
            match (refused, &verified) {
                (None, Ok(view)) => {
                    assert_eq!(view.requirements(), requirements, "{label}");
                    assert_eq!(view.client().url(), client.url(), "{label}");
                }
                (Some(reason), Err(error)) => {
                    assert_eq!(identity_reason(error), reason, "{label}: {error}");
                }
                _ => panic!("{label}: {verified:?}"),
            }
            let retried = rpc.received_requests().await.unwrap().len();
            assert_eq!(retried, 1, "{label}: a definite answer is not retried");

            let once = ReadOracle::verify_once(&client, requirements, deadline()).await;
            match (refused, &once) {
                (None, Ok(view)) => assert_eq!(view.requirements(), requirements, "{label}"),
                (Some(reason), Err(crate::client::RecoveryReadError::Validation(error))) => {
                    assert_eq!(identity_reason(error), reason, "{label}: {error}");
                }
                _ => panic!("{label}: {once:?}"),
            }
            assert_eq!(
                rpc.received_requests().await.unwrap().len(),
                retried + 1,
                "{label}: the one-request form sends one getNetwork"
            );
        }

        // The mainnet wrapper keeps its answer and its request count in both
        // builds, whatever the build's write capability.
        for (passphrase, accepted) in [(MAINNET_PASSPHRASE, true), (TESTNET_PASSPHRASE, false)] {
            let rpc = identity_endpoint(passphrase, supported).await;
            let client = crate::StellarRpcClient::new(&rpc.uri()).unwrap();
            let verified = MainnetOracle::verify(&client, deadline()).await;
            assert_eq!(verified.is_ok(), accepted, "{passphrase}");
            if let Err(error) = &verified {
                assert_eq!(identity_reason(error), "network", "{error}");
            }
            let once = MainnetOracle::verify_once(&client, deadline()).await;
            assert_eq!(once.is_ok(), accepted, "{passphrase}");
            assert_eq!(
                rpc.received_requests().await.unwrap().len(),
                2,
                "{passphrase}"
            );
        }
    }

    use stellar_agent_test_support::WarningCapture;

    use super::*;

    #[test]
    fn muxed_contract_protocol_boundary() {
        for (version, admitted) in [(29, false), (30, true), (31, true)] {
            let identity = EndpointIdentity::checked(None, version, String::new(), 0);
            assert_eq!(identity.admits_muxed_contract(), admitted, "{version}");
            assert_eq!(
                identity.muxed_contract_admission().is_some(),
                admitted,
                "{version}"
            );
        }
    }

    /// The fact digest follows the documented layout, against a vector
    /// computed independently, and names the client.
    #[test]
    fn the_fact_digest_follows_the_layout() {
        let identity = EndpointIdentity::checked(
            Some(Caip2::Mainnet),
            29,
            "https://rpc.example.org".to_owned(),
            7,
        );
        assert_eq!(identity.client_id(), 7);
        assert_eq!(
            stellar_agent_core::hex::encode(&identity.fact_digest()),
            "9c9639a9968b49f4bf0d97c1c067370cdb4a445f2d654d6e2fb879f6a468c196"
        );
        let other_client = EndpointIdentity::checked(
            Some(Caip2::Mainnet),
            29,
            "https://rpc.example.org".to_owned(),
            8,
        );
        assert_ne!(other_client.fact_digest(), identity.fact_digest());
        let no_chain = EndpointIdentity::checked(None, 29, "https://rpc.example.org".to_owned(), 7);
        assert_ne!(no_chain.fact_digest(), identity.fact_digest());
    }

    fn with_warnings<T>(f: impl FnOnce() -> T) -> (T, Vec<BTreeMap<String, String>>) {
        let (warnings, _guard) = WarningCapture::capture(None);
        (f(), warnings.seen())
    }

    fn assert_refused(version: u32) {
        let (result, warnings) =
            with_warnings(|| check_protocol_version(Some(Caip2::Mainnet), version));
        match result {
            Err(NetworkError::UnsupportedProtocolVersion {
                protocol_version,
                supported_min,
                supported_max,
            }) => {
                assert_eq!(protocol_version, version);
                assert_eq!(supported_min, 29);
                assert_eq!(supported_max, 30);
            }
            other => panic!("mainnet at version {version} must refuse; got {other:?}"),
        }
        assert!(
            warnings.is_empty(),
            "a refusal is the outcome, not a warning: {warnings:?}"
        );
    }

    fn assert_one_warning(chain: Option<Caip2>, version: u32) {
        let (result, warnings) = with_warnings(|| check_protocol_version(chain, version));
        assert!(
            result.is_ok(),
            "{chain:?} at version {version} must pass; got {result:?}"
        );
        assert_eq!(
            warnings.len(),
            1,
            "{chain:?} at version {version} must warn once: {warnings:?}"
        );
        let warning = &warnings[0];
        assert_eq!(
            warning.get("protocol_version").map(String::as_str),
            Some(version.to_string().as_str())
        );
        assert_eq!(warning.get("supported_min").map(String::as_str), Some("29"));
        assert_eq!(warning.get("supported_max").map(String::as_str), Some("30"));
        assert!(
            warning
                .get("message")
                .is_some_and(|message| message.contains("the probe uses standard protections")),
            "{warning:?}"
        );
    }

    /// A mainnet endpoint at protocol 29 or 30 passes silently.
    #[test]
    fn mainnet_inside_the_range_passes_without_a_warning() {
        for version in [29, 30] {
            let (result, warnings) =
                with_warnings(|| check_protocol_version(Some(Caip2::Mainnet), version));
            assert!(result.is_ok(), "protocol {version}: {result:?}");
            assert!(warnings.is_empty(), "protocol {version}: {warnings:?}");
        }
    }

    #[test]
    fn mainnet_below_the_range_refuses() {
        assert_refused(28);
    }

    #[test]
    fn mainnet_above_the_range_refuses() {
        assert_refused(31);
    }

    #[test]
    fn testnet_outside_the_range_passes_with_one_warning() {
        assert_one_warning(Some(Caip2::Testnet), 31);
    }

    #[test]
    fn another_network_outside_the_range_passes_with_one_warning() {
        assert_one_warning(None, 31);
    }

    #[test]
    fn any_network_inside_the_range_passes_without_a_warning() {
        for chain in [Some(Caip2::Testnet), None] {
            for version in SUPPORTED_PROTOCOL_VERSIONS {
                let (result, warnings) = with_warnings(|| check_protocol_version(chain, version));
                assert!(result.is_ok(), "{chain:?} at {version}: {result:?}");
                assert!(warnings.is_empty(), "{chain:?} at {version}: {warnings:?}");
            }
        }
    }
}
