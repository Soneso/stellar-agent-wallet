//! Network identity shared by a command's transaction stages.

use stellar_agent_core::error::WalletError;
use stellar_agent_core::profile::{
    caip2::Caip2,
    schema::{Profile, ProviderRole},
};

use crate::client::StellarRpcClient;
use crate::redact_url_authority;
use crate::rpc_endpoint::{RpcCredentialBinding, rpc_client};

/// Test transport routes from an endpoint host to the URL its requests go to.
///
/// A route's host and an endpoint's host compare as
/// [`stellar_agent_core::profile::schema::same_provider_host`] compares them,
/// so the letter case of a host and one trailing dot do not distinguish a
/// route. A client built through a route keeps the endpoint URL as its
/// identity and carries no credential; an endpoint whose host has no route
/// builds the ordinary client.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct TestTransportRoutes(Vec<(String, String)>);

#[cfg(any(test, feature = "test-hooks"))]
impl TestTransportRoutes {
    /// Routes for `(host, transport URL)` pairs.
    pub(crate) fn new(routes: &[(&str, &str)]) -> Self {
        Self(
            routes
                .iter()
                .map(|(host, transport)| (format!("https://{host}/"), (*transport).to_owned()))
                .collect(),
        )
    }

    /// The transport URL of the route for the host of `endpoint`.
    pub(crate) fn transport_for(&self, endpoint: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(host_url, _)| {
                stellar_agent_core::profile::schema::same_provider_host(endpoint, host_url)
            })
            .map(|(_, transport)| transport.as_str())
    }

    /// The routed client for `endpoint`, or `None` when its host has no
    /// route.
    pub(crate) fn client(&self, endpoint: &str) -> Option<Result<StellarRpcClient, WalletError>> {
        self.transport_for(endpoint)
            .map(|transport| StellarRpcClient::with_test_transport(endpoint, transport))
    }
}

#[cfg(any(test, feature = "test-hooks"))]
impl std::fmt::Debug for TestTransportRoutes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(host_url, transport)| {
                (
                    redact_url_authority(host_url),
                    redact_url_authority(transport),
                )
            }))
            .finish()
    }
}

/// The network identity resolved once at command entry and passed to stages
/// that build, simulate, sign, or submit.
///
/// `stellar_agent_smart_account::signing::divergence::NetworkContext` is an
/// unrelated type that carries divergence fingerprints.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetworkContext {
    #[cfg(any(test, feature = "test-hooks"))]
    test_transport_routes: TestTransportRoutes,
    /// The resolved CAIP-2 chain identity.
    pub chain_id: Caip2,
    /// The primary RPC endpoint.
    pub rpc_url: String,
    /// The secondary RPC endpoint selected by the command.
    pub secondary_rpc_url: Option<String>,
    /// The keyring credential the profile configures for its primary
    /// endpoint, bound to the profile's `rpc_url`.
    primary_credential: Option<RpcCredentialBinding>,
}

impl NetworkContext {
    /// Copies the chain identity and both endpoints from the profile, and
    /// binds the credential its primary provider record names, if any.
    #[must_use]
    pub fn from_profile(profile: &Profile) -> Self {
        let mut context = Self::new(profile.chain_id, profile.rpc_url.clone())
            .with_secondary(profile.secondary_rpc_url.clone());
        context.primary_credential = RpcCredentialBinding::for_role(profile, ProviderRole::Primary);
        context
    }

    /// A context from its chain identity and primary endpoint; the secondary
    /// endpoint starts unset and no credential is bound.
    #[must_use]
    pub fn new(chain_id: Caip2, rpc_url: String) -> Self {
        Self {
            chain_id,
            rpc_url,
            secondary_rpc_url: None,
            primary_credential: None,
            #[cfg(any(test, feature = "test-hooks"))]
            test_transport_routes: TestTransportRoutes::default(),
        }
    }

    /// The test transport routes every client this context builds consults.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn test_transport_routes(&self) -> &TestTransportRoutes {
        &self.test_transport_routes
    }

    /// Builds the client for the primary endpoint, [`Self::rpc_url`].
    ///
    /// The client carries the profile's primary credential only while
    /// `rpc_url` still equals the profile's `rpc_url` byte for byte; a
    /// command that overrode the endpoint gets a client without one, and no
    /// keyring entry is opened.
    ///
    /// # Errors
    ///
    /// The errors of [`crate::profile_rpc_client`]: a keyring code such as
    /// `auth.keyring_not_found`, `network.rpc_credential_refused` for a
    /// stored value the wallet refuses or a credential the client cannot
    /// send, and `network.rpc_unreachable` when the transport refuses the
    /// URL.
    pub fn primary_client(&self) -> Result<StellarRpcClient, WalletError> {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(client) = self.test_transport_routes.client(&self.rpc_url) {
            return client;
        }
        rpc_client(&self.rpc_url, self.primary_credential.as_ref())
    }

    /// Builds the client for the oracle endpoint `profile` names, as the
    /// cross-check builds it: a host with a test transport route gets the
    /// routed client, and every other oracle the profile's credential-bound
    /// client. No request is sent.
    ///
    /// This client serves reads only. Authorized submission takes its oracle
    /// from [`CheckedWriteContext::oracle_client`], whose signed-host check it
    /// repeats against the grant before any oracle request.
    /// Outcome recovery checks primary and oracle evidence for authenticated classic attempts through the committed recovery driver.
    /// The legacy reconciliation pass sends no chain request on mainnet and keeps unexpired reservations pending.
    ///
    /// `Ok(None)` when the profile sets no `oracle_provider_url`.
    ///
    /// # Errors
    ///
    /// A credential refusal of the oracle's provider record, such as
    /// `auth.keyring_not_found`, and `network.witness_unavailable` when the
    /// client cannot be built from the URL.
    pub fn oracle_client(
        &self,
        profile: &Profile,
    ) -> Result<Option<StellarRpcClient>, WalletError> {
        crate::cross_check::OracleEndpoint::from_context(profile, self)
            .map(|oracle| oracle.map(crate::cross_check::OracleEndpoint::into_client))
    }

    /// Routes the requests of every client this context builds by endpoint
    /// host, as [`MainnetWriteContext::with_test_transport_routes`] does for
    /// a mainnet write context.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_transport_routes(self, routes: &[(&str, &str)]) -> Self {
        Self {
            test_transport_routes: TestTransportRoutes::new(routes),
            ..self
        }
    }

    /// Sets or clears the secondary endpoint selected by the command.
    #[must_use]
    pub fn with_secondary(mut self, secondary_rpc_url: Option<String>) -> Self {
        self.secondary_rpc_url = secondary_rpc_url;
        self
    }

    /// Returns the canonical passphrase derived from the chain identity.
    #[must_use]
    pub fn network_passphrase(&self) -> &'static str {
        self.chain_id.network_passphrase()
    }
}

impl std::fmt::Debug for NetworkContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkContext")
            .field("chain_id", &self.chain_id)
            .field("rpc_url", &redact_url_authority(&self.rpc_url))
            .field(
                "secondary_rpc_url",
                &self.secondary_rpc_url.as_deref().map(redact_url_authority),
            )
            .field("primary_credential", &self.primary_credential)
            .finish()
    }
}

/// Endpoint flags supplied at a checked-context boundary.
#[derive(Debug, Default, Clone, Copy)]
pub struct MainnetEndpointFlags {
    /// An explicit chain selection, which must match the requested actual chain.
    pub network: Option<Caip2>,
    /// Whether the primary URL was overridden.
    pub rpc_url: bool,
    /// Whether the secondary URL was overridden.
    pub secondary_rpc_url: bool,
}

mod sealed {
    pub trait Chain: Clone {}
}

/// A sealed actual chain supported by a checked profile snapshot.
pub trait CheckedChain: sealed::Chain {
    /// The actual chain this marker identifies.
    const CHAIN: Caip2;
}

/// Stellar Testnet, available in both feature states.
#[derive(Clone)]
pub struct Testnet {
    _private: (),
}

/// Stellar Mainnet, whose value can only be minted by checked construction.
#[cfg(feature = "mainnet-write")]
#[derive(Clone)]
pub struct Mainnet {
    _private: (),
}

/// Stellar Mainnet has no values without mainnet write support.
///
/// `mainnet_marker_cannot_be_constructed_feature_off`:
/// ```compile_fail
/// use stellar_agent_network::Mainnet;
/// let marker = Mainnet {};
/// ```
/// The exhaustive match proves that the public marker has no values:
/// ```
/// use stellar_agent_network::Mainnet;
/// fn impossible(value: Mainnet) -> ! { match value {} }
/// ```
/// Mainnet test helpers remain absent in this build:
/// ```compile_fail,E0432
/// use stellar_agent_network::mainnet::test_support;
/// ```
/// ```compile_fail,E0599
/// use stellar_agent_network::mainnet::authorization::MainnetTxSignAuthorization;
/// let _ = MainnetTxSignAuthorization::for_crate_tests;
/// ```
#[cfg(not(feature = "mainnet-write"))]
#[derive(Clone)]
pub enum Mainnet {}

impl sealed::Chain for Testnet {}
impl sealed::Chain for Mainnet {}
impl CheckedChain for Testnet {
    const CHAIN: Caip2 = Caip2::Testnet;
}
impl CheckedChain for Mainnet {
    const CHAIN: Caip2 = Caip2::Mainnet;
}

/// An explicitly selected, nondefault, overlay-free protected profile snapshot.
///
/// Construction checks the actual chain, stored protection, endpoints,
/// canonical passphrase and credential metadata against the supplied profile.
/// It performs configuration reads only. Callers must acquire current endpoint
/// evidence through the protected probe before data requests.
/// Policy, enablement freshness, signer authority and runtime write admission
/// remain the caller's obligations. Protected-testnet public writes stay latched.
///
/// `checked_context_fields_private`:
/// ```compile_fail
/// use stellar_agent_network::{CheckedWriteContext, Testnet};
/// fn overwrite(context: &mut CheckedWriteContext<Testnet>) { context.profile_name.clear(); }
/// ```
/// `checked_chain_is_sealed`:
/// ```compile_fail
/// use stellar_agent_network::CheckedChain;
/// use stellar_agent_core::profile::caip2::Caip2;
/// struct Other;
/// impl CheckedChain for Other { const CHAIN: Caip2 = Caip2::Testnet; }
/// ```
/// `checked_context_no_default_or_deserialize` (default):
/// ```compile_fail
/// use stellar_agent_network::{CheckedWriteContext, Testnet};
/// let context: CheckedWriteContext<Testnet> = Default::default();
/// ```
/// `checked_context_no_default_or_deserialize` (deserialization):
/// ```compile_fail
/// use stellar_agent_network::{CheckedWriteContext, Testnet};
/// let context = serde_json::from_str::<CheckedWriteContext<Testnet>>("{}");
/// ```
/// `checked_context_no_unchecked_new`:
/// ```compile_fail
/// use stellar_agent_network::{CheckedWriteContext, Testnet};
/// let context = CheckedWriteContext::<Testnet>::new();
/// ```
/// `checked_context_no_from_profile`:
/// ```compile_fail
/// use stellar_agent_network::{CheckedWriteContext, Testnet};
/// use stellar_agent_core::profile::schema::Profile;
/// fn convert(p: Profile) -> CheckedWriteContext<Testnet> { p.into() }
/// ```
/// `checked_context_no_from_network_context`:
/// ```compile_fail
/// use stellar_agent_network::{CheckedWriteContext, NetworkContext, Testnet};
/// fn convert(p: NetworkContext) -> CheckedWriteContext<Testnet> { p.into() }
/// ```
/// `checked_testnet_cannot_be_mainnet`:
/// ```compile_fail
/// use stellar_agent_network::{CheckedWriteContext, MainnetWriteContext, Testnet};
/// fn convert(p: CheckedWriteContext<Testnet>) -> MainnetWriteContext { p.into() }
/// ```
/// Both specializations are public types:
/// ```
/// use stellar_agent_network::{CheckedWriteContext, MainnetWriteContext, Testnet};
/// fn inspect(test: &CheckedWriteContext<Testnet>, main: &MainnetWriteContext) {
///     assert_ne!(test.chain(), main.chain());
/// }
/// ```
pub struct CheckedWriteContext<C: CheckedChain> {
    _chain: C,
    profile_name: String,
    snapshot: Profile,
    authority: String,
    primary_credential: Option<RpcCredentialBinding>,
    #[cfg(any(test, feature = "test-hooks"))]
    test_transport_routes: TestTransportRoutes,
}

/// Source-compatible specialization for a checked mainnet snapshot.
pub type MainnetWriteContext = CheckedWriteContext<Mainnet>;

impl NetworkContext {
    /// Loads the stored mainnet profile after validating its explicit selection.
    ///
    /// # Errors
    /// Returns `network.mainnet_write_forbidden` for a refused selection or
    /// disabled feature, `validation.profile_not_found` for a missing profile,
    /// and sanitized `validation.config_invalid` for other loader failures.
    pub fn mainnet_write(
        merged: &Profile,
        resolved: &stellar_agent_core::profile::name::ResolvedProfileName,
        profiles_dir: &std::path::Path,
        flags: MainnetEndpointFlags,
    ) -> Result<MainnetWriteContext, WalletError> {
        MainnetWriteContext::checked(merged, resolved, profiles_dir, flags)
    }

    /// Loads an explicitly selected, nondefault protected Stellar Testnet profile.
    /// Endpoint override flags refuse, including overrides equal to stored URLs.
    /// The returned snapshot grants no runtime write admission.
    ///
    /// # Errors
    /// Mainnet claims return `network.mainnet_write_forbidden`. Missing profiles
    /// return `validation.profile_not_found`; other invalid selections, profiles,
    /// snapshot disagreements and standard protections return `validation.config_invalid`.
    pub fn testnet_write(
        merged: &Profile,
        resolved: &stellar_agent_core::profile::name::ResolvedProfileName,
        profiles_dir: &std::path::Path,
        flags: MainnetEndpointFlags,
    ) -> Result<CheckedWriteContext<Testnet>, WalletError> {
        CheckedWriteContext::from_selected(
            Testnet { _private: () },
            merged,
            resolved,
            profiles_dir,
            flags,
        )
        .map_err(|error| match error {
            crate::mainnet::refusal::AuthorizedPathError::Refused(precondition) => {
                stellar_agent_core::error::ValidationError::ConfigInvalid {
                    component: "profile",
                    reason: precondition.label().to_owned(),
                }
                .into()
            }
            crate::mainnet::refusal::AuthorizedPathError::Wallet(error) => error,
        })
    }
}

impl MainnetWriteContext {
    fn checked(
        merged: &Profile,
        resolved: &stellar_agent_core::profile::name::ResolvedProfileName,
        profiles_dir: &std::path::Path,
        flags: MainnetEndpointFlags,
    ) -> Result<Self, WalletError> {
        #[cfg(feature = "mainnet-write")]
        {
            MainnetWriteContext::build(merged, resolved, profiles_dir, flags).map_err(|error| {
                match error {
                    crate::mainnet::refusal::AuthorizedPathError::Refused(precondition) => {
                        tracing::warn!(
                            path = "mainnet_write_context",
                            precondition = precondition.label(),
                            "mainnet write context refused"
                        );
                        stellar_agent_core::error::NetworkError::MainnetWriteForbidden.into()
                    }
                    crate::mainnet::refusal::AuthorizedPathError::Wallet(error) => error,
                }
            })
        }
        #[cfg(not(feature = "mainnet-write"))]
        {
            let _ = (merged, resolved, profiles_dir, flags);
            Err(stellar_agent_core::error::NetworkError::MainnetWriteForbidden.into())
        }
    }
    #[cfg(feature = "mainnet-write")]
    fn build(
        merged: &Profile,
        resolved: &stellar_agent_core::profile::name::ResolvedProfileName,
        profiles_dir: &std::path::Path,
        flags: MainnetEndpointFlags,
    ) -> Result<Self, crate::mainnet::refusal::AuthorizedPathError> {
        Self::from_selected(
            Mainnet { _private: () },
            merged,
            resolved,
            profiles_dir,
            flags,
        )
    }
}

impl<C: CheckedChain> CheckedWriteContext<C> {
    /// Retains the checked chain evidence for an owned authorization header.
    pub(crate) fn chain_marker(&self) -> C {
        self._chain.clone()
    }

    fn from_selected(
        chain: C,
        merged: &Profile,
        resolved: &stellar_agent_core::profile::name::ResolvedProfileName,
        profiles_dir: &std::path::Path,
        flags: MainnetEndpointFlags,
    ) -> Result<Self, crate::mainnet::refusal::AuthorizedPathError> {
        use crate::mainnet::refusal::{MainnetPrecondition as P, require};
        use stellar_agent_core::error::ValidationError;
        use stellar_agent_core::profile::{
            loader::{ProfileLoadError, load_from_dir_without_overlays},
            name::{ProfileNameSource, profile_name_mismatch_refusal},
        };
        require(
            resolved.source == ProfileNameSource::Flag,
            P::NameSourceNotFlag,
        )?;
        require(resolved.name != "default", P::DefaultProfile)?;
        require(
            !flags.rpc_url
                && !flags.secondary_rpc_url
                && (!C::CHAIN.is_mainnet() || flags.network.is_none_or(Caip2::is_mainnet)),
            P::EndpointFlagRefused,
        )?;
        if !C::CHAIN.is_mainnet()
            && (flags.network.is_some_and(Caip2::is_mainnet) || merged.chain_id.is_mainnet())
        {
            return Err(WalletError::from(
                stellar_agent_core::error::NetworkError::MainnetWriteForbidden,
            )
            .into());
        }
        let snapshot = load_from_dir_without_overlays(&resolved.name, profiles_dir, None).map_err(
            |error| match error {
                error @ ProfileLoadError::DeletionPending { .. } => {
                    WalletError::Validation(error.to_validation_error())
                }
                ProfileLoadError::NotFound => {
                    WalletError::Validation(ValidationError::ProfileNotFound)
                }
                other => WalletError::Validation(ValidationError::ConfigInvalid {
                    component: "profile",
                    reason: stellar_agent_core::observability::redact_path_in_message(&format!(
                        "the stored profile cannot be read: {other}"
                    )),
                }),
            },
        )?;
        if !C::CHAIN.is_mainnet() && snapshot.chain_id.is_mainnet() {
            return Err(WalletError::from(
                stellar_agent_core::error::NetworkError::MainnetWriteForbidden,
            )
            .into());
        }
        require(snapshot.chain_id == C::CHAIN, P::ChainNotMainnet)?;
        require(
            profile_name_mismatch_refusal(&snapshot, &resolved.name).is_none(),
            P::DerivedNameMismatch,
        )?;
        require(
            merged.chain_id == snapshot.chain_id
                && merged.stored_protections() == snapshot.stored_protections()
                && merged.rpc_url == snapshot.rpc_url
                && merged.secondary_rpc_url == snapshot.secondary_rpc_url
                && merged.oracle_provider_url == snapshot.oracle_provider_url
                && merged.network_passphrase == merged.chain_id.network_passphrase()
                && [
                    ProviderRole::Primary,
                    ProviderRole::Secondary,
                    ProviderRole::Oracle,
                ]
                .into_iter()
                .all(|role| {
                    RpcCredentialBinding::for_role(merged, role)
                        == RpcCredentialBinding::for_role(&snapshot, role)
                }),
            P::DiskViewMismatch,
        )?;
        if !snapshot.protection_requirements().is_protected() {
            return Err(WalletError::from(ValidationError::ConfigInvalid {
                component: "profile",
                reason: "checked testnet context requires mainnet protections".to_owned(),
            })
            .into());
        }
        Ok(Self {
            _chain: chain,
            profile_name: resolved.name.clone(),
            authority: redact_url_authority(&snapshot.rpc_url),
            primary_credential: RpcCredentialBinding::for_role(&snapshot, ProviderRole::Primary),
            snapshot,
            #[cfg(any(test, feature = "test-hooks"))]
            test_transport_routes: TestTransportRoutes::default(),
        })
    }

    /// The explicitly selected profile name.
    #[must_use]
    pub fn profile_name(&self) -> &str {
        &self.profile_name
    }

    /// The validated chain identity.
    #[must_use]
    pub fn chain(&self) -> Caip2 {
        self.snapshot.chain_id
    }

    /// The stored endpoint authority, with credentials and paths removed.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// The canonical network passphrase.
    #[must_use]
    pub fn network_passphrase(&self) -> &'static str {
        self.chain().network_passphrase()
    }

    /// The validated stored profile, without environment overlays.
    #[must_use]
    pub fn profile(&self) -> &Profile {
        &self.snapshot
    }

    pub(crate) fn signer_coordinate(
        &self,
    ) -> &stellar_agent_core::profile::schema::KeyringEntryRef {
        &self.profile().mcp_signer_default
    }

    /// Builds a fresh primary client with the stored credential binding.
    ///
    /// # Errors
    /// Returns the RPC client or keyring error when construction fails.
    pub fn primary_client(&self) -> Result<StellarRpcClient, WalletError> {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(client) = self.test_transport_routes.client(&self.snapshot.rpc_url) {
            return client;
        }
        rpc_client(&self.snapshot.rpc_url, self.primary_credential.as_ref())
    }

    /// Builds a write-evidence client for the stored profile's oracle endpoint.
    /// No request is sent.
    ///
    /// The authorized submit path, on Mainnet and protected Testnet, consults
    /// this oracle about a `FAILED` confirmation of the primary endpoint. It
    /// checks the client again against the grant's signed oracle host and the
    /// profile's provider rules before any oracle request. The reservation
    /// stands whatever the oracle answers. Public protected-Testnet writes
    /// stay latched.
    ///
    /// The stored oracle URL must name the owner-signed oracle host of
    /// `enablement`, normalized as the enablement normalizes it. The enablement
    /// must name this selected profile, so the result is a client whenever it is `Ok`.
    /// Protected provider preflight runs after that binding check and before
    /// credential reads or client construction.
    ///
    /// # Errors
    ///
    /// `network.mainnet_authorization_refused`, logged with the precondition
    /// `witness_oracle_unbound`, when the stored oracle URL is absent or names
    /// another host or profile; otherwise write-evidence provider, URL, and
    /// credential errors are preserved.
    pub fn oracle_client(
        &self,
        enablement: &stellar_agent_core::mainnet::enablement::EnablementRecord,
    ) -> Result<Option<StellarRpcClient>, WalletError> {
        use crate::mainnet::refusal::{MainnetAuthorizationError, MainnetPrecondition as P};
        let signed = enablement.profile() == self.profile_name()
            && self
                .snapshot
                .oracle_provider_url
                .as_ref()
                .and_then(|url| {
                    stellar_agent_core::mainnet::enablement::normalize_endpoint_host(url.as_str())
                        .ok()
                })
                .is_some_and(|host| host == enablement.oracle_host());
        if !signed {
            tracing::warn!(
                path = "mainnet_oracle_client",
                precondition = P::WitnessOracleUnbound.label(),
                "mainnet authorization refused"
            );
            return Err(MainnetAuthorizationError::Refused(P::WitnessOracleUnbound).into());
        }
        crate::cross_check::OracleEndpoint::from_context_for_write(
            &self.snapshot,
            &self.network_context(),
        )
        .map(|endpoint| endpoint.map(crate::cross_check::OracleEndpoint::into_client))
    }

    /// The network identity of the stored profile for stages that take a
    /// [`NetworkContext`], such as the bound witness producers.
    ///
    /// The chain, both endpoints and the primary credential binding are the
    /// snapshot's. Clients retain those credential destinations and test routes;
    /// write-evidence consumers apply their own binding and provider checks.
    #[must_use]
    pub fn network_context(&self) -> NetworkContext {
        let network = NetworkContext::from_profile(&self.snapshot);
        #[cfg(any(test, feature = "test-hooks"))]
        let network = NetworkContext {
            test_transport_routes: self.test_transport_routes.clone(),
            ..network
        };
        network
    }

    /// Routes the requests of every client this context builds by endpoint
    /// host, `routes` pairing a host with the transport URL its requests go
    /// to, while each client keeps the profile's endpoint URL as its
    /// identity and carries no credential. A host without a route builds the ordinary client.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_transport_routes(self, routes: &[(&str, &str)]) -> Self {
        Self {
            test_transport_routes: TestTransportRoutes::new(routes),
            ..self
        }
    }
}

impl<C: CheckedChain> std::fmt::Debug for CheckedWriteContext<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("CheckedWriteContext");
        debug
            .field("profile_name", &self.profile_name)
            .field("chain", &self.chain())
            .field("authority", &self.authority);
        #[cfg(any(test, feature = "test-hooks"))]
        debug.field("test_transport_routes", &self.test_transport_routes);
        debug.finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        reason = "test-only; unwraps are acceptable in unit tests"
    )]

    use super::*;
    use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};

    fn profile(chain: Caip2) -> Profile {
        let primary = "https://primary.example";
        let builder = if chain.is_mainnet() {
            Profile::builder_mainnet_named("context", primary, "s", "a", "n", "a")
        } else {
            Profile::builder_testnet_named("context", "s", "a", "n", "a").rpc_url(primary)
        };
        let mut profile = builder.build();
        profile.secondary_rpc_url = Some("https://profile-secondary.example".to_owned());
        profile
    }

    #[test]
    #[serial_test::serial]
    fn from_profile_copies_identity_and_secondary() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            let mut profile = profile(chain);
            let context = NetworkContext::from_profile(&profile);
            assert_eq!(context.chain_id, chain);
            assert_eq!(context.rpc_url, profile.rpc_url);
            assert_eq!(context.secondary_rpc_url, profile.secondary_rpc_url);
            profile.secondary_rpc_url = None;
            assert_eq!(
                NetworkContext::from_profile(&profile).secondary_rpc_url,
                None
            );
        }
    }

    /// The primary credential of the profile binds to its `rpc_url`; a
    /// context from `new` and a profile without a record bind none.
    #[test]
    #[serial_test::serial]
    fn from_profile_binds_the_primary_credential() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::schema::{
            KeyringEntryRef, PrimaryProviderRecord, RpcCredentialPlacement,
        };
        let entry = KeyringEntryRef::new("stellar-agent-rpc-context", "primary");
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            let mut profile = profile(chain);
            assert_eq!(
                NetworkContext::from_profile(&profile).primary_credential,
                None
            );
            profile.providers = Some(stellar_agent_core::profile::schema::Providers::default());
            profile.providers.as_mut().unwrap().primary = Some(
                PrimaryProviderRecord::new("Primary", "primary.example")
                    .with_credential(entry.clone(), RpcCredentialPlacement::Path {}),
            );
            let context = NetworkContext::from_profile(&profile);
            let binding = context.primary_credential.as_ref().unwrap();
            assert_eq!(binding.url, profile.rpc_url);
            assert_eq!(binding.entry, entry);
            assert_eq!(binding.placement, RpcCredentialPlacement::Path {});
            assert!(format!("{context:?}").contains("stellar-agent-rpc-context"));
        }
        assert_eq!(
            NetworkContext::new(Caip2::Testnet, "https://primary.example".to_owned())
                .primary_credential,
            None
        );
    }

    #[test]
    fn new_copies_identity_without_secondary() {
        let context = NetworkContext::new(Caip2::Mainnet, "https://flags.example".to_owned());
        assert_eq!(context.chain_id, Caip2::Mainnet);
        assert_eq!(context.rpc_url, "https://flags.example");
        assert_eq!(context.secondary_rpc_url, None);
    }

    #[test]
    #[serial_test::serial]
    fn with_secondary_sets_and_clears_command_endpoint() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let context = NetworkContext::from_profile(&profile(Caip2::Testnet))
            .with_secondary(Some("https://command-secondary.example".to_owned()));
        assert_eq!(
            context.secondary_rpc_url.as_deref(),
            Some("https://command-secondary.example")
        );
        assert_eq!(context.with_secondary(None).secondary_rpc_url, None);
    }

    #[test]
    #[serial_test::serial]
    fn passphrase_is_canonical_for_chain() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (label, chain, corrupt_passphrase, expected) in [
            ("testnet", Caip2::Testnet, None, TESTNET_PASSPHRASE),
            (
                "mainnet_corrupt_stored",
                Caip2::Mainnet,
                Some("not the passphrase"),
                MAINNET_PASSPHRASE,
            ),
        ] {
            let mut p = profile(chain);
            if let Some(corrupt) = corrupt_passphrase {
                p.network_passphrase = corrupt.to_owned();
            }
            assert_eq!(
                NetworkContext::from_profile(&p).network_passphrase(),
                expected,
                "canonical passphrase mismatch for cell {label}"
            );
        }
    }

    #[test]
    fn debug_redacts_both_urls() {
        let context = NetworkContext::new(Caip2::Testnet,
            "https://PRIMARY-USER:PRIMARY-PASS@primary.example/PRIMARY-PATH?key=PRIMARY-QUERY".to_owned())
            .with_secondary(Some("https://SECONDARY-USER:SECONDARY-PASS@secondary.example/SECONDARY-PATH?key=SECONDARY-QUERY".to_owned()));
        let debug = format!("{context:?}");
        for sentinel in [
            "PRIMARY-USER",
            "PRIMARY-PASS",
            "PRIMARY-PATH",
            "PRIMARY-QUERY",
            "SECONDARY-USER",
            "SECONDARY-PASS",
            "SECONDARY-PATH",
            "SECONDARY-QUERY",
        ] {
            assert!(
                !debug.contains(sentinel),
                "Debug leaked {sentinel}: {debug}"
            );
        }
        assert!(debug.contains("https://primary.example"));
        assert!(debug.contains("https://secondary.example"));
    }
    fn with_checked_testnet(test: impl FnOnce(Profile, &std::path::Path)) {
        use stellar_agent_core::profile::{protections::ProtectionSetting, schema::*};
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let mut profile = Profile::builder_testnet_named("context", "s", "a", "n", "a")
            .protections(ProtectionSetting::MainnetEquivalent)
            .rpc_url("https://primary.example/path-sentinel?query-sentinel")
            .primary_provider(PrimaryProviderRecord::new("Primary", "primary.example"))
            .secondary_provider(ProviderRecord::new("Secondary", "secondary.example", true))
            .oracle_provider(ProviderRecord::new("Oracle", "oracle.example", true))
            .oracle_provider_url(url::Url::parse("https://oracle.example/path-sentinel").unwrap())
            .build();
        profile.secondary_rpc_url = Some("https://secondary.example/path-sentinel".into());
        profile.audit_log_path = dir.path().join("audit.jsonl");
        stellar_agent_core::profile::loader::save_to_dir("context", &profile, dir.path()).unwrap();
        let profile = stellar_agent_core::profile::loader::load_from_dir_without_overlays(
            "context",
            dir.path(),
            None,
        )
        .unwrap();
        test(profile, dir.path());
    }

    fn checked_testnet(
        profile: &Profile,
        dir: &std::path::Path,
    ) -> Result<CheckedWriteContext<Testnet>, WalletError> {
        NetworkContext::testnet_write(
            profile,
            &stellar_agent_core::profile::name::ResolvedProfileName::from_flag("context"),
            dir,
            MainnetEndpointFlags::default(),
        )
    }

    fn config_reason(error: WalletError, expected: &str) {
        assert_eq!(error.code(), "validation.config_invalid");
        match error {
            WalletError::Validation(
                stellar_agent_core::error::ValidationError::ConfigInvalid { component, reason },
            ) => {
                assert_eq!(component, "profile");
                assert_eq!(reason, expected);
            }
            other => unreachable!("wrong error: {other:?}"),
        }
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_testnet_uses_shared_accessors() {
        with_checked_testnet(|profile, dir| {
            let context = checked_testnet(&profile, dir).unwrap();
            assert_eq!(context.profile_name(), "context");
            assert_eq!(context.chain(), Caip2::Testnet);
            assert_eq!(context.authority(), "https://primary.example");
            assert_eq!(context.network_passphrase(), TESTNET_PASSPHRASE);
            assert!(context.profile().protection_requirements().is_protected());
            assert_eq!(
                context.profile().stored_protections(),
                profile.stored_protections()
            );
            assert_eq!(context.signer_coordinate(), &profile.mcp_signer_default);
            assert_eq!(
                context.network_context(),
                NetworkContext::from_profile(&profile)
            );
            let debug = format!("{context:?}");
            assert!(debug.starts_with("CheckedWriteContext"));
            assert!(debug.contains("Testnet"));
            assert!(debug.contains("context"));
            assert!(debug.contains("https://primary.example"));
            assert!(!debug.contains("sentinel"));
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_selection_matrix() {
        use stellar_agent_core::profile::name::{ProfileNameSource, ResolvedProfileName};
        with_checked_testnet(|profile, dir| {
            let mut selected = ResolvedProfileName::from_flag("context");
            let absent = dir.join("absent");
            let bad_flags = MainnetEndpointFlags {
                network: Some(Caip2::Mainnet),
                rpc_url: true,
                secondary_rpc_url: true,
            };
            for name in ["context", "default"] {
                selected.name = name.into();
                for source in [ProfileNameSource::Env, ProfileNameSource::Default] {
                    selected.source = source;
                    config_reason(
                        NetworkContext::testnet_write(&profile, &selected, &absent, bad_flags)
                            .unwrap_err(),
                        "name_source_not_flag",
                    );
                }
            }
            selected = ResolvedProfileName::from_flag("default");
            config_reason(
                NetworkContext::testnet_write(&profile, &selected, &absent, bad_flags).unwrap_err(),
                "default_profile",
            );
            selected = ResolvedProfileName::from_flag("context");
            for flags in [
                bad_flags,
                MainnetEndpointFlags {
                    secondary_rpc_url: true,
                    ..Default::default()
                },
                MainnetEndpointFlags {
                    rpc_url: true,
                    ..Default::default()
                },
            ] {
                config_reason(
                    NetworkContext::testnet_write(&profile, &selected, &absent, flags).unwrap_err(),
                    "endpoint_flag_refused",
                );
            }
            for network in [None, Some(Caip2::Testnet)] {
                assert!(
                    NetworkContext::testnet_write(
                        &profile,
                        &selected,
                        dir,
                        MainnetEndpointFlags {
                            network,
                            ..Default::default()
                        }
                    )
                    .is_ok()
                );
            }
            assert_eq!(
                checked_testnet(&profile, &absent).unwrap_err().code(),
                "validation.profile_not_found"
            );
            let mut wrong_name = profile.clone();
            wrong_name.policy_owner_key_id =
                stellar_agent_core::profile::schema::KeyringEntryRef::default_owner_key("other");
            stellar_agent_core::profile::loader::save_to_dir("context", &wrong_name, dir).unwrap();
            config_reason(
                checked_testnet(&profile, dir).unwrap_err(),
                "derived_name_mismatch",
            );
            std::fs::write(dir.join("context.toml"), "not valid TOML").unwrap();
            assert_eq!(
                checked_testnet(&profile, dir).unwrap_err().code(),
                "validation.config_invalid"
            );
            let WalletError::Validation(
                stellar_agent_core::error::ValidationError::ConfigInvalid { component, reason },
            ) = checked_testnet(&profile, dir).unwrap_err()
            else {
                unreachable!("loader errors retain their validation category")
            };
            assert_eq!(component, "profile");
            assert!(reason.starts_with("the stored profile cannot be read: "));
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_testnet_refuses_non_testnet_identity() {
        with_checked_testnet(|profile, dir| {
            let absent = dir.join("absent");
            let selected =
                stellar_agent_core::profile::name::ResolvedProfileName::from_flag("context");
            assert_eq!(
                NetworkContext::testnet_write(
                    &profile,
                    &selected,
                    &absent,
                    MainnetEndpointFlags {
                        network: Some(Caip2::Mainnet),
                        ..Default::default()
                    }
                )
                .unwrap_err()
                .code(),
                "network.mainnet_write_forbidden"
            );
            let mut main = profile.clone();
            main.chain_id = Caip2::Mainnet;
            assert_eq!(
                checked_testnet(&main, &absent).unwrap_err().code(),
                "network.mainnet_write_forbidden"
            );
            let mut main = Profile::builder_mainnet_named(
                "context",
                "https://primary.example",
                "s",
                "a",
                "n",
                "a",
            )
            .build();
            main.policy_owner_key_id =
                stellar_agent_core::profile::schema::KeyringEntryRef::default_owner_key("other");
            stellar_agent_core::profile::loader::save_to_dir("context", &main, dir).unwrap();
            assert_eq!(
                checked_testnet(&profile, dir).unwrap_err().code(),
                "network.mainnet_write_forbidden"
            );
            for chain in ["stellar:futurenet", "custom"] {
                assert!(chain.parse::<Caip2>().is_err());
            }
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_rejects_snapshot_drift() {
        with_checked_testnet(|profile, dir| {
            for field in [
                "primary",
                "secondary",
                "secondary-absent",
                "oracle",
                "oracle-absent",
                "passphrase",
            ] {
                let mut merged = profile.clone();
                match field {
                    "primary" => merged.rpc_url.push_str("changed"),
                    "secondary" => merged
                        .secondary_rpc_url
                        .as_mut()
                        .unwrap()
                        .push_str("changed"),
                    "secondary-absent" => merged.secondary_rpc_url = None,
                    "oracle" => merged
                        .oracle_provider_url
                        .as_mut()
                        .unwrap()
                        .set_path("changed"),
                    "oracle-absent" => merged.oracle_provider_url = None,
                    _ => merged.network_passphrase = MAINNET_PASSPHRASE.into(),
                }
                config_reason(
                    checked_testnet(&merged, dir).unwrap_err(),
                    "disk_view_mismatch",
                );
            }
            let mut no_optional = profile.clone();
            no_optional.secondary_rpc_url = None;
            no_optional.oracle_provider_url = None;
            no_optional.providers.as_mut().unwrap().secondary = None;
            no_optional.providers.as_mut().unwrap().oracle = None;
            stellar_agent_core::profile::loader::save_to_dir("context", &no_optional, dir).unwrap();
            assert!(checked_testnet(&no_optional, dir).is_ok());
            for oracle in [false, true] {
                let mut merged = no_optional.clone();
                if oracle {
                    merged.oracle_provider_url = profile.oracle_provider_url.clone();
                } else {
                    merged.secondary_rpc_url = profile.secondary_rpc_url.clone();
                }
                config_reason(
                    checked_testnet(&merged, dir).unwrap_err(),
                    "disk_view_mismatch",
                );
            }
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_standard_testnet_eligibility() {
        use stellar_agent_core::profile::{
            loader::{load_from_dir_without_overlays, save_to_dir},
            protections::ProtectionSetting,
        };
        with_checked_testnet(|protected, dir| {
            assert!(checked_testnet(&protected, dir).is_ok());
            for setting in [None, Some(ProtectionSetting::Standard)] {
                let standard = Profile::builder_testnet_named("context", "s", "a", "n", "a")
                    .protections(setting)
                    .build();
                save_to_dir("context", &standard, dir).unwrap();
                let standard = load_from_dir_without_overlays("context", dir, None).unwrap();
                config_reason(
                    checked_testnet(&standard, dir).unwrap_err(),
                    "checked testnet context requires mainnet protections",
                );
                config_reason(
                    checked_testnet(&protected, dir).unwrap_err(),
                    "disk_view_mismatch",
                );
            }
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_retains_full_stored_snapshot() {
        with_checked_testnet(|profile, dir| {
            let mut merged = profile.clone();
            merged.submit_timeout_seconds = Some(999);
            assert_ne!(
                merged.submit_timeout_seconds,
                profile.submit_timeout_seconds
            );
            let context = checked_testnet(&merged, dir).unwrap();
            assert_eq!(
                context.profile().submit_timeout_seconds,
                profile.submit_timeout_seconds
            );
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_projection_is_independent() {
        with_checked_testnet(|profile, dir| {
            let context = checked_testnet(&profile, dir).unwrap();
            let original = context.network_context();
            let mut projected = context.network_context();
            projected.chain_id = Caip2::Mainnet;
            projected.rpc_url = "https://elsewhere.invalid".into();
            projected.secondary_rpc_url = None;
            assert_ne!(projected, original);
            assert_eq!(context.network_context(), original);
            assert_eq!(context.chain(), Caip2::Testnet);
            assert_eq!(context.network_passphrase(), TESTNET_PASSPHRASE);
            assert_eq!(context.profile().rpc_url, profile.rpc_url);
            assert_eq!(
                context.profile().secondary_rpc_url,
                profile.secondary_rpc_url
            );
            assert_eq!(context.profile_name(), "context");
            assert_eq!(context.authority(), "https://primary.example");
            assert_eq!(context.signer_coordinate(), &profile.mcp_signer_default);
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_snapshot_does_not_admit_writes() {
        with_checked_testnet(|profile, dir| {
            let context = checked_testnet(&profile, dir).unwrap();
            assert_eq!(
                stellar_agent_core::profile::protections::runtime_write_latch(
                    context.profile_name(),
                    context.profile().protection_requirements()
                )
                .unwrap_err()
                .code(),
                "profile.protected_writes_unavailable"
            );
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_second_load_detects_disk_change() {
        with_checked_testnet(|profile, dir| {
            let original = checked_testnet(&profile, dir).unwrap();
            let mut changed = profile.clone();
            changed
                .secondary_rpc_url
                .as_mut()
                .unwrap()
                .push_str("changed");
            stellar_agent_core::profile::loader::save_to_dir("context", &changed, dir).unwrap();
            config_reason(
                checked_testnet(&profile, dir).unwrap_err(),
                "disk_view_mismatch",
            );
            assert_eq!(
                original.profile().secondary_rpc_url,
                profile.secondary_rpc_url
            );
            std::fs::rename(dir.join("context.toml"), dir.join("old.toml")).unwrap();
            assert_eq!(
                checked_testnet(&profile, dir).unwrap_err().code(),
                "validation.profile_not_found"
            );
            std::fs::write(dir.join("context.toml"), "malformed").unwrap();
            assert_eq!(
                checked_testnet(&profile, dir).unwrap_err().code(),
                "validation.config_invalid"
            );
            assert_eq!(original.profile().rpc_url, profile.rpc_url);
        });
    }

    fn credential_entry(
        role: ProviderRole,
    ) -> stellar_agent_core::profile::schema::KeyringEntryRef {
        stellar_agent_core::profile::schema::KeyringEntryRef::new(
            "checked-context-rpc",
            role.as_str(),
        )
    }

    fn set_credential(profile: &mut Profile, role: ProviderRole, variant: usize) {
        use stellar_agent_core::profile::schema::{KeyringEntryRef, RpcCredentialPlacement};
        let providers = profile.providers.as_mut().unwrap();
        let (entry, placement) = match role {
            ProviderRole::Primary => {
                let record = providers.primary.as_mut().unwrap();
                (&mut record.credential, &mut record.placement)
            }
            ProviderRole::Secondary => {
                let record = providers.secondary.as_mut().unwrap();
                (&mut record.credential, &mut record.placement)
            }
            ProviderRole::Oracle => {
                let record = providers.oracle.as_mut().unwrap();
                (&mut record.credential, &mut record.placement)
            }
            _ => unreachable!(),
        };
        *entry = match variant {
            0 => None,
            2 => Some(KeyringEntryRef::new("checked-context-rpc", "changed")),
            _ => Some(credential_entry(role)),
        };
        *placement = match variant {
            0 => None,
            3 => Some(RpcCredentialPlacement::Query {
                name: "token".into(),
            }),
            _ => Some(RpcCredentialPlacement::Header {
                name: format!("X-{}-Token", role.as_str()),
            }),
        };
    }

    fn credential_reads() -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use stellar_agent_test_support::keyring_mock::{self, ReadHook};
        let count = Arc::new(AtomicUsize::new(0));
        let hooks = [
            ProviderRole::Primary,
            ProviderRole::Secondary,
            ProviderRole::Oracle,
        ]
        .into_iter()
        .map(|role| {
            let entry = credential_entry(role);
            let count = Arc::clone(&count);
            ReadHook::new(
                &entry.service,
                &entry.account,
                Arc::new(move || {
                    count.fetch_add(1, Ordering::SeqCst);
                }),
            )
        })
        .collect();
        keyring_mock::install_with_read_hooks(hooks).unwrap();
        count
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_rejects_credential_binding_drift() {
        with_checked_testnet(|mut profile, dir| {
            let reads = credential_reads();
            for role in [
                ProviderRole::Primary,
                ProviderRole::Secondary,
                ProviderRole::Oracle,
            ] {
                set_credential(&mut profile, role, 1);
            }
            stellar_agent_core::profile::loader::save_to_dir("context", &profile, dir).unwrap();
            assert!(checked_testnet(&profile, dir).is_ok());
            for role in [
                ProviderRole::Primary,
                ProviderRole::Secondary,
                ProviderRole::Oracle,
            ] {
                for variant in [0, 2, 3] {
                    let mut merged = profile.clone();
                    set_credential(&mut merged, role, variant);
                    config_reason(
                        checked_testnet(&merged, dir).unwrap_err(),
                        "disk_view_mismatch",
                    );
                    stellar_agent_core::profile::loader::save_to_dir("context", &merged, dir)
                        .unwrap();
                    config_reason(
                        checked_testnet(&profile, dir).unwrap_err(),
                        "disk_view_mismatch",
                    );
                    stellar_agent_core::profile::loader::save_to_dir("context", &profile, dir)
                        .unwrap();
                }
            }
            assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_success_has_no_effects() {
        with_checked_testnet(|mut profile, dir| {
            for role in [
                ProviderRole::Primary,
                ProviderRole::Secondary,
                ProviderRole::Oracle,
            ] {
                set_credential(&mut profile, role, 1);
            }
            stellar_agent_core::profile::loader::save_to_dir("context", &profile, dir).unwrap();
            let profile_path = dir.join("context.toml");
            let before_bytes = std::fs::read(&profile_path).unwrap();
            let reads = credential_reads();
            let mutations = stellar_agent_test_support::keyring_mock::record_mutations().unwrap();
            #[cfg(feature = "test-hooks")]
            let clients = crate::client::constructions_on_this_thread();
            let entries = std::fs::read_dir(dir).unwrap().count();
            assert!(checked_testnet(&profile, dir).is_ok());
            #[cfg(feature = "test-hooks")]
            assert_eq!(crate::client::constructions_on_this_thread(), clients);
            assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert!(mutations.mutations().is_empty());
            assert_eq!(std::fs::read_dir(dir).unwrap().count(), entries);
            assert_eq!(std::fs::read(&profile_path).unwrap(), before_bytes);
        });
    }

    fn verified_enablement(
        profile: &Profile,
        name: &str,
        dir: &std::path::Path,
    ) -> stellar_agent_core::mainnet::enablement::EnablementRecord {
        use sha2::Digest as _;
        use stellar_agent_core::policy::v1::{
            PolicyStateStore, canonical, signature,
            verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
        };
        stellar_agent_test_support::keyring_mock::install().unwrap();
        stellar_agent_core::profile::loader::save_to_dir(name, profile, dir).unwrap();
        let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
        let nonce = "checked-context-installation";
        let digest = stellar_agent_core::hex::encode(&sha2::Sha256::digest(nonce.as_bytes()));
        let raw = include_str!("../../stellar-agent-core/tests/fixtures/policy-v2.toml")
            .replace("operator", name)
            .replace(
                "rpc.example.invalid",
                url::Url::parse(&profile.rpc_url)
                    .unwrap()
                    .host_str()
                    .unwrap(),
            )
            .replace(
                "oracle.example.invalid",
                profile
                    .oracle_provider_url
                    .as_ref()
                    .unwrap()
                    .host_str()
                    .unwrap(),
            )
            .replace(&"0".repeat(64), &digest)
            .replace(
                "[mainnet]",
                &format!("[mainnet]\nchain = \"{}\"", profile.chain_id.caip2_str()),
            )
            .replace(
                "chain = \"stellar:mainnet\"",
                &format!("chain = \"{}\"", profile.chain_id.caip2_str()),
            );
        let signature = signature::sign(
            &signature::digest(&canonical::canonical_bytes(&raw).unwrap()),
            &owner,
        );
        let path = dir.join(format!("{name}-policy.toml"));
        std::fs::write(
            &path,
            format!(
                "{raw}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes()),
                stellar_agent_core::hex::encode(&signature)
            ),
        )
        .unwrap();
        let policy = load_verified_policy(
            &PolicyLoad {
                path: &path,
                profile,
                profile_name: name,
                owner_pubkey: &owner.verifying_key().to_bytes(),
                owner_source: OwnerKeySource::Keyring,
                window_path: &dir.join(format!("{name}-window.json")),
            },
            PolicyStateStore::new(),
            PinMode::CompareOnly,
        )
        .unwrap();
        stellar_agent_core::mainnet::enablement::verify_enablement(
            &policy,
            name,
            stellar_agent_core::profile::name::ProfileNameSource::Flag,
            profile,
            dir,
            &|_| Ok(nonce.into()),
        )
        .unwrap()
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_oracle_requires_same_profile() {
        with_checked_testnet(|mut profile, dir| {
            set_credential(&mut profile, ProviderRole::Oracle, 1);
            let own = verified_enablement(&profile, "context", dir);
            let mut other = profile.clone();
            other.policy_owner_key_id =
                stellar_agent_core::profile::schema::KeyringEntryRef::default_owner_key("other");
            let foreign = verified_enablement(&other, "other", dir);
            let reads = credential_reads();
            let entry = credential_entry(ProviderRole::Oracle);
            keyring_core::Entry::new(&entry.service, &entry.account)
                .unwrap()
                .set_password("mock-oracle")
                .unwrap();
            let context = checked_testnet(&profile, dir).unwrap();
            #[cfg(feature = "test-hooks")]
            let clients = crate::client::constructions_on_this_thread();
            assert_eq!(
                context.oracle_client(&foreign).err().unwrap().code(),
                "network.mainnet_authorization_refused"
            );
            assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
            #[cfg(feature = "test-hooks")]
            assert_eq!(crate::client::constructions_on_this_thread(), clients);
            let oracle = context.oracle_client(&own).unwrap();
            assert!(oracle.is_some());
            assert_eq!(
                oracle.unwrap().url(),
                profile.oracle_provider_url.as_ref().unwrap().as_str()
            );
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_oracle_requires_signed_host() {
        with_checked_testnet(|mut profile, dir| {
            let enablement = verified_enablement(&profile, "context", dir);
            let mut normalized = profile.clone();
            normalized.oracle_provider_url =
                Some("https://ORACLE.EXAMPLE:443/different-path".parse().unwrap());
            stellar_agent_core::profile::loader::save_to_dir("context", &normalized, dir).unwrap();
            assert!(
                checked_testnet(&normalized, dir)
                    .unwrap()
                    .oracle_client(&enablement)
                    .unwrap()
                    .is_some()
            );
            set_credential(&mut profile, ProviderRole::Oracle, 1);
            let reads = credential_reads();
            let mut changed = profile.clone();
            changed.oracle_provider_url = Some("https://other.example".parse().unwrap());
            changed
                .providers
                .as_mut()
                .unwrap()
                .oracle
                .as_mut()
                .unwrap()
                .host = "other.example".into();
            stellar_agent_core::profile::loader::save_to_dir("context", &changed, dir).unwrap();
            let context = checked_testnet(&changed, dir).unwrap();
            #[cfg(feature = "test-hooks")]
            let clients = crate::client::constructions_on_this_thread();
            assert_eq!(
                context.oracle_client(&enablement).err().unwrap().code(),
                "network.mainnet_authorization_refused"
            );
            assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
            changed.oracle_provider_url = None;
            changed.providers.as_mut().unwrap().oracle = None;
            stellar_agent_core::profile::loader::save_to_dir("context", &changed, dir).unwrap();
            let context = checked_testnet(&changed, dir).unwrap();
            assert_eq!(
                context.oracle_client(&enablement).err().unwrap().code(),
                "network.mainnet_authorization_refused"
            );
            #[cfg(feature = "test-hooks")]
            assert_eq!(crate::client::constructions_on_this_thread(), clients);
            assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_clients_keep_role_bindings() {
        with_checked_testnet(|mut profile, dir| {
            for role in [
                ProviderRole::Primary,
                ProviderRole::Secondary,
                ProviderRole::Oracle,
            ] {
                set_credential(&mut profile, role, 1);
            }
            let enablement = verified_enablement(&profile, "context", dir);
            let reads = credential_reads();
            let context = checked_testnet(&profile, dir).unwrap();
            assert_eq!(
                context.primary_client().err().unwrap().code(),
                "auth.keyring_not_found"
            );
            assert_eq!(
                crate::profile_rpc_client(
                    context.profile(),
                    ProviderRole::Secondary,
                    context.profile().secondary_rpc_url.as_deref().unwrap()
                )
                .err()
                .unwrap()
                .code(),
                "auth.keyring_not_found"
            );
            assert_eq!(
                context.oracle_client(&enablement).err().unwrap().code(),
                "auth.keyring_not_found"
            );
            assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 3);
            for suffix in ["changed", "?changed", ":8443"] {
                let mut projected = context.network_context();
                projected.rpc_url = if suffix == ":8443" {
                    "https://primary.example:8443/path-sentinel?query-sentinel".into()
                } else {
                    format!("{}{suffix}", projected.rpc_url)
                };
                assert!(projected.primary_client().is_ok());
                assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 3);
            }
            assert_eq!(
                context
                    .network_context()
                    .primary_client()
                    .err()
                    .unwrap()
                    .code(),
                "auth.keyring_not_found"
            );
            assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 4);
            let put = |role| {
                let entry = credential_entry(role);
                keyring_core::Entry::new(&entry.service, &entry.account)
                    .unwrap()
                    .set_password("mock-role-secret")
                    .unwrap();
            };
            put(ProviderRole::Primary);
            assert!(context.primary_client().is_ok());
            assert_eq!(
                crate::profile_rpc_client(
                    context.profile(),
                    ProviderRole::Secondary,
                    context.profile().secondary_rpc_url.as_deref().unwrap()
                )
                .err()
                .unwrap()
                .code(),
                "auth.keyring_not_found"
            );
            assert_eq!(
                context.oracle_client(&enablement).err().unwrap().code(),
                "auth.keyring_not_found"
            );
            put(ProviderRole::Secondary);
            assert!(
                crate::profile_rpc_client(
                    context.profile(),
                    ProviderRole::Secondary,
                    context.profile().secondary_rpc_url.as_deref().unwrap()
                )
                .is_ok()
            );
            assert_eq!(
                context.oracle_client(&enablement).err().unwrap().code(),
                "auth.keyring_not_found"
            );
            put(ProviderRole::Oracle);
            assert!(context.oracle_client(&enablement).unwrap().is_some());
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_routes_preserve_identity_without_credentials() {
        with_checked_testnet(|mut profile, dir| {
            for role in [
                ProviderRole::Primary,
                ProviderRole::Secondary,
                ProviderRole::Oracle,
            ] {
                set_credential(&mut profile, role, 1);
            }
            let enablement = verified_enablement(&profile, "context", dir);
            let reads = credential_reads();
            let context = checked_testnet(&profile, dir)
                .unwrap()
                .with_test_transport_routes(&[
                    ("PRIMARY.EXAMPLE.", "http://127.0.0.1:9"),
                    ("oracle.example", "http://127.0.0.1:9"),
                ]);
            let primary = context.primary_client().unwrap();
            assert_eq!(primary.url(), profile.rpc_url);
            assert_eq!(
                context.network_context().primary_client().unwrap().url(),
                profile.rpc_url
            );
            assert_eq!(
                context.oracle_client(&enablement).unwrap().unwrap().url(),
                profile.oracle_provider_url.as_ref().unwrap().as_str()
            );
            assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
            let unmatched = checked_testnet(&profile, dir)
                .unwrap()
                .with_test_transport_routes(&[("unmatched.example", "http://127.0.0.1:9")]);
            assert_eq!(
                unmatched.primary_client().err().unwrap().code(),
                "auth.keyring_not_found"
            );
            assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert!(!format!("{context:?}").contains("sentinel"));
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_errors_precede_effects() {
        with_checked_testnet(|mut profile, dir| {
            let reads = credential_reads();
            #[cfg(feature = "test-hooks")]
            let clients = crate::client::constructions_on_this_thread();
            let mutations = stellar_agent_test_support::keyring_mock::record_mutations().unwrap();
            profile
                .providers
                .as_mut()
                .unwrap()
                .oracle
                .as_mut()
                .unwrap()
                .independent_of_primary = false;
            stellar_agent_core::profile::loader::save_to_dir("context", &profile, dir).unwrap();
            let load = stellar_agent_core::profile::loader::load_from_dir_without_overlays(
                "context", dir, None,
            )
            .unwrap_err();
            assert!(matches!(
                load,
                stellar_agent_core::profile::loader::ProfileLoadError::InvalidProviderAttestation { .. }
            ));
            assert_eq!(
                checked_testnet(&profile, dir).unwrap_err().code(),
                "validation.config_invalid"
            );
            let selected =
                stellar_agent_core::profile::name::ResolvedProfileName::from_flag("context");
            config_reason(
                NetworkContext::testnet_write(
                    &profile,
                    &selected,
                    dir,
                    MainnetEndpointFlags {
                        rpc_url: true,
                        ..Default::default()
                    },
                )
                .unwrap_err(),
                "endpoint_flag_refused",
            );
            std::fs::write(dir.join("context.delete.json"), "{}").unwrap();
            assert_eq!(
                checked_testnet(&profile, dir).unwrap_err().code(),
                "profile.deletion_pending"
            );
            #[cfg(feature = "test-hooks")]
            assert_eq!(crate::client::constructions_on_this_thread(), clients);
            assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert!(mutations.mutations().is_empty());
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_oracle_preserves_provider_and_credential_errors() {
        with_checked_testnet(|mut profile, dir| {
            set_credential(&mut profile, ProviderRole::Oracle, 1);
            let enablement = verified_enablement(&profile, "context", dir);
            let reads = credential_reads();
            let mut context = checked_testnet(&profile, dir).unwrap();
            // Exercise the runtime preflight independently of loader validation.
            context
                .snapshot
                .providers
                .as_mut()
                .unwrap()
                .oracle
                .as_mut()
                .unwrap()
                .independent_of_primary = false;
            let error = context.oracle_client(&enablement).err().unwrap();
            assert_eq!(error.code(), "validation.provider_attestation_invalid");
            assert!(matches!(
                error,
                WalletError::Validation(
                    stellar_agent_core::error::ValidationError::ProviderAttestationInvalid {
                        source: stellar_agent_core::profile::schema::ProviderAttestationError {
                            field: "providers.oracle.independent_of_primary",
                            reason: stellar_agent_core::profile::schema::ProviderAttestationRejection::IndependenceRequired,
                        },
                        ..
                    }
                )
            ));
            assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
            context.snapshot = profile.clone();
            let error = context.oracle_client(&enablement).err().unwrap();
            assert_eq!(error.code(), "auth.keyring_not_found");
            assert!(matches!(error, WalletError::Auth(_)));
            let entry = credential_entry(ProviderRole::Oracle);
            keyring_core::Entry::new(&entry.service, &entry.account)
                .unwrap()
                .set_password("mock-secret-sentinel\n")
                .unwrap();
            let error = context.oracle_client(&enablement).err().unwrap();
            assert_eq!(error.code(), "network.rpc_credential_refused");
            assert!(matches!(error, WalletError::Network(_)));
            assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 2);
            assert!(!format!("{error} {error:?}").contains("mock-secret-sentinel"));
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_testnet_identity_matches_client_and_network() {
        use sha2::Digest as _;
        with_checked_testnet(|profile, dir| {
            let enablement = verified_enablement(&profile, "context", dir);
            let context = checked_testnet(&profile, dir).unwrap();
            let digest = sha2::Sha256::digest(context.network_passphrase().as_bytes());
            assert_eq!(
                digest,
                sha2::Sha256::digest(context.network_context().network_passphrase().as_bytes())
            );
            assert_eq!(digest, sha2::Sha256::digest(TESTNET_PASSPHRASE.as_bytes()));
            assert_ne!(digest, sha2::Sha256::digest(MAINNET_PASSPHRASE.as_bytes()));
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                use crate::signing::ledger_witness::{
                    LedgerWitnessCapability, ProfileLedgerWitnessError,
                };
                let primary = context.primary_client().unwrap();
                let secondary = crate::profile_rpc_client(
                    context.profile(),
                    ProviderRole::Secondary,
                    context.profile().secondary_rpc_url.as_deref().unwrap(),
                )
                .unwrap();
                for (first, second, expected) in [
                    (
                        &secondary,
                        &primary,
                        "primary RPC client URL does not match profile rpc_url",
                    ),
                    (
                        &primary,
                        &primary,
                        "secondary RPC client URL does not match profile secondary_rpc_url",
                    ),
                ] {
                    let error = LedgerWitnessCapability::acquire_for_profile(
                        context.profile(),
                        first,
                        second,
                        tokio::time::Instant::now(),
                    )
                    .await
                    .unwrap_err();
                    let ProfileLedgerWitnessError::Preflight(WalletError::Validation(
                        stellar_agent_core::error::ValidationError::ConfigInvalid {
                            component,
                            reason,
                        },
                    )) = error
                    else {
                        unreachable!("endpoint provenance refuses before RPC or deadline work")
                    };
                    assert_eq!(component, "ledger_witness");
                    assert_eq!(reason, expected);
                }
                let server = wiremock::MockServer::start().await;
                let context = context.with_test_transport_routes(&[
                    ("primary.example", &server.uri()),
                    ("oracle.example", &server.uri()),
                ]);
                let min = *crate::SUPPORTED_PROTOCOL_VERSIONS.start();
                let max = *crate::SUPPORTED_PROTOCOL_VERSIONS.end();
                for (passphrase, version, expected) in [
                    (TESTNET_PASSPHRASE, min, None),
                    (TESTNET_PASSPHRASE, max, None),
                    (
                        TESTNET_PASSPHRASE,
                        min - 1,
                        Some("network.unsupported_protocol_version"),
                    ),
                    (
                        TESTNET_PASSPHRASE,
                        max + 1,
                        Some("network.unsupported_protocol_version"),
                    ),
                    (
                        MAINNET_PASSPHRASE,
                        max,
                        Some("network.mainnet_write_forbidden"),
                    ),
                    ("unknown", max, Some("network.endpoint_network_mismatch")),
                    (
                        "wrong testnet passphrase",
                        max,
                        Some("network.endpoint_network_mismatch"),
                    ),
                ] {
                    server.reset().await;
                    wiremock::Mock::given(wiremock::matchers::body_partial_json(
                        serde_json::json!({"method": "getNetwork"}),
                    ))
                    .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                        serde_json::json!({"passphrase": passphrase, "protocolVersion": version}),
                    ))
                    .mount(&server)
                    .await;
                    wiremock::Mock::given(wiremock::matchers::body_partial_json(
                        serde_json::json!({"method": "getLatestLedger"}),
                    ))
                    .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                        serde_json::json!({
                            "id": "ab".repeat(32),
                            "sequence": 1000,
                            "protocolVersion": version,
                        }),
                    ))
                    .mount(&server)
                    .await;
                    let secondary = crate::profile_rpc_client(
                        context.profile(),
                        ProviderRole::Secondary,
                        context.profile().secondary_rpc_url.as_deref().unwrap(),
                    )
                    .unwrap();
                    // The profile helper has no context route seam. Route its
                    // advertised URL through the existing client test seam.
                    let primary = context.primary_client().unwrap();
                    let secondary =
                        StellarRpcClient::with_test_transport(secondary.url(), &server.uri())
                            .unwrap();
                    let oracle = context.oracle_client(&enablement).unwrap().unwrap();
                    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                    for client in [&primary, &secondary, &oracle] {
                        #[cfg(feature = "test-hooks")]
                        crate::client::take_identity_deadlines_for_test();
                        let result = client
                            .probe_endpoint(context.profile().protection_requirements(), deadline)
                            .await;
                        #[cfg(feature = "test-hooks")]
                        assert_eq!(
                            crate::client::take_identity_deadlines_for_test(),
                            vec![deadline]
                        );
                        if let Some(code) = expected {
                            assert_eq!(result.unwrap_err().code(), code);
                        } else {
                            let identity = result.unwrap();
                            assert_eq!(identity.client_id(), client.id());
                            assert_eq!(identity.chain_id(), Some(Caip2::Testnet));
                            assert_eq!(identity.protocol_version(), version);
                            assert_eq!(
                                identity.authority(),
                                crate::redact_url_authority(client.url())
                            );
                            assert_ne!(
                                identity.client_id(),
                                context.primary_client().unwrap().id()
                            );
                        }
                    }
                    if expected.is_some() {
                        assert!(matches!(
                            LedgerWitnessCapability::acquire_for_profile(
                                context.profile(),
                                &primary,
                                &secondary,
                                deadline,
                            )
                            .await,
                            Err(ProfileLedgerWitnessError::Witness(_))
                        ));
                    }
                    assert_eq!(
                        stellar_agent_test_support::rpc_request_count(&server, "getLatestLedger")
                            .await,
                        0
                    );
                    let requests = server.received_requests().await.unwrap();
                    assert_eq!(requests.len(), if expected.is_some() { 5 } else { 3 });
                    for request in requests {
                        assert_eq!(
                            request.body_json::<serde_json::Value>().unwrap()["method"],
                            "getNetwork"
                        );
                    }
                }
            });
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_rejects_protection_spelling_drift() {
        use stellar_agent_core::profile::loader::{load_from_dir_without_overlays, save_to_dir};
        with_checked_testnet(|profile, dir| {
            let original = std::fs::read_to_string(dir.join("context.toml")).unwrap();
            for spelling in ["protections = \"standard\"", ""] {
                let changed = original
                    .replace("version = 3", "version = 2")
                    .replace("protections = \"mainnet-equivalent\"", spelling);
                std::fs::write(dir.join("context.toml"), changed).unwrap();
                let standard = load_from_dir_without_overlays("context", dir, None).unwrap();
                assert!(!standard.protection_requirements().is_protected());
                assert_eq!(standard.rpc_url, profile.rpc_url);
                config_reason(
                    checked_testnet(&profile, dir).unwrap_err(),
                    "disk_view_mismatch",
                );
                save_to_dir("context", &profile, dir).unwrap();
                config_reason(
                    checked_testnet(&standard, dir).unwrap_err(),
                    "disk_view_mismatch",
                );
            }
        });
    }

    #[test]
    #[serial_test::serial]
    fn checked_context_errors_and_logs_are_redacted() {
        with_checked_testnet(|mut profile, dir| {
            set_credential(&mut profile, ProviderRole::Oracle, 1);
            let enablement = verified_enablement(&profile, "context", dir);
            let _reads = credential_reads();
            let entry = credential_entry(ProviderRole::Oracle);
            keyring_core::Entry::new(&entry.service, &entry.account)
                .unwrap()
                .set_password("mock-secret-sentinel\n")
                .unwrap();
            let context = checked_testnet(&profile, dir).unwrap();
            let (warnings, _capture) = stellar_agent_test_support::WarningCapture::capture(None);
            let mut merged = profile.clone();
            merged.rpc_url =
                "https://userinfo-sentinel@primary.example/path-sentinel?query-sentinel".into();
            let mismatch = checked_testnet(&merged, dir).unwrap_err();
            let credential = context.oracle_client(&enablement).err().unwrap();
            profile.oracle_provider_url = None;
            profile.providers.as_mut().unwrap().oracle = None;
            stellar_agent_core::profile::loader::save_to_dir("context", &profile, dir).unwrap();
            let binding = checked_testnet(&profile, dir)
                .unwrap()
                .oracle_client(&enablement)
                .err()
                .unwrap();
            std::fs::write(dir.join("context.toml"), "not valid TOML").unwrap();
            let malformed = checked_testnet(&profile, dir).unwrap_err();
            let output = format!(
                "{context:?} {mismatch} {mismatch:?} {credential} {credential:?} {binding} {binding:?} {malformed} {malformed:?} {:?}",
                warnings.seen()
            );
            for secret in [
                "userinfo-sentinel",
                "path-sentinel",
                "query-sentinel",
                "mock-secret-sentinel",
            ] {
                assert!(!output.contains(secret), "leaked {secret}");
            }
            assert!(warnings.seen().iter().any(|fields| {
                fields
                    .get("precondition")
                    .is_some_and(|p| p == "\"witness_oracle_unbound\"")
            }));
        });
    }

    fn stored_context_profile() -> (
        tempfile::TempDir,
        Profile,
        stellar_agent_core::profile::name::ResolvedProfileName,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let mut profile = Profile::builder_mainnet_named(
            "context",
            "https://rpc.example.invalid",
            "signer",
            "key",
            "nonce",
            "key",
        )
        .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        stellar_agent_core::profile::loader::save_to_dir("context", &profile, dir.path()).unwrap();
        (
            dir,
            profile,
            stellar_agent_core::profile::name::ResolvedProfileName::from_flag("context"),
        )
    }

    #[test]
    #[serial_test::serial]
    fn mainnet_write_refuses_without_reading_inputs() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, profile, resolved) = stored_context_profile();
        let error = NetworkContext::mainnet_write(
            &profile,
            &resolved,
            &dir.path().join("absent"),
            MainnetEndpointFlags::default(),
        )
        .unwrap_err();
        #[cfg(not(feature = "mainnet-write"))]
        {
            let _impossible: fn(Mainnet) -> ! = |value| match value {};
            assert_eq!(error.code(), "network.mainnet_write_forbidden");
        }
        #[cfg(feature = "mainnet-write")]
        assert_eq!(error.code(), "validation.profile_not_found");
    }

    #[cfg(feature = "mainnet-write")]
    fn refusal(
        profile: &Profile,
        resolved: &stellar_agent_core::profile::name::ResolvedProfileName,
        dir: &std::path::Path,
        flags: MainnetEndpointFlags,
    ) -> crate::mainnet::MainnetPrecondition {
        match MainnetWriteContext::build(profile, resolved, dir, flags).unwrap_err() {
            crate::mainnet::refusal::AuthorizedPathError::Refused(p) => p,
            error => unreachable!("{error:?}"),
        }
    }

    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial]
    fn context_accepts_flag_named_mainnet_profile() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, profile, resolved) = stored_context_profile();
        let reads = credential_reads();
        let mutations = stellar_agent_test_support::keyring_mock::record_mutations().unwrap();
        #[cfg(feature = "test-hooks")]
        let clients = crate::client::constructions_on_this_thread();
        let context = NetworkContext::mainnet_write(
            &profile,
            &resolved,
            dir.path(),
            MainnetEndpointFlags {
                network: Some(Caip2::Mainnet),
                ..Default::default()
            },
        )
        .unwrap();
        #[cfg(feature = "test-hooks")]
        assert_eq!(crate::client::constructions_on_this_thread(), clients);
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(mutations.mutations().is_empty());
        assert_eq!(context.profile_name(), "context");
        assert_eq!(context.chain(), Caip2::Mainnet);
        assert_eq!(context.authority(), "https://rpc.example.invalid");
        assert_eq!(context.profile().rpc_url, profile.rpc_url);
        assert_eq!(context.signer_coordinate(), &profile.mcp_signer_default);
        assert_eq!(context.network_passphrase(), MAINNET_PASSPHRASE);
        use stellar_agent_core::profile::schema::{
            PrimaryProviderRecord, ProviderRecord, Providers,
        };
        let mut profile = profile;
        let mut providers = Providers::default();
        providers.primary = Some(PrimaryProviderRecord::new("Primary", "rpc.example.invalid"));
        providers.oracle = Some(ProviderRecord::new(
            "Oracle",
            "oracle.example.invalid",
            true,
        ));
        profile.providers = Some(providers);
        profile.oracle_provider_url = Some("https://oracle.example.invalid".parse().unwrap());
        set_credential(&mut profile, ProviderRole::Oracle, 1);
        let own = verified_enablement(&profile, "context", dir.path());
        let mut other = profile.clone();
        other.policy_owner_key_id =
            stellar_agent_core::profile::schema::KeyringEntryRef::default_owner_key("other");
        let foreign = verified_enablement(&other, "other", dir.path());
        let reads = credential_reads();
        let entry = credential_entry(ProviderRole::Oracle);
        keyring_core::Entry::new(&entry.service, &entry.account)
            .unwrap()
            .set_password("mock-oracle")
            .unwrap();
        let context =
            NetworkContext::mainnet_write(&profile, &resolved, dir.path(), Default::default())
                .unwrap();
        #[cfg(feature = "test-hooks")]
        let clients = crate::client::constructions_on_this_thread();
        assert_eq!(
            context.oracle_client(&foreign).err().unwrap().code(),
            "network.mainnet_authorization_refused"
        );
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
        #[cfg(feature = "test-hooks")]
        assert_eq!(crate::client::constructions_on_this_thread(), clients);
        assert!(context.oracle_client(&own).unwrap().is_some());
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial]
    fn context_refuses_env_and_default_sources() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::name::ProfileNameSource;
        let (dir, profile, mut resolved) = stored_context_profile();
        for source in [ProfileNameSource::Env, ProfileNameSource::Default] {
            resolved.source = source;
            assert_eq!(
                refusal(
                    &profile,
                    &resolved,
                    dir.path(),
                    MainnetEndpointFlags::default()
                ),
                crate::mainnet::MainnetPrecondition::NameSourceNotFlag
            );
        }
    }

    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial]
    fn context_refuses_default_name() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, profile, mut resolved) = stored_context_profile();
        resolved.name = "default".into();
        assert_eq!(
            refusal(
                &profile,
                &resolved,
                dir.path(),
                MainnetEndpointFlags::default()
            ),
            crate::mainnet::MainnetPrecondition::DefaultProfile
        );
    }

    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial]
    fn context_refuses_endpoint_flags() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, profile, resolved) = stored_context_profile();
        for flags in [
            MainnetEndpointFlags {
                network: Some(Caip2::Testnet),
                ..Default::default()
            },
            MainnetEndpointFlags {
                rpc_url: true,
                ..Default::default()
            },
            MainnetEndpointFlags {
                secondary_rpc_url: true,
                ..Default::default()
            },
        ] {
            assert_eq!(
                refusal(&profile, &resolved, dir.path(), flags),
                crate::mainnet::MainnetPrecondition::EndpointFlagRefused
            );
        }
    }

    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial]
    fn context_refuses_merged_view_differing_from_disk() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, profile, resolved) = stored_context_profile();
        let original = std::fs::read_to_string(dir.path().join("context.toml")).unwrap();
        let explicit = original.replace(
            "version = 2",
            "version = 2\nprotections = \"mainnet-equivalent\"",
        );
        std::fs::write(dir.path().join("context.toml"), explicit).unwrap();
        let explicit = stellar_agent_core::profile::loader::load_from_dir_without_overlays(
            "context",
            dir.path(),
            None,
        )
        .unwrap();
        assert_eq!(
            profile.protection_requirements(),
            explicit.protection_requirements()
        );
        assert_eq!(
            refusal(&profile, &resolved, dir.path(), Default::default()),
            crate::mainnet::MainnetPrecondition::DiskViewMismatch
        );
        std::fs::write(dir.path().join("context.toml"), original).unwrap();
        assert_eq!(
            refusal(&explicit, &resolved, dir.path(), Default::default()),
            crate::mainnet::MainnetPrecondition::DiskViewMismatch
        );
        for field in ["secondary", "passphrase"] {
            let mut merged = profile.clone();
            match field {
                "secondary" => merged.secondary_rpc_url = Some("https://secondary.invalid".into()),
                _ => merged.network_passphrase = "wrong passphrase".into(),
            }
            assert_eq!(
                NetworkContext::mainnet_write(&merged, &resolved, dir.path(), Default::default())
                    .unwrap_err()
                    .code(),
                "network.mainnet_write_forbidden"
            );
            assert_eq!(
                refusal(
                    &merged,
                    &resolved,
                    dir.path(),
                    MainnetEndpointFlags::default()
                ),
                crate::mainnet::MainnetPrecondition::DiskViewMismatch,
                "{field} drift must refuse"
            );
        }
        let mut merged = profile.clone();
        merged.rpc_url = "https://other.invalid".into();
        assert_eq!(
            refusal(
                &merged,
                &resolved,
                dir.path(),
                MainnetEndpointFlags::default()
            ),
            crate::mainnet::MainnetPrecondition::DiskViewMismatch
        );
        merged = profile;
        merged.chain_id = Caip2::Testnet;
        merged.network_passphrase = TESTNET_PASSPHRASE.into();
        assert_eq!(
            refusal(
                &merged,
                &resolved,
                dir.path(),
                MainnetEndpointFlags::default()
            ),
            crate::mainnet::MainnetPrecondition::DiskViewMismatch
        );
    }

    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial]
    fn context_refuses_merged_oracle_differing_from_disk() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, _, resolved) = stored_context_profile();
        let mut profile = Profile::builder_mainnet_named(
            "context",
            "https://rpc.example.invalid",
            "signer",
            "key",
            "nonce",
            "key",
        )
        .primary_provider(
            stellar_agent_core::profile::schema::PrimaryProviderRecord::new(
                "Primary operator",
                "rpc.example.invalid",
            ),
        )
        .oracle_provider_url(url::Url::parse("https://oracle.example.invalid").unwrap())
        .oracle_provider(stellar_agent_core::profile::schema::ProviderRecord::new(
            "Oracle operator",
            "oracle.example.invalid",
            true,
        ))
        .build();
        profile.audit_log_path = dir.path().join("audit.jsonl");
        stellar_agent_core::profile::loader::save_to_dir("context", &profile, dir.path()).unwrap();
        let mut merged = profile.clone();
        merged.oracle_provider_url = Some("https://other-oracle.example.invalid".parse().unwrap());
        assert_eq!(
            refusal(
                &merged,
                &resolved,
                dir.path(),
                MainnetEndpointFlags::default()
            ),
            crate::mainnet::MainnetPrecondition::DiskViewMismatch
        );
        merged.oracle_provider_url = None;
        assert_eq!(
            refusal(
                &merged,
                &resolved,
                dir.path(),
                MainnetEndpointFlags::default()
            ),
            crate::mainnet::MainnetPrecondition::DiskViewMismatch
        );
        assert!(
            MainnetWriteContext::build(
                &profile,
                &resolved,
                dir.path(),
                MainnetEndpointFlags::default()
            )
            .is_ok(),
            "the stored oracle URL as merged builds the context"
        );
    }

    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial]
    fn context_refuses_testnet_snapshot() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, _, resolved) = stored_context_profile();
        let profile = Profile::builder_testnet_named("context", "s", "a", "n", "a").build();
        stellar_agent_core::profile::loader::save_to_dir("context", &profile, dir.path()).unwrap();
        assert_eq!(
            refusal(
                &profile,
                &resolved,
                dir.path(),
                MainnetEndpointFlags::default()
            ),
            crate::mainnet::MainnetPrecondition::ChainNotMainnet
        );
    }

    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial]
    fn context_refuses_derived_name_mismatch() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, mut profile, resolved) = stored_context_profile();
        profile.policy_owner_key_id =
            stellar_agent_core::profile::schema::KeyringEntryRef::default_owner_key("other");
        stellar_agent_core::profile::loader::save_to_dir("context", &profile, dir.path()).unwrap();
        assert_eq!(
            refusal(
                &profile,
                &resolved,
                dir.path(),
                MainnetEndpointFlags::default()
            ),
            crate::mainnet::MainnetPrecondition::DerivedNameMismatch
        );
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial]
    async fn network_context_routes_the_primary() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_test_support::{EchoIdResponder, signed_envelope::get_network_result};
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::body_partial_json(
            serde_json::json!({"method": "getNetwork"}),
        ))
        .respond_with(EchoIdResponder::new(get_network_result(MAINNET_PASSPHRASE)))
        .mount(&server)
        .await;
        let (dir, profile, resolved) = stored_context_profile();
        let context =
            NetworkContext::mainnet_write(&profile, &resolved, dir.path(), Default::default())
                .unwrap()
                .with_test_transport_routes(&[("rpc.example.invalid", &server.uri())]);
        let network = context.network_context();
        assert_eq!(network.rpc_url, "https://rpc.example.invalid");
        let client = network.primary_client().unwrap();
        assert_eq!(client.url(), "https://rpc.example.invalid");
        assert_eq!(client.transport_base_url(), format!("{}/", server.uri()));
        let identity = client
            .read_identity(
                crate::endpoint_identity::MAINNET_REQUIREMENTS,
                tokio::time::Instant::now() + std::time::Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(identity.authority(), context.authority());
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial]
    fn unmapped_host_uses_the_profile_endpoint() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (dir, profile, resolved) = stored_context_profile();
        let context =
            NetworkContext::mainnet_write(&profile, &resolved, dir.path(), Default::default())
                .unwrap()
                .with_test_transport_routes(&[("other.example.invalid", "http://127.0.0.1:9")]);
        for client in [
            context.primary_client().unwrap(),
            context.network_context().primary_client().unwrap(),
        ] {
            assert_eq!(client.url(), "https://rpc.example.invalid");
            assert_eq!(
                client.transport_base_url(),
                "https://rpc.example.invalid:443/"
            );
        }
    }

    #[test]
    fn route_host_ignores_case_and_one_trailing_dot() {
        for (endpoint, route) in [
            ("https://RPC.Example.Invalid./", "rpc.example.invalid"),
            ("https://rpc.example.invalid", "RPC.EXAMPLE.INVALID."),
        ] {
            let context = NetworkContext {
                test_transport_routes: TestTransportRoutes::new(&[(route, "http://127.0.0.1:9")]),
                ..NetworkContext::new(Caip2::Mainnet, endpoint.to_owned())
            };
            let client = context.primary_client().unwrap();
            assert_eq!(client.url(), endpoint);
            assert_eq!(client.transport_base_url(), "http://127.0.0.1:9/");
        }
        let context = NetworkContext {
            test_transport_routes: TestTransportRoutes::new(&[(
                "rpc.example.invalid",
                "http://127.0.0.1:9",
            )]),
            ..NetworkContext::new(
                Caip2::Mainnet,
                "https://rpc.example.invalid.evil/".to_owned(),
            )
        };
        assert_eq!(
            context.primary_client().unwrap().transport_base_url(),
            "https://rpc.example.invalid.evil:443/"
        );
    }
}
