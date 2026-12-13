//! Provider credentials of RPC clients built for a profile's endpoints.
//!
//! A profile's provider record for a role can name a keyring entry and a
//! placement for that role's endpoint. A binding pairs the role's endpoint
//! URL (`Profile::role_url`) with the credential its record names
//! (`Providers::credential`). A client built through this module carries
//! that credential only when the caller's URL equals the profile's URL for
//! the role byte for byte. The credential is read from the keyring when the
//! client is built. A URL supplied by a CLI flag or tool input keeps this
//! exact binding rule. Without a matching binding no keyring entry is opened.

use stellar_agent_core::error::{NetworkError, WalletError};
use stellar_agent_core::profile::schema::{
    KeyringEntryRef, Profile, ProviderRole, RpcCredentialPlacement,
};

use crate::client::StellarRpcClient;
use crate::keyring::read_rpc_credential;
use crate::redact::redact_url_authority;

/// Provenance of an endpoint used by a balance or fee utility.
pub enum ReadEndpoint<'a> {
    /// A standalone URL admitted by the surface's existing URL rules, without credentials.
    Standalone(String),
    /// An already resolved context, retaining its primary binding and transport routes.
    Context(crate::NetworkContext),
    /// A profile fee read whose optional URL must match a configured endpoint origin.
    ProfileFee {
        /// Existing profile-bound context, including its selected default URL.
        context: &'a crate::NetworkContext,
        /// Active security profile used only for override admission.
        profile: &'a Profile,
        /// Full override URL, or the context's selected URL when absent.
        rpc_url: Option<&'a str>,
    },
}

/// Distinguishes endpoint input refusals from credential or transport construction failures.
#[derive(Debug, thiserror::Error)]
pub enum ReadClientError {
    /// An explicit profile fee URL fails the existing origin or credential rule.
    #[error("{0}")]
    InvalidInput(crate::fees::RpcUrlError),
    /// Client construction fails with its existing wallet error.
    #[error("{0}")]
    Construction(WalletError),
}

impl ReadClientError {
    /// Maps an input refusal to a configuration error naming the supplied argument.
    /// Credential and transport failures retain their original wallet error.
    #[must_use]
    pub fn into_wallet_error(self, argument: &'static str) -> WalletError {
        match self {
            Self::InvalidInput(error) => {
                stellar_agent_core::error::ValidationError::ConfigInvalid {
                    component: argument,
                    reason: error.to_string(),
                }
                .into()
            }
            Self::Construction(error) => error,
        }
    }
}

/// Builds a read client without fetching, resolving profiles, or evaluating policy.
///
/// Profile overrides change only the context's selected URL. Primary credentials
/// remain bound byte for byte to the stored primary URL, independently of origin admission.
/// Context transport routes apply to both default and overridden fee reads.
///
/// # Errors
/// Returns [`ReadClientError::InvalidInput`] before construction for an invalid override.
/// Returns [`ReadClientError::Construction`] for existing credential or transport failures.
pub(crate) fn build_read_client(
    endpoint: ReadEndpoint<'_>,
) -> Result<StellarRpcClient, ReadClientError> {
    match endpoint {
        ReadEndpoint::Standalone(url) => StellarRpcClient::new(&url),
        ReadEndpoint::Context(context) => context.primary_client(),
        ReadEndpoint::ProfileFee {
            context,
            profile,
            rpc_url,
        } => {
            let mut selected = context.clone();
            if let Some(url) = rpc_url {
                crate::fees::validate_profile_rpc_url(url, profile)
                    .map_err(ReadClientError::InvalidInput)?;
                selected.rpc_url = url.to_owned();
            }
            selected.primary_client()
        }
    }
    .map_err(ReadClientError::Construction)
}

/// The keyring credential a profile configures for one role's endpoint.
///
/// Holds the role's endpoint URL as the profile states it, the keyring entry,
/// and the placement; never the credential value. `Debug` prints the URL as
/// scheme, host, and port only, because a URL may hold a key in its path or
/// query.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RpcCredentialBinding {
    /// The endpoint URL the credential belongs to.
    pub(crate) url: String,
    /// The keyring entry holding the credential.
    pub(crate) entry: KeyringEntryRef,
    /// Where requests carry the credential.
    pub(crate) placement: RpcCredentialPlacement,
}

impl RpcCredentialBinding {
    /// The binding of `role` in `profile`: the role's endpoint URL (`rpc_url`,
    /// `secondary_rpc_url`, or `oracle_provider_url`) with the credential its
    /// provider record names.
    ///
    /// Returns `None` when the role has no URL, no record, or a record
    /// without a credential.
    #[must_use]
    pub(crate) fn for_role(profile: &Profile, role: ProviderRole) -> Option<Self> {
        let url = profile.role_url(role)?;
        let (entry, placement) = profile.providers.as_ref()?.credential(role)?;
        Some(Self {
            url: url.to_owned(),
            entry: entry.clone(),
            placement: placement.clone(),
        })
    }
}

impl std::fmt::Debug for RpcCredentialBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpcCredentialBinding")
            .field("url", &redact_url_authority(&self.url))
            .field("entry", &self.entry)
            .field("placement", &self.placement)
            .finish()
    }
}

/// Builds the RPC client for `url`.
///
/// When `binding` belongs to `url`, compared byte for byte, the credential
/// is read from the keyring and the client carries it
/// ([`StellarRpcClient::with_credential`]). Otherwise the client carries no
/// credential and no keyring entry is opened.
///
/// # Errors
///
/// - The keyring errors of [`read_rpc_credential`]: `auth.keyring_not_found`
///   the other keyring codes, and [`NetworkError::RpcCredentialInvalid`].
/// - [`NetworkError::RpcCredentialUnusable`] when the credential cannot be
///   sent to the endpoint.
/// - [`NetworkError::RpcUnreachable`] when the transport refuses the URL.
///
/// [`is_credential_error`] tells the credential failures from the transport
/// failure.
pub(crate) fn rpc_client(
    url: &str,
    binding: Option<&RpcCredentialBinding>,
) -> Result<StellarRpcClient, WalletError> {
    match binding {
        Some(binding) if binding.url == url => {
            let value = read_rpc_credential(&binding.entry)?;
            StellarRpcClient::with_credential(url, &binding.placement, value)
        }
        _ => StellarRpcClient::new(url),
    }
}

/// Builds the RPC client for `url` with the credential `profile` configures
/// for `role`.
///
/// When `url` equals the role's URL in `profile` byte for byte and the role's
/// provider record names a credential, the credential is read from the
/// keyring and the client carries it
/// ([`StellarRpcClient::with_credential`]). Otherwise the client carries no
/// credential and no keyring entry is opened.
///
/// # Errors
///
/// - The keyring errors of [`read_rpc_credential`]: `auth.keyring_not_found`
///   the other keyring codes, and [`NetworkError::RpcCredentialInvalid`].
/// - [`NetworkError::RpcCredentialUnusable`] when the credential cannot be
///   sent to the endpoint.
/// - [`NetworkError::RpcUnreachable`] when the transport refuses the URL.
///
/// [`is_credential_error`] tells the credential failures from the transport
/// failure.
pub fn profile_rpc_client(
    profile: &Profile,
    role: ProviderRole,
    url: &str,
) -> Result<StellarRpcClient, WalletError> {
    rpc_client(url, RpcCredentialBinding::for_role(profile, role).as_ref())
}

/// Whether a client construction failure concerns the credential rather
/// than the transport: a keyring failure, a stored value the wallet refuses,
/// or a credential the client cannot send.
///
/// Every transport construction failure is
/// [`NetworkError::RpcUnreachable`], so the split is exact.
#[must_use]
pub fn is_credential_error(error: &WalletError) -> bool {
    matches!(
        error,
        WalletError::Auth(_)
            | WalletError::Network(
                NetworkError::RpcCredentialInvalid { .. }
                    | NetworkError::RpcCredentialUnusable { .. }
            )
    )
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics and unwraps are acceptable in unit tests"
    )]

    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use stellar_agent_core::profile::schema::{PrimaryProviderRecord, ProviderRecord};
    use stellar_agent_test_support::keyring_mock;

    use super::*;

    const PRIMARY: &str = "https://primary.example/rpc";

    struct RestoreStore(Option<Arc<keyring_core::CredentialStore>>);

    impl RestoreStore {
        fn new() -> Self {
            Self(keyring_core::unset_default_store())
        }
    }

    impl Drop for RestoreStore {
        fn drop(&mut self) {
            keyring_core::unset_default_store();
            if let Some(store) = self.0.take() {
                keyring_core::set_default_store(store);
            }
        }
    }

    fn entry(role: &str) -> KeyringEntryRef {
        KeyringEntryRef::new("stellar-agent-rpc-unit", role)
    }

    fn header() -> RpcCredentialPlacement {
        RpcCredentialPlacement::Header {
            name: "X-API-Key".to_owned(),
        }
    }

    fn profile() -> Profile {
        let mut profile = Profile::builder_testnet_named("unit", "s", "a", "n", "a")
            .rpc_url(PRIMARY)
            .oracle_provider_url(url::Url::parse("https://oracle.example").unwrap())
            .primary_provider(
                PrimaryProviderRecord::new("Primary", "primary.example")
                    .with_credential(entry("primary"), header()),
            )
            .secondary_provider(
                ProviderRecord::new("Secondary", "secondary.example", true)
                    .with_credential(entry("secondary"), RpcCredentialPlacement::Path {}),
            )
            .oracle_provider(
                ProviderRecord::new("Oracle", "oracle.example", true).with_credential(
                    entry("oracle"),
                    RpcCredentialPlacement::Query {
                        name: "apikey".to_owned(),
                    },
                ),
            )
            .build();
        profile.secondary_rpc_url = Some("https://secondary.example".to_owned());
        profile
    }

    /// Installs a mock store holding `value` at the primary entry, counting
    /// every read of that entry.
    fn counted_store(value: Option<&str>) -> Arc<AtomicUsize> {
        let reads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reads);
        let primary = entry("primary");
        keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
            &primary.service,
            &primary.account,
            Arc::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        )])
        .unwrap();
        if let Some(value) = value {
            keyring_core::Entry::new(&primary.service, &primary.account)
                .unwrap()
                .set_password(value)
                .unwrap();
        }
        reads
    }

    #[test]
    #[serial_test::serial]
    fn read_client_input_errors_name_argument() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let profile = profile();
        let context = crate::NetworkContext::from_profile(&profile);
        #[cfg(feature = "test-hooks")]
        let before = crate::client::constructions_on_this_thread();
        let error = build_read_client(ReadEndpoint::ProfileFee {
            context: &context,
            profile: &profile,
            rpc_url: Some("DO-NOT-ECHO %%"),
        })
        .err()
        .unwrap()
        .into_wallet_error("--rpc-url");
        assert_eq!(error.code(), "validation.config_invalid");
        let message = error.to_string();
        assert!(message.contains("--rpc-url"), "{message}");
        assert!(message.contains("invalid RPC URL"), "{message}");
        assert!(!message.contains("DO-NOT-ECHO"));
        #[cfg(feature = "test-hooks")]
        assert_eq!(crate::client::constructions_on_this_thread(), before);
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn balance_fee_endpoint_binding_matrix() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _restore = RestoreStore::new();
        for placement in [
            header(),
            RpcCredentialPlacement::Query {
                name: "apikey".into(),
            },
            RpcCredentialPlacement::Path {},
        ] {
            let mut profile = profile();
            profile.providers.as_mut().unwrap().primary = Some(
                PrimaryProviderRecord::new("Primary", "primary.example")
                    .with_credential(entry("primary"), placement),
            );
            let context = crate::NetworkContext::from_profile(&profile);
            let reads = counted_store(Some("synthetic-read-credential"));
            for url in [PRIMARY, "http://standalone.example/rpc"] {
                assert_eq!(
                    build_read_client(ReadEndpoint::Standalone(url.into()))
                        .unwrap()
                        .url(),
                    url
                );
            }
            assert_eq!(reads.load(Ordering::SeqCst), 0);
            assert_eq!(
                build_read_client(ReadEndpoint::Context(context.clone()))
                    .unwrap()
                    .url(),
                PRIMARY
            );
            assert_eq!(reads.load(Ordering::SeqCst), 1);
            for input in [None, Some(PRIMARY)] {
                assert_eq!(
                    build_read_client(ReadEndpoint::ProfileFee {
                        context: &context,
                        profile: &profile,
                        rpc_url: input
                    })
                    .unwrap()
                    .url(),
                    PRIMARY
                );
            }
            assert_eq!(reads.load(Ordering::SeqCst), 3);
            for url in [
                "https://primary.example/changed",
                "https://primary.example/rpc?q=1",
                "https://primary.example:443/rpc",
                "https://PRIMARY.example/rpc",
                "https://secondary.example",
                "https://oracle.example",
            ] {
                assert_eq!(
                    build_read_client(ReadEndpoint::ProfileFee {
                        context: &context,
                        profile: &profile,
                        rpc_url: Some(url)
                    })
                    .unwrap()
                    .url(),
                    url
                );
                let mut selected = context.clone();
                selected.rpc_url = url.into();
                assert_eq!(
                    build_read_client(ReadEndpoint::Context(selected.clone()))
                        .unwrap()
                        .url(),
                    url
                );
                assert_eq!(
                    build_read_client(ReadEndpoint::ProfileFee {
                        context: &selected,
                        profile: &profile,
                        rpc_url: None
                    })
                    .unwrap()
                    .url(),
                    url
                );
            }
            assert_eq!(reads.load(Ordering::SeqCst), 3);
            for url in [
                "https://wrong.example",
                "https://primary.example:444/rpc",
                "http://primary.example/rpc",
                "https://user:DO-NOT-ECHO@primary.example/rpc",
                "DO-NOT-ECHO %%",
            ] {
                let error = build_read_client(ReadEndpoint::ProfileFee {
                    context: &context,
                    profile: &profile,
                    rpc_url: Some(url),
                })
                .err()
                .unwrap();
                assert!(matches!(error, ReadClientError::InvalidInput(_)));
                assert!(!error.to_string().contains("DO-NOT-ECHO"));
                assert_eq!(
                    error.into_wallet_error("rpc_url").code(),
                    "validation.config_invalid"
                );
            }
            assert_eq!(reads.load(Ordering::SeqCst), 3);
            for (value, code) in [
                (None, "auth.keyring_not_found"),
                (Some(""), "network.rpc_credential_refused"),
            ] {
                let reads = counted_store(value);
                let error = build_read_client(ReadEndpoint::Context(context.clone()))
                    .err()
                    .unwrap();
                assert!(matches!(error, ReadClientError::Construction(_)));
                assert_eq!(error.into_wallet_error("rpc_url").code(), code);
                assert_eq!(reads.load(Ordering::SeqCst), 1);
            }
        }
        let error = build_read_client(ReadEndpoint::Standalone(
            "https://bad host/DO-NOT-ECHO".into(),
        ))
        .err()
        .unwrap();
        assert!(matches!(error, ReadClientError::Construction(_)));
        assert_eq!(
            error.into_wallet_error("rpc_url").code(),
            "network.rpc_unreachable"
        );

        // Secondary and oracle credentials are never read, including when
        // configured role URLs coincide with primary.
        let primary_reads = Arc::new(AtomicUsize::new(0));
        let secondary_reads = Arc::new(AtomicUsize::new(0));
        let oracle_reads = Arc::new(AtomicUsize::new(0));
        let p_entry = entry("primary");
        let s_entry = entry("secondary");
        let o_entry = entry("oracle");
        keyring_mock::install_with_read_hooks(vec![
            keyring_mock::ReadHook::new(
                &p_entry.service,
                &p_entry.account,
                Arc::new({
                    let c = Arc::clone(&primary_reads);
                    move || {
                        c.fetch_add(1, Ordering::SeqCst);
                    }
                }),
            ),
            keyring_mock::ReadHook::new(
                &s_entry.service,
                &s_entry.account,
                Arc::new({
                    let c = Arc::clone(&secondary_reads);
                    move || {
                        c.fetch_add(1, Ordering::SeqCst);
                    }
                }),
            ),
            keyring_mock::ReadHook::new(
                &o_entry.service,
                &o_entry.account,
                Arc::new({
                    let c = Arc::clone(&oracle_reads);
                    move || {
                        c.fetch_add(1, Ordering::SeqCst);
                    }
                }),
            ),
        ])
        .unwrap();
        for (e, secret) in [
            (&p_entry, "primary-cred"),
            (&s_entry, "secondary-cred"),
            (&o_entry, "oracle-cred"),
        ] {
            keyring_core::Entry::new(&e.service, &e.account)
                .unwrap()
                .set_password(secret)
                .unwrap();
        }
        let mut coincident = profile();
        coincident.secondary_rpc_url = Some(PRIMARY.to_owned());
        coincident.oracle_provider_url = Some(url::Url::parse(PRIMARY).unwrap());
        let coincident_ctx = crate::NetworkContext::from_profile(&coincident);
        assert_eq!(
            build_read_client(ReadEndpoint::ProfileFee {
                context: &coincident_ctx,
                profile: &coincident,
                rpc_url: Some(PRIMARY),
            })
            .unwrap()
            .url(),
            PRIMARY
        );
        assert_eq!(primary_reads.load(Ordering::SeqCst), 1);
        assert_eq!(secondary_reads.load(Ordering::SeqCst), 0);
        assert_eq!(oracle_reads.load(Ordering::SeqCst), 0);
        assert_eq!(
            build_read_client(ReadEndpoint::ProfileFee {
                context: &coincident_ctx,
                profile: &coincident,
                rpc_url: Some("https://primary.example/other"),
            })
            .unwrap()
            .url(),
            "https://primary.example/other"
        );
        assert_eq!(primary_reads.load(Ordering::SeqCst), 1);
        assert_eq!(secondary_reads.load(Ordering::SeqCst), 0);
        assert_eq!(oracle_reads.load(Ordering::SeqCst), 0);
        // Non-coincident secondary and oracle overrides also never read secondary/oracle credentials.
        let distinct = profile();
        let distinct_ctx = crate::NetworkContext::from_profile(&distinct);
        for url in ["https://secondary.example", "https://oracle.example"] {
            assert_eq!(
                build_read_client(ReadEndpoint::ProfileFee {
                    context: &distinct_ctx,
                    profile: &distinct,
                    rpc_url: Some(url),
                })
                .unwrap()
                .url(),
                url
            );
        }
        assert_eq!(primary_reads.load(Ordering::SeqCst), 1);
        assert_eq!(secondary_reads.load(Ordering::SeqCst), 0);
        assert_eq!(oracle_reads.load(Ordering::SeqCst), 0);
    }

    #[test]
    #[serial_test::serial]
    fn binding_follows_its_role() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = profile();
        for (role, url, account, placement) in [
            (ProviderRole::Primary, PRIMARY, "primary", header()),
            (
                ProviderRole::Secondary,
                "https://secondary.example",
                "secondary",
                RpcCredentialPlacement::Path {},
            ),
            (
                ProviderRole::Oracle,
                "https://oracle.example/",
                "oracle",
                RpcCredentialPlacement::Query {
                    name: "apikey".to_owned(),
                },
            ),
        ] {
            let binding = RpcCredentialBinding::for_role(&profile, role).unwrap();
            assert_eq!(binding.url, url, "{role}");
            assert_eq!(binding.entry, entry(account), "{role}");
            assert_eq!(binding.placement, placement, "{role}");
        }

        let mut without_url = profile.clone();
        without_url.secondary_rpc_url = None;
        without_url.oracle_provider_url = None;
        assert_eq!(
            RpcCredentialBinding::for_role(&without_url, ProviderRole::Secondary),
            None
        );
        assert_eq!(
            RpcCredentialBinding::for_role(&without_url, ProviderRole::Oracle),
            None
        );

        let mut without_credential = profile.clone();
        without_credential.providers.as_mut().unwrap().primary =
            Some(PrimaryProviderRecord::new("Primary", "primary.example"));
        assert_eq!(
            RpcCredentialBinding::for_role(&without_credential, ProviderRole::Primary),
            None
        );
        let mut without_records = profile;
        without_records.providers = None;
        assert_eq!(
            RpcCredentialBinding::for_role(&without_records, ProviderRole::Primary),
            None
        );
    }

    /// Without a binding the client is built without any keyring read.
    #[test]
    #[serial_test::serial]
    fn no_binding_makes_no_keyring_call() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _restore = RestoreStore::new();
        let reads = counted_store(Some("value"));
        let client = rpc_client(PRIMARY, None).unwrap();
        assert_eq!(client.url(), PRIMARY);
        let mut plain = profile();
        plain.providers = None;
        profile_rpc_client(&plain, ProviderRole::Primary, PRIMARY).unwrap();
        assert_eq!(reads.load(Ordering::SeqCst), 0);
    }

    /// A URL other than the profile's, by any byte, gets no credential and
    /// opens no keyring entry.
    #[test]
    #[serial_test::serial]
    fn overridden_url_gets_no_credential() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _restore = RestoreStore::new();
        let reads = counted_store(None);
        let binding = RpcCredentialBinding::for_role(&profile(), ProviderRole::Primary).unwrap();
        for url in [
            "https://other.example/rpc",
            "https://primary.example/rpc/",
            "https://PRIMARY.example/rpc",
            "https://primary.example:443/rpc",
        ] {
            let client = rpc_client(url, Some(&binding)).unwrap();
            assert_eq!(client.url(), url);
        }
        assert_eq!(reads.load(Ordering::SeqCst), 0);
    }

    /// The profile's own URL reads the credential once and builds; a missing
    /// entry reports the keyring code, classified as a credential error.
    #[test]
    #[serial_test::serial]
    fn equal_override_keeps_the_credential() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let _restore = RestoreStore::new();
        let reads = counted_store(Some("Bearer abc"));
        let profile = profile();
        let client = profile_rpc_client(&profile, ProviderRole::Primary, PRIMARY).unwrap();
        assert_eq!(client.url(), PRIMARY);
        assert_eq!(reads.load(Ordering::SeqCst), 1);

        let error = profile_rpc_client(&profile, ProviderRole::Oracle, "https://oracle.example/")
            .err()
            .unwrap();
        assert_eq!(error.code(), "auth.keyring_not_found");
        assert_eq!(
            error.to_string(),
            "the configured keyring entry must exist; provision or select the required entry."
        );
        assert!(is_credential_error(&error));
    }

    #[test]
    fn credential_errors_are_classified() {
        use stellar_agent_core::error::AuthError;
        use stellar_agent_core::profile::schema::RpcCredentialDefect;
        let credential = [
            WalletError::Auth(AuthError::KeyringNotFound {
                cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
            }),
            WalletError::Network(NetworkError::RpcCredentialInvalid {
                entry: "s/a".to_owned(),
                reason: RpcCredentialDefect::Empty,
            }),
            WalletError::Network(NetworkError::RpcCredentialUnusable {
                reason: RpcCredentialDefect::Userinfo,
            }),
        ];
        for error in &credential {
            assert!(is_credential_error(error), "{error:?}");
        }
        let transport = rpc_client("https://archive example.com", None)
            .err()
            .unwrap();
        for error in [
            transport,
            WalletError::Network(NetworkError::RpcCredentialRejected {
                url: "https://h".to_owned(),
                status: 401,
            }),
        ] {
            assert!(!is_credential_error(&error), "{error:?}");
        }
    }

    /// `Debug` prints the authority of the URL, the entry, and the placement,
    /// and no path or query of the URL.
    #[test]
    #[serial_test::serial]
    fn binding_debug_redacts_the_url() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut profile = profile();
        profile.rpc_url = "https://primary.example/PATH-SENTINEL?key=QUERY-SENTINEL".to_owned();
        let binding = RpcCredentialBinding::for_role(&profile, ProviderRole::Primary).unwrap();
        let rendered = format!("{binding:?}");
        assert!(rendered.contains("https://primary.example"), "{rendered}");
        assert!(rendered.contains("stellar-agent-rpc-unit"), "{rendered}");
        assert!(rendered.contains("X-API-Key"), "{rendered}");
        for leaked in ["PATH-SENTINEL", "QUERY-SENTINEL"] {
            assert!(!rendered.contains(leaked), "{rendered}");
        }
    }
}
