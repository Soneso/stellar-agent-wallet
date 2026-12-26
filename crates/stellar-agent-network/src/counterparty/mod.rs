//! Looks up what a home domain publishes in its `stellar.toml` (SEP-1) and caches it.
//!
//! The cache is authenticated with a key from the keyring, which detects a change to
//! a file after the fetch. It does not detect a wrong first fetch: that rests on TLS
//! alone, without certificate pinning.

use std::sync::Arc;
use std::time::SystemTime;

use stellar_agent_core::error::{ValidationError, WalletError};
use stellar_agent_core::profile::{
    name::derive_profile_name_from_owner_key,
    owner_key::OwnerKeyContext,
    schema::{Profile, default_counterparty_cache_dir},
};
use thiserror::Error;

use self::cache::COUNTERPARTY_KEY_FIELD;
use crate::redact::quote_server_text;

pub mod cache;
pub mod fetch;
pub mod parser;
pub mod validation;

// Public for tests only: integration tests hold the lock to provoke `WriterLocked`.
#[cfg(any(test, feature = "test-helpers"))]
pub mod lock;
#[cfg(not(any(test, feature = "test-helpers")))]
mod lock;

pub use cache::StellarTomlResolver;
pub use parser::{MinimalCurrency, MinimalSep1, parse_minimal_sep1};
pub use validation::is_valid_ldh_home_domain;

/// Why a counterparty kind field could not be read.
///
/// The only text of the untrusted `stellar.toml` in a variant is a `kind` that is known.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CounterpartyKindParseError {
    /// The kind is not a known one.
    #[error("unknown counterparty kind")]
    UnknownKind,

    /// The kind needs a field that is absent.
    #[error("missing required field for kind '{kind}': {field}")]
    MissingField {
        /// The kind that needs the field.
        kind: String,
        /// Name of the absent field.
        field: String,
    },

    /// A field is present but has an invalid value.
    #[error("invalid value for {field}")]
    InvalidValue {
        /// Name of the field.
        field: String,
    },
}

/// Why a lookup or an access to the counterparty cache failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CounterpartyError {
    /// A refresh or a key rotation holds the cache lock, or the lock file is not empty.
    #[error("counterparty cache writer is locked by another process")]
    WriterLocked,

    /// The cache file is truncated or malformed.
    #[error("counterparty cache file is invalid: {detail}")]
    CacheInvalid {
        /// Text for the user. It must not contain key material.
        detail: String,
    },

    /// The cache file was changed, or was written under another key.
    ///
    /// [`CounterpartyResolver::list_cached`] skips such a file and leaves it on disk. See
    /// the [cache operating instructions](https://github.com/Soneso/stellar-agent-wallet/blob/next/docs/cli-reference/stellar-ops.md#stellar-agent-counterparty)
    /// for recovery.
    #[error("counterparty cache HMAC mismatch — possible tampering or rotation")]
    HmacMismatch,

    /// The `stellar.toml` could not be fetched.
    #[error("counterparty stellar.toml fetch failed: {detail}")]
    FetchFailed {
        /// Text for the user.
        detail: String,
        /// Whether a later attempt can succeed, so that an expired entry may stand in.
        transient: bool,
    },

    /// The `stellar.toml` is too large, is not valid TOML, or has an invalid field.
    ///
    /// [`parse_minimal_sep1`] lists the checks.
    #[error("counterparty stellar.toml parse failed: {detail}")]
    TomlInvalid {
        /// Text for the user.
        detail: String,
    },

    /// A counterparty kind field could not be read.
    #[error(transparent)]
    KindParseError(#[from] CounterpartyKindParseError),

    /// The home domain is not a lowercase ASCII host name.
    ///
    /// Non-ASCII characters are refused, because they can imitate the name of another domain.
    /// ASCII lookalikes and `xn--` labels pass.
    #[error("counterparty home_domain is invalid: {detail}")]
    HomeDomainInvalid {
        /// Text for the user. It must not repeat the whole domain.
        detail: String,
    },

    /// The cache key could not be read, stored, or decoded, or the owner key to compare it
    /// with could not be read.
    #[error("counterparty keyring entry unavailable: {detail}")]
    KeyringUnavailable {
        /// Text for the user.
        detail: String,
    },

    /// The cache key is the owner's public key, or its coordinate is reserved for owner keys.
    ///
    /// Anyone who knows a public key could forge entries under it, so no cache file is read
    /// or written with it.
    #[error(
        "the key for `counterparty_cache_key_id` is an owner public key or sits in the owner key namespace"
    )]
    KeyMatchesOwnerPublicKey,

    /// The cache key coordinate names the service reserved for the installation.
    #[error(
        "`counterparty_cache_key_id` names the reserved service `stellar-agent-toolsets` (validation.installation_key_coordinate)"
    )]
    InstallationKeyCoordinate,

    /// The cache key coordinate names a policy pin.
    #[error("{}", ValidationError::PolicyPinCoordinate { field: COUNTERPARTY_KEY_FIELD })]
    PolicyPinCoordinate,

    /// A file of the cache could not be read or written, or the lock could not be taken.
    #[error("counterparty cache I/O failed: {kind}")]
    Io {
        /// Kind of the failure. The path is left out so that the message does not
        /// show the directory layout.
        kind: std::io::ErrorKind,
    },

    /// A failure inside the wallet, such as a key read that did not finish.
    #[error(transparent)]
    Internal(WalletError),
}

impl CounterpartyError {
    /// Returns the cause as quoted, bounded text, for an error of the caller that names the
    /// fetch or the parse itself.
    ///
    /// A failed fetch or parse gives its detail without the prefix of the display text.
    /// [`quote_server_text`] makes the text safe to show.
    #[must_use]
    pub fn quoted_cause(&self) -> String {
        match self {
            Self::FetchFailed { detail, .. } | Self::TomlInvalid { detail } => {
                quote_server_text(detail)
            }
            other => quote_server_text(&other.to_string()),
        }
    }
}

/// What the `stellar.toml` of a home domain says, and until when it counts.
///
/// [`StellarTomlResolver`] fills it from a fetched or authenticated body. A value
/// built with [`StellarTomlBinding::new`] is not checked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StellarTomlBinding {
    /// The home domain, such as `"circle.com"`.
    pub home_domain: String,

    /// When the body was fetched. A value read from the cache has whole seconds.
    pub fetched_at: SystemTime,

    /// From when on the binding no longer counts.
    ///
    /// A lifetime beyond the time range of the platform gives `9999-12-31T23:59:59Z`,
    /// or `fetched_at` when that is later.
    pub expires_at: SystemTime,

    /// Whether this is a cached entry that stands in for a failed fetch.
    ///
    /// It can be past its expiry by up to one lifetime. [`StellarTomlResolver`] neither writes
    /// such a binding back nor lists it.
    pub stale: bool,

    /// The accounts that the domain lists.
    ///
    /// The `HOME_DOMAIN` policy check needs the counterparty's account here. Without
    /// it, any account could name a trusted domain as its own.
    pub accounts: Vec<String>,
}

impl StellarTomlBinding {
    /// Stores the values without checking them.
    #[must_use]
    pub fn new(
        home_domain: String,
        fetched_at: SystemTime,
        expires_at: SystemTime,
        stale: bool,
        accounts: Vec<String>,
    ) -> Self {
        Self {
            home_domain,
            fetched_at,
            expires_at,
            stale,
            accounts,
        }
    }
}

/// Fetches and lists the published data of home domains.
///
/// [`StellarTomlResolver`] is the implementation for production.
#[async_trait::async_trait]
pub trait CounterpartyResolver: Send + Sync {
    /// Fetches the `stellar.toml` of `home_domain` and replaces its cache entry.
    ///
    /// A failure leaves the existing entry unchanged.
    ///
    /// # Errors
    ///
    /// A [`CounterpartyError`]. Lock acquisition returns `WriterLocked` on contention or a
    /// nonempty lock file.
    async fn refresh(&self, home_domain: &str) -> Result<StellarTomlBinding, CounterpartyError>;

    /// Lists the cached bindings that have not expired, in no particular order.
    ///
    /// Unusable cache files are skipped and left on disk; `counterparty refresh <domain>`
    /// replaces the file of that domain. A missing cache directory gives an empty list before
    /// any key access. An absent or unavailable key also gives an empty list, so checks that
    /// need cached evidence refuse.
    ///
    /// # Errors
    ///
    /// A reserved key coordinate is refused before anything else, also when no cache
    /// directory exists.
    ///
    /// - [`CounterpartyError::PolicyPinCoordinate`],
    ///   [`CounterpartyError::KeyMatchesOwnerPublicKey`], or
    ///   [`CounterpartyError::InstallationKeyCoordinate`] for a reserved coordinate.
    /// - [`CounterpartyError::KeyMatchesOwnerPublicKey`] when the loaded key is an owner
    ///   public key.
    /// - [`CounterpartyError::Io`] when an existing cache directory cannot be listed.
    /// - [`CounterpartyError::Internal`] when the key read does not finish.
    async fn list_cached(&self) -> Result<Vec<StellarTomlBinding>, CounterpartyError>;
}

/// A resolver that fetches nothing and lists nothing.
///
/// Policy criteria that need cached evidence refuse with it.
#[derive(Debug, Default)]
pub struct NoopCounterpartyResolver;

#[async_trait::async_trait]
impl CounterpartyResolver for NoopCounterpartyResolver {
    async fn refresh(&self, _home_domain: &str) -> Result<StellarTomlBinding, CounterpartyError> {
        Err(CounterpartyError::FetchFailed {
            transient: false,
            detail: "NoopCounterpartyResolver does not perform fetches".to_owned(),
        })
    }

    async fn list_cached(&self) -> Result<Vec<StellarTomlBinding>, CounterpartyError> {
        Ok(Vec::new())
    }
}

/// Returns the resolver over the cache that `counterparty refresh` fills for `profile`.
///
/// No directory is created. A profile whose resolver cannot be built gets a
/// [`NoopCounterpartyResolver`], so criteria that need cached evidence refuse.
#[must_use]
pub fn resolver_for_profile(profile: &Profile) -> Arc<dyn CounterpartyResolver> {
    let Some(profile_name) = derive_profile_name_from_owner_key(profile) else {
        tracing::debug!("counterparty resolver disabled: profile name derivation failed");
        return Arc::new(NoopCounterpartyResolver);
    };
    let cache_dir = match default_counterparty_cache_dir(profile_name) {
        Ok(cache_dir) => cache_dir,
        Err(err) => {
            tracing::debug!(error = %err, "counterparty resolver disabled: no cache directory");
            return Arc::new(NoopCounterpartyResolver);
        }
    };
    match StellarTomlResolver::new(
        profile_name,
        profile.counterparty_cache_key_id.clone(),
        OwnerKeyContext::for_profile(profile_name, profile),
        cache_dir,
        cache::DEFAULT_TTL,
    ) {
        Ok(resolver) => Arc::new(resolver),
        Err(err) => {
            tracing::debug!(error = %err, "counterparty resolver disabled: construction failed");
            Arc::new(NoopCounterpartyResolver)
        }
    }
}

/// The cached bindings at one moment, for policy checks that cannot wait for I/O.
///
/// Later cache changes and expiries do not change it. A caller builds one right
/// before each policy evaluation, so that all its queries see the same state.
#[derive(Debug, Clone)]
pub struct CounterpartyCacheSnapshot {
    resolved: std::collections::HashMap<String, Vec<String>>,
}

impl CounterpartyCacheSnapshot {
    /// Takes the bindings of `resolver` that have not expired.
    ///
    /// Expiry is checked here as well, because another resolver might not do it.
    ///
    /// # Errors
    ///
    /// The error of [`CounterpartyResolver::list_cached`].
    pub async fn from_resolver(
        resolver: &dyn CounterpartyResolver,
    ) -> Result<Self, CounterpartyError> {
        let bindings = resolver.list_cached().await?;
        let now = SystemTime::now();
        let resolved = bindings
            .into_iter()
            .filter(|b| b.expires_at > now)
            .map(|b| (b.home_domain, b.accounts))
            .collect::<std::collections::HashMap<_, _>>();
        Ok(Self { resolved })
    }

    /// Whether the cache held a live entry for `home_domain`, compared byte for byte.
    #[must_use]
    pub fn has_resolved(&self, home_domain: &str) -> bool {
        self.resolved.contains_key(home_domain)
    }
}

impl stellar_agent_core::policy::v1::CounterpartyCacheView for CounterpartyCacheSnapshot {
    fn has_resolved(&self, home_domain: &str) -> bool {
        self.resolved.contains_key(home_domain)
    }

    /// Whether the domain itself lists the account.
    ///
    /// This is the second half of the proof: an account can name any domain, but only
    /// the domain's owner can list the account.
    fn is_account_listed(&self, home_domain: &str, account_id: &str) -> bool {
        self.resolved
            .get(home_domain)
            .is_some_and(|accounts| accounts.iter().any(|a| a == account_id))
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    #[tokio::test]
    async fn noop_resolver_refresh_returns_fetch_failed() {
        let resolver = NoopCounterpartyResolver;
        let err = resolver
            .refresh("example.com")
            .await
            .expect_err("NoopCounterpartyResolver::refresh must always fail with FetchFailed");
        assert!(
            matches!(err, CounterpartyError::FetchFailed { .. }),
            "expected FetchFailed, got {err:?}",
        );
    }

    #[tokio::test]
    async fn noop_resolver_list_cached_is_empty() {
        let resolver = NoopCounterpartyResolver;
        let entries = resolver
            .list_cached()
            .await
            .expect("list_cached cannot fail");
        assert!(entries.is_empty(), "Noop resolver must report empty cache");
    }

    /// The cause has no prefix for a failed fetch or parse, names no part of a
    /// URL but its host, and is quoted and bounded.
    #[test]
    fn the_quoted_cause_is_bounded_and_holds_no_url() {
        let fetch = |detail: String| CounterpartyError::FetchFailed {
            detail,
            transient: false,
        };
        assert_eq!(
            fetch("fetch timed out".to_owned()).quoted_cause(),
            "\"fetch timed out\""
        );
        assert_eq!(
            CounterpartyError::TomlInvalid {
                detail: "SIGNING_KEY: must be a string".to_owned(),
            }
            .quoted_cause(),
            "\"SIGNING_KEY: must be a string\""
        );
        assert_eq!(
            CounterpartyError::WriterLocked.quoted_cause(),
            "\"counterparty cache writer is locked by another process\""
        );
        let url = fetch("https://user:SECRET@example.com/path?token=SECRET".to_owned());
        for leaked in ["https:", "user", "SECRET", "/path"] {
            assert!(!url.quoted_cause().contains(leaked), "{leaked}");
        }
        let bound = crate::redact::MAX_SERVER_TEXT_CHARS;
        assert_eq!(
            fetch("x".repeat(bound + 1)).quoted_cause(),
            format!("\"{}\"...", "x".repeat(bound))
        );
    }

    /// A profile name that leaves the cache directory gets no resolver over the
    /// directory it points to.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_resolver_refuses_a_name_that_leaves_the_cache_directory() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let profile = Profile::builder_testnet_named("../x", "s", "a", "n", "a").build();
        let error = resolver_for_profile(&profile)
            .refresh("example.com")
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("NoopCounterpartyResolver"),
            "{error}"
        );
    }

    // ── CounterpartyCacheSnapshot ─────────────────────────────────────────────

    /// Snapshot built from a noop resolver is empty.
    #[tokio::test]
    async fn snapshot_from_noop_resolver_is_empty() {
        let resolver = NoopCounterpartyResolver;
        let snapshot = CounterpartyCacheSnapshot::from_resolver(&resolver)
            .await
            .expect("noop resolver must not fail list_cached");
        assert!(
            !snapshot.has_resolved("example.com"),
            "empty snapshot must not report any domain as resolved"
        );
    }

    /// Snapshot correctly identifies a domain populated by a stub resolver.
    #[tokio::test]
    async fn snapshot_has_resolved_matches_stub_bindings() {
        use std::time::{Duration, SystemTime};

        // Inline stub resolver that returns a fixed set of bindings.
        struct StubResolver {
            domains: Vec<String>,
        }

        #[async_trait::async_trait]
        impl CounterpartyResolver for StubResolver {
            async fn refresh(
                &self,
                _home_domain: &str,
            ) -> Result<StellarTomlBinding, CounterpartyError> {
                Err(CounterpartyError::FetchFailed {
                    transient: false,
                    detail: "stub".to_owned(),
                })
            }

            async fn list_cached(&self) -> Result<Vec<StellarTomlBinding>, CounterpartyError> {
                let now = SystemTime::now();
                Ok(self
                    .domains
                    .iter()
                    .map(|d| StellarTomlBinding {
                        home_domain: d.clone(),
                        fetched_at: now,
                        expires_at: now + Duration::from_secs(3600),
                        stale: false,
                        accounts: vec![],
                    })
                    .collect())
            }
        }

        let resolver = StubResolver {
            domains: vec!["circle.com".to_owned(), "anchor.stellar.org".to_owned()],
        };
        let snapshot = CounterpartyCacheSnapshot::from_resolver(&resolver)
            .await
            .expect("stub resolver must not fail");

        assert!(
            snapshot.has_resolved("circle.com"),
            "circle.com must be reported as resolved"
        );
        assert!(
            snapshot.has_resolved("anchor.stellar.org"),
            "anchor.stellar.org must be reported as resolved"
        );
        assert!(
            !snapshot.has_resolved("unknown.example"),
            "unknown.example must not be reported as resolved"
        );
        // Case-sensitive: uppercase variant must not match.
        assert!(
            !snapshot.has_resolved("Circle.com"),
            "case-sensitive check: Circle.com must not match circle.com"
        );
    }

    /// The `CounterpartyCacheView` trait impl delegates correctly.
    #[tokio::test]
    async fn snapshot_cache_view_trait_delegates() {
        use stellar_agent_core::policy::v1::CounterpartyCacheView;

        let resolver = NoopCounterpartyResolver;
        let snapshot = CounterpartyCacheSnapshot::from_resolver(&resolver)
            .await
            .expect("noop resolver must not fail");
        let view: &dyn CounterpartyCacheView = &snapshot;
        assert!(
            !view.has_resolved("example.com"),
            "trait object delegation must report empty snapshot"
        );
    }

    /// `is_account_listed` returns `true` for a listed account and `false`
    /// for an unlisted account on the same resolved domain.
    /// Domain presence alone does not establish an account match; the account
    /// must appear in that domain's cached `ACCOUNTS` list.
    #[tokio::test]
    async fn snapshot_is_account_listed_checks_accounts_not_just_domain_resolution() {
        use std::time::{Duration, SystemTime};

        use stellar_agent_core::policy::v1::CounterpartyCacheView;

        const LISTED_G: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
        const UNLISTED_G: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

        struct StubResolver;

        #[async_trait::async_trait]
        impl CounterpartyResolver for StubResolver {
            async fn refresh(
                &self,
                _home_domain: &str,
            ) -> Result<StellarTomlBinding, CounterpartyError> {
                Err(CounterpartyError::FetchFailed {
                    transient: false,
                    detail: "stub".to_owned(),
                })
            }

            async fn list_cached(&self) -> Result<Vec<StellarTomlBinding>, CounterpartyError> {
                let now = SystemTime::now();
                Ok(vec![StellarTomlBinding {
                    home_domain: "circle.com".to_owned(),
                    fetched_at: now,
                    expires_at: now + Duration::from_secs(3600),
                    stale: false,
                    accounts: vec![LISTED_G.to_owned()],
                }])
            }
        }

        let snapshot = CounterpartyCacheSnapshot::from_resolver(&StubResolver)
            .await
            .expect("stub resolver must not fail");

        assert!(
            snapshot.has_resolved("circle.com"),
            "circle.com must be reported as resolved"
        );
        assert!(
            CounterpartyCacheView::is_account_listed(&snapshot, "circle.com", LISTED_G),
            "an account present in the cached ACCOUNTS list must be reported as listed"
        );
        assert!(
            !CounterpartyCacheView::is_account_listed(&snapshot, "circle.com", UNLISTED_G),
            "an account absent from the cached ACCOUNTS list must NOT be reported as \
             listed, even though the domain itself is resolved"
        );
        assert!(
            !CounterpartyCacheView::is_account_listed(&snapshot, "unresolved.example", LISTED_G),
            "an unresolved domain must report every account as unlisted"
        );
    }

    #[tokio::test]
    async fn snapshot_keeps_only_live_bindings() {
        use std::time::Duration;

        use stellar_agent_core::policy::v1::CounterpartyCacheView;

        struct StubResolver;

        #[async_trait::async_trait]
        impl CounterpartyResolver for StubResolver {
            async fn refresh(
                &self,
                home_domain: &str,
            ) -> Result<StellarTomlBinding, CounterpartyError> {
                NoopCounterpartyResolver.refresh(home_domain).await
            }

            async fn list_cached(&self) -> Result<Vec<StellarTomlBinding>, CounterpartyError> {
                let now = SystemTime::now();
                Ok(vec![
                    StellarTomlBinding::new(
                        "live.example".to_owned(),
                        now,
                        now + Duration::from_secs(3600),
                        false,
                        vec!["listed-account".to_owned()],
                    ),
                    StellarTomlBinding::new(
                        "expired.example".to_owned(),
                        now - Duration::from_secs(3600),
                        now,
                        false,
                        vec!["listed-account".to_owned()],
                    ),
                ])
            }
        }

        let snapshot = CounterpartyCacheSnapshot::from_resolver(&StubResolver)
            .await
            .unwrap();
        assert!(snapshot.has_resolved("live.example"));
        assert!(CounterpartyCacheView::is_account_listed(
            &snapshot,
            "live.example",
            "listed-account"
        ));
        assert!(!snapshot.has_resolved("expired.example"));
        assert!(!CounterpartyCacheView::is_account_listed(
            &snapshot,
            "expired.example",
            "listed-account"
        ));
    }
}
