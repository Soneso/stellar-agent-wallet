//! Counterparty resolution: `stellar.toml` (SEP-1) fetch + cache +
//! HMAC-protected integrity.
//!
//! # Module layout
//!
//! | Submodule | Responsibility |
//! |-----------|----------------|
//! | [`fetch`]  | HTTPS-only `stellar.toml` retrieval with 5 s timeout, 64 KiB cap, redirect rejection |
//! | [`parser`] | `toml_edit`-based extraction of SEP-1 fields into [`parser::MinimalSep1`] |
//! | [`cache`]  | HMAC-protected per-profile cache; [`cache::StellarTomlResolver`] implements the trait |
//! | [`validation`] | Shared lowercase LDH `home_domain` validation |
//! | `lock`     | OFD-advisory single-writer flock (`std::fs::File::try_lock`) |
//!
//! # Threat model boundary
//!
//! The cache HMAC defends against post-fetch local cache tampering only.
//! First-fetch TOFU, TLS-strip-at-refresh, and CT pinning are out of scope
//! for this module.
//!
//! # CounterpartyCacheSnapshot
//!
//! Use [`CounterpartyCacheSnapshot`] for synchronous policy queries over a frozen view.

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

// ─────────────────────────────────────────────────────────────────────────────
// Submodules
// ─────────────────────────────────────────────────────────────────────────────

pub mod cache;
pub mod fetch;
pub mod parser;
pub mod validation;

// `lock` is public under `test` or `test-helpers` so integration tests can
// call `CacheLock::acquire` to simulate the WriterLocked race scenario.
// Production callers outside this crate do not access `lock` directly:
// `StellarTomlResolver` and `cache::rotate_cache_key` acquire the lock internally.
// Test-only public items are feature-gated to avoid exposing internals in
// production builds.
#[cfg(any(test, feature = "test-helpers"))]
pub mod lock;
#[cfg(not(any(test, feature = "test-helpers")))]
mod lock;

pub use cache::StellarTomlResolver;
pub use parser::{MinimalCurrency, MinimalSep1, parse_minimal_sep1};
pub use validation::is_valid_ldh_home_domain;

// ─────────────────────────────────────────────────────────────────────────────
// CounterpartyKindParseError: structured parser failures for kind fields
// ─────────────────────────────────────────────────────────────────────────────

/// Structured failures for counterparty kind-field parsing.
///
/// Callers can match these variants directly instead of inspecting
/// free-form parser detail strings.
/// No variant stores a rejected value read from the stellar.toml document.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CounterpartyKindParseError {
    /// The TOML kind field contains an unrecognized discriminator string.
    #[error("unknown counterparty kind")]
    UnknownKind,

    /// A recognized kind omits a field required to interpret that kind.
    #[error("missing required field for kind '{kind}': {field}")]
    MissingField {
        /// Recognized kind whose required field is absent.
        kind: String,
        /// Missing TOML field name.
        field: String,
    },

    /// A kind-related TOML field is present but has an invalid value.
    #[error("invalid value for {field}")]
    InvalidValue {
        /// TOML field name.
        field: String,
    },
}

// ─────────────────────────────────────────────────────────────────────────────
// CounterpartyError: typed resolver errors
// ─────────────────────────────────────────────────────────────────────────────

/// Typed errors returned by the counterparty resolver and cache substrate.
///
/// Each variant maps to a wire-stable JSON-RPC error code so that an agent
/// observer can react deterministically.  The wire codes are:
///
/// | Variant | Wire code |
/// |---|---|
/// | [`CounterpartyError::WriterLocked`] | `counterparty.writer_locked` |
/// | [`CounterpartyError::CacheInvalid`] | `counterparty.cache_invalid` |
/// | [`CounterpartyError::HmacMismatch`] | `counterparty.hmac_mismatch` |
/// | [`CounterpartyError::FetchFailed`] | `counterparty.fetch_failed` |
/// | [`CounterpartyError::TomlInvalid`] | `counterparty.toml_invalid` |
/// | [`CounterpartyError::KindParseError`] | `counterparty.kind_parse.unknown`, `counterparty.kind_parse.missing_field`, or `counterparty.kind_parse.invalid_value` |
/// | [`CounterpartyError::HomeDomainInvalid`] | `counterparty.home_domain_invalid` |
/// | [`CounterpartyError::KeyringUnavailable`] | `counterparty.keyring_unavailable` |
/// | [`CounterpartyError::KeyMatchesOwnerPublicKey`] | `validation.key_matches_owner_public_key` |
/// | [`CounterpartyError::InstallationKeyCoordinate`] | `validation.installation_key_coordinate` |
/// | [`CounterpartyError::PolicyPinCoordinate`] | `validation.policy_pin_coordinate` |
/// | [`CounterpartyError::Io`] | `counterparty.io` |
/// | [`CounterpartyError::Internal`] | the code of the wrapped error |
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CounterpartyError {
    /// The cache lock is held, or its file contains unexpected content.
    #[error("counterparty cache writer is locked by another process")]
    WriterLocked,

    /// Cache file is structurally invalid (truncated, malformed, or missing
    /// the expected HMAC prefix).
    #[error("counterparty cache file is invalid: {detail}")]
    CacheInvalid {
        /// Operator-facing detail. MUST NOT include key material.
        detail: String,
    },

    /// The cache file's HMAC does not match the recomputed value.
    /// [`CounterpartyResolver::list_cached`] skips the file and leaves it on
    /// disk. See the [cache operating instructions](https://github.com/Soneso/stellar-agent-wallet/blob/next/docs/cli-reference/stellar-ops.md#stellar-agent-counterparty)
    /// for recovery.
    #[error("counterparty cache HMAC mismatch — possible tampering or rotation")]
    HmacMismatch,

    /// HTTPS fetch of `stellar.toml` failed (network error, non-200 status,
    /// body too large, or refused redirect). `transient` identifies failures
    /// eligible for the bounded stale-if-error fallback.
    #[error("counterparty stellar.toml fetch failed: {detail}")]
    FetchFailed {
        /// Operator-facing detail.
        detail: String,
        /// Whether the failure permits the bounded stale-if-error fallback.
        transient: bool,
    },

    /// The body exceeds the parser's size limit, has invalid TOML syntax,
    /// or fails scalar, URL, public-key or account-member validation.
    /// See [`parse_minimal_sep1`] for the accepted input and failure contracts.
    #[error("counterparty stellar.toml parse failed: {detail}")]
    TomlInvalid {
        /// Operator-facing detail.
        detail: String,
    },

    /// A counterparty kind field was present but could not be interpreted.
    #[error(transparent)]
    KindParseError(#[from] CounterpartyKindParseError),

    /// Home-domain string is invalid (not strict ASCII, contains control
    /// chars, exceeds the SEP-1 length cap, or is not a valid hostname).
    /// Strict ASCII enforcement defends against IDN homoglyph attacks.
    #[error("counterparty home_domain is invalid: {detail}")]
    HomeDomainInvalid {
        /// Operator-facing detail.  MUST NOT echo the entire home_domain
        /// when it could leak sensitive information.
        detail: String,
    },

    /// Keyring access for the profile's `counterparty_cache_key_id` entry failed.
    #[error("counterparty keyring entry unavailable: {detail}")]
    KeyringUnavailable {
        /// Operator-facing detail.
        detail: String,
    },

    /// The cache key equals the profile's owner public key, or its
    /// coordinate sits in the owner key namespace. No cache entry is
    /// returned or written under it.
    #[error(
        "the key for `counterparty_cache_key_id` is an owner public key or sits in the owner key namespace"
    )]
    KeyMatchesOwnerPublicKey,

    /// The profile key coordinate names the reserved installation service.
    #[error(
        "`counterparty_cache_key_id` names the reserved service `stellar-agent-toolsets` (validation.installation_key_coordinate)"
    )]
    InstallationKeyCoordinate,

    /// The profile key coordinate names a policy pin.
    #[error("{}", ValidationError::PolicyPinCoordinate { field: COUNTERPARTY_KEY_FIELD })]
    PolicyPinCoordinate,

    /// Underlying I/O failure during cache access or lock acquisition and inspection.
    #[error("counterparty cache I/O failed: {kind}")]
    Io {
        /// `io::ErrorKind` rendered at construction.  The full path is
        /// deliberately omitted to avoid leaking the cache-dir layout.
        kind: std::io::ErrorKind,
    },

    /// A failure inside the wallet, such as a key read that did not finish.
    #[error(transparent)]
    Internal(WalletError),
}

impl CounterpartyError {
    /// The cause as quoted, bounded text, for an error that names the fetch or
    /// the parse of a `stellar.toml` itself.
    ///
    /// [`Self::FetchFailed`] and [`Self::TomlInvalid`] give their detail, and
    /// every other variant its display text, through [`quote_server_text`].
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

// ─────────────────────────────────────────────────────────────────────────────
// StellarTomlBinding: domain binding metadata
// ─────────────────────────────────────────────────────────────────────────────

/// Metadata and declared accounts associated with a home domain's `stellar.toml`.
///
/// [`StellarTomlResolver`] produces bindings from validated fetched bodies or
/// authenticated cached bytes. It stores the original fetched body in the
/// [cache format](cache#cache-file-format-v2).
/// Public construction and field mutation do not validate or authenticate these values.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StellarTomlBinding {
    /// The home domain associated with the body, such as `"circle.com"`.
    /// [`StellarTomlResolver`] validates it before refresh and when decoding cache headers.
    pub home_domain: String,

    /// The fetch instant represented by the binding.
    /// Fresh resolver results retain clock precision; cache reads reconstruct whole seconds.
    pub fetched_at: SystemTime,

    /// The expiry instant represented by the binding.
    /// The resolver derives it from `fetched_at` and its configured TTL. When
    /// the TTL reaches past the platform's time range, the entry never expires
    /// and this field holds `9999-12-31T23:59:59Z`, or `fetched_at` when that
    /// is later.
    pub expires_at: SystemTime,

    /// For [`StellarTomlResolver`], `true` when the opt-in fallback returns HMAC-verified cached evidence
    /// after a transient [`CounterpartyError::FetchFailed`], within one TTL past
    /// expiry. The fallback never writes the binding back. Listing excludes
    /// expired entries, so expired fallback evidence cannot enter policy snapshots.
    pub stale: bool,

    /// Account strings associated with the domain.
    /// The resolver extracts these through [`parse_minimal_sep1`] from fetched or cached bodies.
    /// The `HOME_DOMAIN` allowlist check requires the counterparty account to appear here.
    pub accounts: Vec<String>,
}

impl StellarTomlBinding {
    /// Stores the supplied binding values without validation.
    ///
    /// # Panics
    ///
    /// Never panics.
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

// ─────────────────────────────────────────────────────────────────────────────
// CounterpartyResolver
// ─────────────────────────────────────────────────────────────────────────────

/// Resolves a destination's home domain and persists an HMAC-protected
/// `stellar.toml` cache binding.
///
/// [`StellarTomlResolver`] is the production implementation (HTTPS fetch +
/// parser + cache + flock).  The CLI commands `stellar-agent counterparty list`
/// and `refresh` consume this trait.
///
/// # Async vs sync
///
/// The trait is async because `refresh` performs an HTTPS fetch and the cache
/// write performs file I/O.  `list_cached` is async because the key store can
/// ask for a password, so the key read runs outside the caller's thread.
///
/// # Single-writer invariant
///
/// `refresh` acquires the per-profile flock (`<cache_dir>/.lock`) before
/// reading or writing the cache, and so does a rotation of the cache key.
/// Concurrent calls from the same process or from another wallet process
/// competing on the same profile receive [`CounterpartyError::WriterLocked`].
#[async_trait::async_trait]
pub trait CounterpartyResolver: Send + Sync {
    /// Forces a re-fetch of `https://<home_domain>/.well-known/stellar.toml`
    /// and writes the HMAC-protected binding to the per-profile cache.
    ///
    /// On success returns the resolved binding.  On failure returns a typed
    /// [`CounterpartyError`] without writing the cache file.
    ///
    /// # Errors
    ///
    /// See [`CounterpartyError`] for the variant table.
    async fn refresh(&self, home_domain: &str) -> Result<StellarTomlBinding, CounterpartyError>;

    /// Returns the live cached bindings for this profile.
    ///
    /// A binding at or past its expiry is never returned.
    ///
    /// Reads the per-profile cache directory, validates each cache file's
    /// HMAC against the keyring entry, and returns the resolved bindings in
    /// arbitrary order (callers sort if needed).  The listing logs an HMAC
    /// mismatch at warn and skips the file without deleting it.
    /// `counterparty refresh <domain>` rewrites the affected entry.
    /// `counterparty warm-up` refreshes only the `HOME_DOMAIN` entries of the
    /// policy allowlist.
    ///
    /// # Errors
    ///
    /// A key reference that names a policy pin, the owner key namespace or the
    /// installation's service refuses first, also without a cache directory:
    /// [`CounterpartyError::PolicyPinCoordinate`],
    /// [`CounterpartyError::KeyMatchesOwnerPublicKey`] or
    /// [`CounterpartyError::InstallationKeyCoordinate`].
    /// A missing cache directory then yields an empty list before any key access.
    /// Returns [`CounterpartyError::KeyMatchesOwnerPublicKey`] when the loaded
    /// key equals the owner public key, and [`CounterpartyError::Internal`] when
    /// the key read does not finish.  A missing key and a key load that fails
    /// with [`CounterpartyError::KeyringUnavailable`] yield an empty list.
    /// Returns [`CounterpartyError::Io`] when an existing directory cannot be
    /// enumerated.
    async fn list_cached(&self) -> Result<Vec<StellarTomlBinding>, CounterpartyError>;
}

// ─────────────────────────────────────────────────────────────────────────────
// NoopCounterpartyResolver: test/default fallback
// ─────────────────────────────────────────────────────────────────────────────

/// A resolver that performs no fetches and reports an empty cache.
///
/// [`resolver_for_profile`] returns it when it cannot build a resolver, and
/// criteria that need cached evidence then refuse.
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

/// The resolver over the cache directory `counterparty refresh` fills for
/// `profile`.
///
/// Creates no directory. The resolver lists nothing until that directory
/// exists, and a profile whose resolver cannot be built gets
/// [`NoopCounterpartyResolver`], so criteria that need live evidence refuse.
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

// ─────────────────────────────────────────────────────────────────────────────
// CounterpartyCacheSnapshot: synchronous frozen view of the resolved cache
// ─────────────────────────────────────────────────────────────────────────────

/// A frozen, synchronous view implementing [`stellar_agent_core::policy::v1::CounterpartyCacheView`].
///
/// Construction calls the supplied resolver's [`CounterpartyResolver::list_cached`]
/// once and retains domains and accounts only for bindings with a future expiry.
/// This expiry filter also applies to third-party resolvers; provenance depends on the resolver.
/// Queries inspect the stored map without I/O or another clock check.
/// Later cache changes and elapsed time do not change the snapshot.
/// Build one before each policy evaluation to keep its queries consistent.
///
/// # Examples
///
/// ```no_run
/// use stellar_agent_network::counterparty::{
///     CounterpartyCacheSnapshot, CounterpartyError, NoopCounterpartyResolver,
/// };
/// use stellar_agent_core::policy::v1::CounterpartyCacheView;
///
/// # async fn example() -> Result<(), CounterpartyError> {
/// let resolver = NoopCounterpartyResolver;
/// let snapshot = CounterpartyCacheSnapshot::from_resolver(&resolver).await?;
/// assert!(!snapshot.has_resolved("example.com"));
/// assert!(!snapshot.is_account_listed("example.com", "account"));
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct CounterpartyCacheSnapshot {
    /// Maps each domain retained at construction to its account strings. Key presence
    /// alone answers `has_resolved`; the value answers `is_account_listed`.
    resolved: std::collections::HashMap<String, Vec<String>>,
}

impl CounterpartyCacheSnapshot {
    /// Builds a snapshot from the current cache state of a
    /// [`CounterpartyResolver`].
    ///
    /// # Errors
    ///
    /// Returns the [`CounterpartyError`] that `resolver.list_cached()` returns.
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

    /// Returns `true` if the given `home_domain` is present in the snapshot.
    #[must_use]
    pub fn has_resolved(&self, home_domain: &str) -> bool {
        self.resolved.contains_key(home_domain)
    }
}

impl stellar_agent_core::policy::v1::CounterpartyCacheView for CounterpartyCacheSnapshot {
    /// Returns `true` if the snapshot contains a resolved binding for
    /// `home_domain`.
    ///
    /// Uses case-sensitive byte equality.
    fn has_resolved(&self, home_domain: &str) -> bool {
        self.resolved.contains_key(home_domain)
    }

    /// Returns `true` if `account_id` appears in `home_domain`'s cached
    /// `ACCOUNTS` list, the bidirectional proof the `HOME_DOMAIN`
    /// counterparty-allowlist check requires.
    fn is_account_listed(&self, home_domain: &str, account_id: &str) -> bool {
        self.resolved
            .get(home_domain)
            .is_some_and(|accounts| accounts.iter().any(|a| a == account_id))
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
