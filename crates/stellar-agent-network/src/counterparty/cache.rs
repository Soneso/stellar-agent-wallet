//! HMAC-protected per-profile counterparty cache with single-writer flock.
//!
//! # What this module does
//!
//! Provides [`StellarTomlResolver`], the production implementation of
//! [`CounterpartyResolver`].  It combines:
//!
//! - **HTTPS fetch** via `fetch::fetch_stellar_toml`.
//! - **SEP-1 parsing** via `parser::parse_minimal_sep1`.
//! - **HMAC-SHA-256 cache integrity** using the keyring entry the profile's
//!   `counterparty_cache_key_id` names.
//! - **Single-writer flock** via `lock::CacheLock`.
//! - **Atomic cache writes** via `tempfile::NamedTempFile` + `persist()`
//!   (temp-file-then-rename pattern, POSIX-atomic on the same filesystem).
//! - **Lazy creation** of a missing HMAC key on the first write attempt after
//!   fetch and parse succeed. A later cache-write failure leaves the key stored.
//!
//! # Cache file format (v2)
//!
//! Each home domain is stored as:
//! ```text
//! [32-byte HMAC-SHA-256 tag]
//! || [u16 BE: home_domain byte length]
//! || [home_domain bytes (strict-ASCII)]
//! || [i64 BE: fetched_at UNIX seconds]
//! || [u32 BE: TOML body byte length]
//! || [TOML body bytes]
//! ```
//!
//! The HMAC is computed over a context-labeled concatenation:
//! ```text
//! HMAC input =
//!   b"stellar-agent-counterparty/v2/stellar-toml-body\x00"
//!   || u16_BE(home_domain_len)
//!   || home_domain_bytes
//!   || i64_BE(fetched_at_unix_s)
//!   || u32_BE(toml_body_len)
//!   || toml_body_bytes
//! ```
//!
//! Embedding `fetched_at` in the HMAC-protected header prevents a TTL-replay
//! attack where an attacker with cache-file write access extends observed
//! freshness by changing the file `mtime` via `touch -m`.
//! Incompatible files are skipped during listing and remain on disk.
//! See the [cache operating instructions](https://github.com/Soneso/stellar-agent-wallet/blob/next/docs/cli-reference/stellar-ops.md#stellar-agent-counterparty)
//! for refresh and recovery.
//!
//! The HMAC key (raw bytes, base64-encoded at rest) lives at the keyring entry
//! the profile's `counterparty_cache_key_id` names. The resolver receives that
//! reference at construction, and every key read and the lazy-mint use it.
//! See [profile key coordinates](https://github.com/Soneso/stellar-agent-wallet/blob/next/docs/profiles.md#migrate-first)
//! for configuration.
//!
//! The **filename** is the home domain with dots replaced by underscores, so
//! each valid domain has its own file. It only locates the file on disk; the
//! canonical home domain is recovered from the length-prefixed field inside the
//! HMAC-protected header. Listing and the stale-if-error fallback refuse an
//! entry stored under another domain's filename.
//!
//! # Threat model boundary
//!
//! The HMAC defends against **post-fetch local cache tampering**: an attacker
//! with file-write access to the cache directory but without access to the
//! platform keyring cannot forge a valid HMAC tag.  The context label
//! `b"stellar-agent-counterparty/v2/stellar-toml-body\x00"` prevents a tag
//! computed under a different label from verifying under this one.  Embedding
//! `fetched_at` in the HMAC input means `touch -m` does not alter the
//! HMAC-bound timestamp. The resolver ignores `mtime` entirely.
//! First-fetch TOFU, TLS interception, and CT-pinning are out of scope for
//! this module.
//!
//! # Cache reads
//!
//! Reads validate the header and compare HMAC tags in constant time.
//! Listing skips expired entries and fetch times more than five minutes ahead
//! of the host clock. The stale-if-error fallback applies the same clock rule.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use hmac::Hmac;
use sha2::Sha256;
use stellar_agent_core::error::{ValidationError, WalletError};
use stellar_agent_core::profile::owner_key::{self, OwnerKeyContext};
use stellar_agent_core::profile::schema::KeyringEntryRef;
use subtle::ConstantTimeEq as _;

use crate::blocking_task::run_blocking;
#[cfg(any(test, feature = "test-helpers"))]
use crate::counterparty::fetch::build_fetch_client;
use crate::counterparty::fetch::fetch_stellar_toml;
use crate::counterparty::lock::CacheLock;
use crate::counterparty::parser::parse_minimal_sep1;
use crate::counterparty::{CounterpartyError, CounterpartyResolver, StellarTomlBinding};
use crate::keyring::{
    random_secret_32, read_keyring_string, rotate_keyring_secret_32, write_secret_32,
};

/// Default TTL for cached `stellar.toml` entries (1 hour).
pub const DEFAULT_TTL: Duration = Duration::from_secs(3600);

/// HMAC-SHA-256 type alias.
type HmacSha256 = Hmac<Sha256>;

/// Length of the HMAC-SHA-256 tag in bytes.
const HMAC_TAG_LEN: usize = 32;

/// Length of the generated HMAC key in bytes (256 bits).
const HMAC_KEY_LEN: usize = 32;

/// Domain-separation label for the [cache format](crate::counterparty::cache#cache-file-format-v2).
const HMAC_CONTEXT_LABEL: &[u8] = b"stellar-agent-counterparty/v2/stellar-toml-body\x00";

/// Lock file name within the cache directory.
const LOCK_FILE_NAME: &str = ".lock";

/// Mode of the cache directory on Unix: only the owner lists, reads or writes it.
#[cfg(unix)]
const CACHE_DIR_MODE: u32 = 0o700;

/// Cache file extension.
const CACHE_FILE_EXT: &str = ".toml.cache";

// ─────────────────────────────────────────────────────────────────────────────
// StellarTomlResolver
// ─────────────────────────────────────────────────────────────────────────────

/// Production [`CounterpartyResolver`] with HTTPS fetch, HMAC-protected cache,
/// single-writer flock, and atomic write-temp+rename.
///
/// Construct via [`StellarTomlResolver::new`]. The resolver is `Send + Sync`.
///
/// # Cache directory layout
///
/// ```text
/// <cache_dir>/
///   .lock                          ← per-profile advisory flock file
///   circle_com.toml.cache          ← cache entry
///   my-bank_com.toml.cache
///   ...
/// ```
///
/// Entries use the [module's cache format](crate::counterparty::cache#cache-file-format-v2).
///
/// # Thread safety
///
/// Concurrent refreshes and key rotations sharing `cache_dir` compete for the
/// advisory lock. Contention returns [`CounterpartyError::WriterLocked`]
/// immediately.
pub struct StellarTomlResolver {
    /// Profile name that log events carry.
    profile_name: String,
    /// Profile reference shared with the rotation command.
    key_ref: KeyringEntryRef,
    /// Owner coordinates whose public key the cache key must not equal.
    owner: OwnerKeyContext,
    /// Filesystem directory where cache files are stored.
    cache_dir: PathBuf,
    /// Async HTTP client used only by the test-only base-URL fetch path; the
    /// production fetch builds its own per-request pinned client internally.
    #[cfg(any(test, feature = "test-helpers"))]
    http_client: reqwest::Client,
    /// Validity window passed to `cache_expires_at` for resolver bindings.
    ttl: Duration,
    /// Allow HMAC-verified fallback on transient fetch failures within one TTL
    /// past expiry. Disabled by default so callers explicitly opt in.
    stale_if_error: bool,
    /// Optional base URL override for integration tests.
    ///
    /// A wiremock HTTP base URL avoids requiring a TLS endpoint in tests.
    ///
    /// Only compiled under `test` or `test-helpers` feature.
    #[cfg(any(test, feature = "test-helpers"))]
    test_base_url: Option<String>,
}

impl std::fmt::Debug for StellarTomlResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut dbg = f.debug_struct("StellarTomlResolver");
        dbg.field("profile_name", &self.profile_name)
            .field("cache_dir", &self.cache_dir)
            .field("ttl", &self.ttl)
            .field("stale_if_error", &self.stale_if_error);
        #[cfg(any(test, feature = "test-helpers"))]
        dbg.field("test_base_url", &self.test_base_url);
        dbg.finish_non_exhaustive()
    }
}

impl StellarTomlResolver {
    /// Creates a new resolver for the given profile.
    ///
    /// `owner` names every place of the profile's owner public key, which
    /// [`OwnerKeyContext::for_profile`] collects.
    /// Stores `cache_dir` and the caller's `ttl` without validating the directory.
    /// Refresh needs an existing writable directory to acquire its lock and write.
    /// Listing is empty without the directory; an existing one must be enumerable.
    /// Under `test` or `test-helpers`, construction also builds a test HTTP client.
    ///
    /// # Errors
    ///
    /// Under `test` or `test-helpers`, returns [`CounterpartyError::FetchFailed`]
    /// if the test HTTP client cannot be constructed.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use stellar_agent_network::counterparty::cache::StellarTomlResolver;
    ///
    /// use stellar_agent_core::profile::owner_key::OwnerKeyContext;
    /// use stellar_agent_core::profile::schema::KeyringEntryRef;
    /// let key = KeyringEntryRef::default_counterparty_key("default");
    /// let owner = OwnerKeyContext::for_profile_name("default");
    /// let resolver = StellarTomlResolver::new(
    ///     "default", key, owner, "/tmp/cache", Duration::from_secs(3600))
    ///     .expect("resolver construction must succeed");
    /// ```
    pub fn new(
        profile_name: impl Into<String>,
        key_ref: KeyringEntryRef,
        owner: OwnerKeyContext,
        cache_dir: impl Into<PathBuf>,
        ttl: Duration,
    ) -> Result<Self, CounterpartyError> {
        Ok(Self {
            profile_name: profile_name.into(),
            key_ref,
            owner,
            cache_dir: cache_dir.into(),
            #[cfg(any(test, feature = "test-helpers"))]
            http_client: build_fetch_client()?,
            ttl,
            stale_if_error: false,
            #[cfg(any(test, feature = "test-helpers"))]
            test_base_url: None,
        })
    }

    /// Creates a resolver with a caller-provided HTTP client.
    ///
    /// The owner key is the one at the default place of `profile_name`.
    /// Stores the client for the test base-URL path. This constructor leaves
    /// that override unset, so refresh uses the production fetch path.
    /// Available under `test` or `test-helpers` only.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// use std::time::Duration;
    /// use stellar_agent_network::counterparty::cache::StellarTomlResolver;
    ///
    /// let client = reqwest::Client::new();
    /// use stellar_agent_core::profile::schema::KeyringEntryRef;
    /// let key = KeyringEntryRef::default_counterparty_key("default");
    /// let resolver = StellarTomlResolver::with_client(
    ///     "default", key, "/tmp/cache", Duration::from_secs(3600), client);
    /// ```
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn with_client(
        profile_name: impl Into<String>,
        key_ref: KeyringEntryRef,
        cache_dir: impl Into<PathBuf>,
        ttl: Duration,
        http_client: reqwest::Client,
    ) -> Self {
        let profile_name = profile_name.into();
        Self {
            owner: OwnerKeyContext::for_profile_name(&profile_name),
            profile_name,
            key_ref,
            cache_dir: cache_dir.into(),
            http_client,
            ttl,
            stale_if_error: false,
            #[cfg(any(test, feature = "test-helpers"))]
            test_base_url: None,
        }
    }

    /// Configures whether refresh falls back to the cache when its fetch fails.
    ///
    /// A transient [`CounterpartyError::FetchFailed`] permits the domain's
    /// HMAC-verified cache entry until one current TTL past its expiry, inclusive.
    /// An entry whose fetch time lies more than five minutes ahead of the host
    /// clock is not eligible. The returned binding has `stale: true` and is
    /// never written back. Listing filters expired entries, so expired fallback
    /// evidence cannot enter a policy snapshot.
    /// A missing, unverifiable, too-old, or future-dated entry preserves the
    /// fetch error, as does an unavailable cache key. Read errors, owner-key
    /// refusals, and verified bodies that fail to parse propagate in its place.
    /// The default is `false`; callers that opt in inspect [`StellarTomlBinding::stale`].
    ///
    /// Available under `test` or the `test-helpers` feature only.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn with_stale_if_error(mut self, enabled: bool) -> Self {
        self.stale_if_error = enabled;
        self
    }

    /// Creates a resolver that fetches from a custom base URL instead of
    /// `https://<home_domain>`.
    ///
    /// The owner key is the one at the default place of `profile_name`.
    /// Intended for integration tests that use `wiremock`.  The `base_url`
    /// replaces the `https://<home_domain>` prefix so that
    /// `https://testdomain.example/.well-known/stellar.toml` becomes
    /// `<base_url>/.well-known/stellar.toml`.
    /// The supplied client serves this path; refresh still validates the domain.
    ///
    /// Only available under `test` or `test-helpers` feature.
    ///
    /// # Panics
    ///
    /// Never panics.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn with_test_base_url(
        profile_name: impl Into<String>,
        key_ref: KeyringEntryRef,
        cache_dir: impl Into<PathBuf>,
        ttl: Duration,
        http_client: reqwest::Client,
        base_url: impl Into<String>,
    ) -> Self {
        let profile_name = profile_name.into();
        Self {
            owner: OwnerKeyContext::for_profile_name(&profile_name),
            profile_name,
            key_ref,
            cache_dir: cache_dir.into(),
            http_client,
            ttl,
            stale_if_error: false,
            test_base_url: Some(base_url.into()),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// CounterpartyResolver implementation
// ─────────────────────────────────────────────────────────────────────────────

#[async_trait::async_trait]
impl CounterpartyResolver for StellarTomlResolver {
    /// Forces a re-fetch of `https://<home_domain>/.well-known/stellar.toml`.
    ///
    /// Acquires the per-profile flock, fetches, parses, writes the HMAC-
    /// protected cache file via atomic temp+rename, and returns the binding.
    ///
    /// # Errors
    ///
    /// See [`CounterpartyError`] for the variant table.
    ///
    /// # Panics
    ///
    /// Never panics.
    async fn refresh(&self, home_domain: &str) -> Result<StellarTomlBinding, CounterpartyError> {
        // Reject invalid domains and key places before acquiring a filesystem lock.
        crate::counterparty::fetch::validate_home_domain(home_domain)?;
        refuse_reserved_cache_key(&self.key_ref)?;

        // Acquire the single-writer flock.
        let lock_path = self.cache_dir.join(LOCK_FILE_NAME);
        let _lock = CacheLock::acquire(&lock_path)?;

        tracing::debug!(
            home_domain = %home_domain,
            profile = %self.profile_name,
            "counterparty cache refresh started"
        );

        // Fetch the stellar.toml body.
        // In test/test-helpers builds, `test_base_url` may override the base
        // URL so that the fetch targets a wiremock HTTP server instead of the
        // real HTTPS endpoint.
        #[cfg(any(test, feature = "test-helpers"))]
        let body_result = {
            if let Some(ref base_url) = self.test_base_url {
                fetch_with_base_url(home_domain, base_url, &self.http_client).await
            } else {
                fetch_stellar_toml(home_domain).await
            }
        };
        #[cfg(not(any(test, feature = "test-helpers")))]
        let body_result = fetch_stellar_toml(home_domain).await;

        let body = match body_result {
            Ok(body) => body,
            Err(
                err @ CounterpartyError::FetchFailed {
                    transient: true, ..
                },
            ) if self.stale_if_error => {
                if let Some(binding) = self.read_stale_binding(home_domain)? {
                    tracing::warn!(
                        home_domain = %home_domain,
                        profile = %self.profile_name,
                        "counterparty refresh fetch failed; returning stale HMAC-verified cache entry"
                    );
                    return Ok(binding);
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        };

        // Validate the body before loading or creating a cache key.
        let sep1 = parse_minimal_sep1(&body)?;

        // Load (or mint) the HMAC key.
        let hmac_key = load_or_mint_hmac_key(&self.profile_name, &self.key_ref, &self.owner)?;

        // Authenticate the fetch time so file metadata cannot extend freshness.
        let fetched_at = SystemTime::now();
        let fetched_at_unix_s = fetched_at
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let fetched_at_unix_s_i64 = fetched_at_unix_s_to_i64(fetched_at_unix_s);

        let tag = compute_hmac_v2(
            hmac_key.as_ref(),
            home_domain,
            fetched_at_unix_s_i64,
            body.as_bytes(),
        )?;

        let cache_path = cache_file_path(&self.cache_dir, home_domain);
        write_cache_atomic(
            &self.cache_dir,
            &cache_path,
            &tag,
            home_domain,
            fetched_at_unix_s,
            body.as_bytes(),
        )?;

        let expires_at = binding_expires_at(fetched_at, cache_expires_at(fetched_at, self.ttl));

        tracing::debug!(
            home_domain = %home_domain,
            profile = %self.profile_name,
            "counterparty cache refresh complete"
        );

        Ok(StellarTomlBinding {
            home_domain: home_domain.to_owned(),
            fetched_at,
            expires_at,
            stale: false,
            accounts: sep1.accounts,
        })
    }

    /// Returns only live cached bindings for this profile.
    ///
    /// Reads the cache directory, validates each file's HMAC, and returns
    /// verified bindings whose expiry is in the future. The listing logs
    /// an HMAC mismatch at warn and skips the file.
    /// See the [cache operating instructions](https://github.com/Soneso/stellar-agent-wallet/blob/next/docs/cli-reference/stellar-ops.md#stellar-agent-counterparty)
    /// for recovery.
    ///
    /// # Errors
    ///
    /// The [trait method](CounterpartyResolver::list_cached) names them.
    ///
    /// # Panics
    ///
    /// Never panics.
    async fn list_cached(&self) -> Result<Vec<StellarTomlBinding>, CounterpartyError> {
        refuse_reserved_cache_key(&self.key_ref)?;
        if matches!(self.cache_dir.try_exists(), Ok(false)) {
            return Ok(Vec::new());
        }
        let (profile_name, key_ref, owner) = (
            self.profile_name.clone(),
            self.key_ref.clone(),
            self.owner.clone(),
        );
        let loaded = run_blocking("counterparty cache key read", move || {
            load_hmac_key(&profile_name, &key_ref, &owner)
        })
        .await
        .map_err(CounterpartyError::Internal)?;
        // A missing or unavailable key leaves no verifiable listing.
        let hmac_key = match loaded {
            Ok(Some(key)) => key,
            Ok(None) | Err(CounterpartyError::KeyringUnavailable { .. }) => return Ok(Vec::new()),
            Err(other) => return Err(other),
        };

        let read_dir = std::fs::read_dir(&self.cache_dir)
            .map_err(|e| CounterpartyError::Io { kind: e.kind() })?;

        let mut bindings = Vec::new();
        let now = SystemTime::now();

        for entry in read_dir {
            let entry = entry.map_err(|e| CounterpartyError::Io { kind: e.kind() })?;
            let path = entry.path();

            // Only process files matching the *.toml.cache extension.
            let file_name = match path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n.to_owned(),
                None => continue,
            };
            if !file_name.ends_with(CACHE_FILE_EXT) {
                continue;
            }

            // The authenticated header identifies the domain.
            match read_and_verify_cache(&path, hmac_key.as_ref()) {
                Ok((home_domain, body, fetched_at)) => {
                    // Refresh and evict never touch an entry under another filename.
                    if path != cache_file_path(&self.cache_dir, &home_domain) {
                        tracing::debug!(
                            file = %file_name,
                            "counterparty cache entry stored under another filename, skipping"
                        );
                        continue;
                    }
                    let expires_at = cache_expires_at(fetched_at, self.ttl);
                    if is_expired(fetched_at, expires_at, now) {
                        tracing::debug!(
                            file = %file_name,
                            "counterparty cache entry expired, skipping"
                        );
                        continue;
                    }
                    let Ok(body) = String::from_utf8(body) else {
                        tracing::debug!(
                            file = %file_name,
                            "counterparty cache body is not valid UTF-8, skipping"
                        );
                        continue;
                    };
                    // A valid tag does not establish that the body passes SEP-1 validation.
                    let accounts = match parse_minimal_sep1(&body) {
                        Ok(sep1) => sep1.accounts,
                        Err(err) => {
                            tracing::debug!(
                                file = %path.file_name().unwrap_or_default().to_string_lossy(),
                                err = %err,
                                "counterparty cache body failed SEP-1 re-parse — skipping"
                            );
                            continue;
                        }
                    };
                    bindings.push(StellarTomlBinding {
                        home_domain,
                        fetched_at,
                        expires_at: binding_expires_at(fetched_at, expires_at),
                        stale: false,
                        accounts,
                    });
                }
                Err(CounterpartyError::HmacMismatch) => {
                    // HMAC mismatch is operator-relevant (key rotation, on-disk
                    // tamper, or key corruption). Warn so it appears
                    // under the default operator log filter.  Redact to filename-
                    // only to avoid leaking the cache-dir layout.
                    tracing::warn!(
                        file = %path.file_name().unwrap_or_default().to_string_lossy(),
                        "counterparty cache HMAC mismatch — skipping (rotated key or tampered file)"
                    );
                    continue;
                }
                Err(CounterpartyError::CacheInvalid { .. }) => {
                    // Log invalid entries at debug; redact to filename-only to
                    // avoid leaking the cache-dir layout.
                    tracing::debug!(
                        file = %path.file_name().unwrap_or_default().to_string_lossy(),
                        "counterparty cache file invalid — skipping"
                    );
                    continue;
                }
                Err(other) => {
                    // Redact to filename-only to avoid leaking the cache-dir layout.
                    tracing::debug!(
                        file = %path.file_name().unwrap_or_default().to_string_lossy(),
                        err = %other,
                        "counterparty cache file read error — skipping"
                    );
                    continue;
                }
            }
        }

        Ok(bindings)
    }
}

impl StellarTomlResolver {
    fn read_stale_binding(
        &self,
        home_domain: &str,
    ) -> Result<Option<StellarTomlBinding>, CounterpartyError> {
        let hmac_key = match load_hmac_key(&self.profile_name, &self.key_ref, &self.owner) {
            Ok(Some(key)) => key,
            Ok(None) | Err(CounterpartyError::KeyringUnavailable { .. }) => return Ok(None),
            Err(err) => return Err(err),
        };
        let cache_path = cache_file_path(&self.cache_dir, home_domain);
        let (cached_home_domain, body, fetched_at) =
            match read_and_verify_cache(&cache_path, hmac_key.as_ref()) {
                Ok(entry) => entry,
                Err(CounterpartyError::Io {
                    kind: std::io::ErrorKind::NotFound,
                }) => return Ok(None),
                Err(CounterpartyError::HmacMismatch | CounterpartyError::CacheInvalid { .. }) => {
                    return Ok(None);
                }
                Err(err) => return Err(err),
            };
        if cached_home_domain != home_domain {
            return Ok(None);
        }
        let expires_at = cache_expires_at(fetched_at, self.ttl);
        if !stale_fallback_permitted(fetched_at, expires_at, self.ttl, SystemTime::now()) {
            return Ok(None);
        }
        let body_str = String::from_utf8(body).map_err(|_| CounterpartyError::CacheInvalid {
            detail: "cache body is not valid UTF-8".to_owned(),
        })?;
        let sep1 = parse_minimal_sep1(&body_str)?;
        Ok(Some(StellarTomlBinding {
            home_domain: cached_home_domain,
            fetched_at,
            expires_at: binding_expires_at(fetched_at, expires_at),
            stale: true,
            accounts: sep1.accounts,
        }))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Test-only fetch helper (base-URL override for wiremock)
// ─────────────────────────────────────────────────────────────────────────────

/// Fetches `stellar.toml` from a custom base URL (test/test-helpers only).
///
/// Builds the URL as `<base_url>/.well-known/stellar.toml` and reads the body
/// through `crate::http_body::read_capped_response` with `MAX_BODY_BYTES`,
/// as `fetch_stellar_toml` does. It skips the HTTPS enforcement, the domain
/// validation and the content-type check; the caller already validated the
/// domain.
///
/// # Errors
///
/// Returns [`CounterpartyError::FetchFailed`] on any HTTP or body error.
///
/// # Panics
///
/// Never panics.
#[cfg(any(test, feature = "test-helpers"))]
async fn fetch_with_base_url(
    _home_domain: &str,
    base_url: &str,
    http: &reqwest::Client,
) -> Result<String, CounterpartyError> {
    use stellar_agent_core::http_body::CappedBodyError;

    use crate::counterparty::fetch::{MAX_BODY_BYTES, transient_send_error, transient_status};
    use crate::http_body::read_capped_response;

    let url = format!(
        "{}/.well-known/stellar.toml",
        base_url.trim_end_matches('/')
    );
    tracing::debug!(url = %url, "test fetch with base_url override");

    let response = http
        .get(&url)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| CounterpartyError::FetchFailed {
            transient: transient_send_error(&e),
            detail: format!("network error: {}", e.without_url()),
        })?;

    let status = response.status();
    if status != reqwest::StatusCode::OK {
        return Err(CounterpartyError::FetchFailed {
            transient: transient_status(status),
            detail: format!("unexpected HTTP status {}", status.as_u16()),
        });
    }

    let bytes = read_capped_response(MAX_BODY_BYTES, response)
        .await
        .map_err(|e| match e {
            CappedBodyError::TooLarge { .. } => CounterpartyError::FetchFailed {
                transient: false,
                detail: format!("body too large (limit is {MAX_BODY_BYTES} bytes)"),
            },
            CappedBodyError::Read(e) => CounterpartyError::FetchFailed {
                transient: true,
                detail: format!("body read error: {}", e.without_url()),
            },
        })?;

    String::from_utf8(bytes).map_err(|_| CounterpartyError::FetchFailed {
        transient: false,
        detail: "body is not valid UTF-8".to_owned(),
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// HMAC key management
// ─────────────────────────────────────────────────────────────────────────────

/// The profile field that names the place of the cache key.
pub const COUNTERPARTY_KEY_FIELD: &str = "counterparty_cache_key_id";

/// Refuses a cache-key place that belongs to a policy pin, the owner key or the
/// installation. Opens no keyring.
///
/// # Errors
///
/// - [`CounterpartyError::PolicyPinCoordinate`] for a policy pin.
/// - [`CounterpartyError::KeyMatchesOwnerPublicKey`] for the owner namespace.
/// - [`CounterpartyError::InstallationKeyCoordinate`] for the reserved service.
pub fn refuse_reserved_cache_key(key_ref: &KeyringEntryRef) -> Result<(), CounterpartyError> {
    owner_key::refuse_reserved_key_coordinate(key_ref, COUNTERPARTY_KEY_FIELD).map_err(|error| {
        match error {
            WalletError::Validation(ValidationError::PolicyPinCoordinate { .. }) => {
                CounterpartyError::PolicyPinCoordinate
            }
            WalletError::Validation(ValidationError::KeyMatchesOwnerPublicKey { .. }) => {
                CounterpartyError::KeyMatchesOwnerPublicKey
            }
            WalletError::Validation(ValidationError::InstallationKeyCoordinate { .. }) => {
                CounterpartyError::InstallationKeyCoordinate
            }
            other => CounterpartyError::Internal(other),
        }
    })
}

/// Reports a failed key-store operation. The text of `error` is the classified
/// one, so it carries no raw text of the store.
fn keyring_unavailable(error: &WalletError) -> CounterpartyError {
    CounterpartyError::KeyringUnavailable {
        detail: error.to_string(),
    }
}

/// Loads the HMAC key at the profile's counterparty reference, or `None` when
/// the entry does not exist.
///
/// The caller refuses a reserved place first. A key equal to an owner public
/// key of `owner` refuses.
fn load_hmac_key(
    profile_name: &str,
    key_ref: &KeyringEntryRef,
    owner: &OwnerKeyContext,
) -> Result<Option<zeroize::Zeroizing<[u8; HMAC_KEY_LEN]>>, CounterpartyError> {
    let Some(raw) = read_keyring_string(key_ref)
        .map_err(|error| keyring_unavailable(&error))?
        .map(zeroize::Zeroizing::new)
    else {
        return Ok(None);
    };
    let key = base64_decode_key(&raw)?;
    refuse_owner_public_key(profile_name, key.as_ref(), owner)?;
    Ok(Some(key))
}

/// Refuses a loaded cache key equal to an owner public key of `owner`. An
/// owner entry that cannot be read refuses as an unavailable keyring.
fn refuse_owner_public_key(
    profile_name: &str,
    key: &[u8],
    owner: &OwnerKeyContext,
) -> Result<(), CounterpartyError> {
    owner_key::refuse_owner_public_key(key, owner, COUNTERPARTY_KEY_FIELD).map_err(|e| match e {
        WalletError::Validation(ValidationError::KeyMatchesOwnerPublicKey { .. }) => {
            tracing::warn!(
                profile = %profile_name,
                code = %e.code(),
                "counterparty cache key refused"
            );
            CounterpartyError::KeyMatchesOwnerPublicKey
        }
        other => CounterpartyError::KeyringUnavailable {
            detail: format!("the owner key could not be read: {other}"),
        },
    })
}

/// Loads the HMAC key, or stores and returns a fresh one when the entry does
/// not exist.
fn load_or_mint_hmac_key(
    profile_name: &str,
    key_ref: &KeyringEntryRef,
    owner: &OwnerKeyContext,
) -> Result<zeroize::Zeroizing<[u8; HMAC_KEY_LEN]>, CounterpartyError> {
    if let Some(key) = load_hmac_key(profile_name, key_ref, owner)? {
        return Ok(key);
    }
    tracing::info!(
        profile = %profile_name,
        "minting counterparty cache keyring entry"
    );
    let key = random_secret_32();
    write_secret_32(key_ref, &key).map_err(|error| keyring_unavailable(&error))?;
    Ok(key)
}

/// Creates the cache directory and its parents, and restricts the directory to
/// its owner on Unix.
///
/// A failed mode change goes to `log_harden_error` and does not stop the
/// caller: the HMAC tags protect the files whatever the mode.
///
/// # Errors
///
/// The [`std::io::Error`] of a directory that cannot be created.
pub fn create_cache_dir(
    cache_dir: &Path,
    log_harden_error: fn(&std::io::Error),
) -> std::io::Result<()> {
    std::fs::create_dir_all(cache_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(error) =
            std::fs::set_permissions(cache_dir, std::fs::Permissions::from_mode(CACHE_DIR_MODE))
        {
            log_harden_error(&error);
        }
    }
    #[cfg(not(unix))]
    let _ = log_harden_error;
    Ok(())
}

/// Why [`rotate_cache_key`] kept the stored key.
#[derive(Debug, thiserror::Error)]
pub enum CacheKeyRotationError {
    /// The cache directory or its lock refused.
    #[error(transparent)]
    Cache(#[from] CounterpartyError),
    /// The key store refused the new key.
    #[error(transparent)]
    Key(#[from] WalletError),
}

/// Replaces the cache key at `key_ref` while no refresh of `cache_dir` runs.
///
/// A reserved place refuses before the directory, the lock and the keyring.
/// Creates the directory when it is missing, because the lock file lives in it.
/// The lock keeps a refresh from storing an entry under the replaced key.
///
/// # Errors
///
/// - [`CacheKeyRotationError::Cache`] with [`CounterpartyError::WriterLocked`]
///   during a refresh or another rotation, or [`CounterpartyError::Io`] when the
///   directory or the lock file cannot be used.
/// - [`CacheKeyRotationError::Key`] for a refused place or a failed key write.
pub fn rotate_cache_key(
    cache_dir: &Path,
    key_ref: &KeyringEntryRef,
) -> Result<(), CacheKeyRotationError> {
    owner_key::refuse_reserved_key_coordinate(key_ref, COUNTERPARTY_KEY_FIELD)?;
    create_cache_dir(
        cache_dir,
        |error| tracing::debug!(%error, "failed to restrict the cache directory"),
    )
    .map_err(|error| CounterpartyError::Io { kind: error.kind() })?;
    let _lock = CacheLock::acquire(&cache_dir.join(LOCK_FILE_NAME))?;
    rotate_keyring_secret_32(&key_ref.service, &key_ref.account)?;
    Ok(())
}

/// Decodes the stored HMAC key, in URL-safe base64 without padding or in
/// standard base64.
fn base64_decode_key(
    encoded: &str,
) -> Result<zeroize::Zeroizing<[u8; HMAC_KEY_LEN]>, CounterpartyError> {
    use base64::Engine as _;
    let bytes = zeroize::Zeroizing::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(encoded))
            .map_err(|_| CounterpartyError::KeyringUnavailable {
                detail: "keyring entry contains invalid base64".to_owned(),
            })?,
    );
    if bytes.len() != HMAC_KEY_LEN {
        return Err(CounterpartyError::KeyringUnavailable {
            detail: "keyring entry has unexpected length (expected 32 bytes)".to_owned(),
        });
    }
    let mut key = zeroize::Zeroizing::new([0u8; HMAC_KEY_LEN]);
    key.copy_from_slice(&bytes);
    Ok(key)
}

// ─────────────────────────────────────────────────────────────────────────────
// HMAC computation (context-separated, v2 format)
// ─────────────────────────────────────────────────────────────────────────────

/// Computes the tag defined by the [cache format](crate::counterparty::cache#cache-file-format-v2).
///
/// Returns `CacheInvalid` for an invalid HMAC key length or unrepresentable field length.
fn compute_hmac_v2(
    key: &[u8],
    home_domain: &str,
    fetched_at_unix_s: i64,
    body: &[u8],
) -> Result<[u8; HMAC_TAG_LEN], CounterpartyError> {
    use hmac::{KeyInit as _, Mac as _};

    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| CounterpartyError::CacheInvalid {
        detail: "HMAC key length is invalid".to_owned(),
    })?;

    mac.update(HMAC_CONTEXT_LABEL);

    let hd_bytes = home_domain.as_bytes();
    let hd_len = u16::try_from(hd_bytes.len()).map_err(|_| CounterpartyError::CacheInvalid {
        detail: "home_domain length exceeds u16::MAX".to_owned(),
    })?;
    mac.update(&hd_len.to_be_bytes());
    mac.update(hd_bytes);

    mac.update(&fetched_at_unix_s.to_be_bytes());

    let body_len = u32::try_from(body.len()).map_err(|_| CounterpartyError::CacheInvalid {
        detail: "TOML body length exceeds u32::MAX".to_owned(),
    })?;
    mac.update(&body_len.to_be_bytes());
    mac.update(body);

    let tag_generic = mac.finalize().into_bytes();
    let mut tag = [0u8; HMAC_TAG_LEN];
    tag.copy_from_slice(&tag_generic);
    Ok(tag)
}

/// Verifies a stored HMAC tag using constant-time compare.
///
/// Returns `HmacMismatch` on mismatch and propagates tag-computation errors.
/// Uses the [cache format](crate::counterparty::cache#cache-file-format-v2).
fn verify_hmac_v2(
    key: &[u8],
    home_domain: &str,
    fetched_at_unix_s: i64,
    body: &[u8],
    stored_tag: &[u8; HMAC_TAG_LEN],
) -> Result<(), CounterpartyError> {
    let recomputed = compute_hmac_v2(key, home_domain, fetched_at_unix_s, body)?;
    if stored_tag.ct_eq(&recomputed).into() {
        Ok(())
    } else {
        Err(CounterpartyError::HmacMismatch)
    }
}

/// Converts an in-memory UNIX-second timestamp to the v2 cache wire type.
///
/// Saturates seconds above `i64::MAX` before HMAC computation and serialization.
/// This guards against unrepresentable timestamps from clocks or test fixtures.
fn fetched_at_unix_s_to_i64(fetched_at_unix_s: u64) -> i64 {
    i64::try_from(fetched_at_unix_s).unwrap_or_else(|_| {
        tracing::warn!(
            fetched_at = fetched_at_unix_s,
            "cache timestamp exceeds i64::MAX; saturating to i64::MAX"
        );
        i64::MAX
    })
}

/// Converts the v2 cache wire timestamp back to an in-memory `u64`.
///
/// Negative values on disk are clamped to `0` (the UNIX epoch).
/// The HMAC still authenticates the exact signed
/// wire value; this function only controls the `SystemTime` projection after
/// verification succeeds.
fn fetched_at_i64_to_unix_s(fetched_at_unix_s: i64) -> u64 {
    u64::try_from(fetched_at_unix_s.max(0)).unwrap_or(0)
}

/// How far a recorded fetch time may lie ahead of the host clock before reads reject the entry.
const FUTURE_FETCH_TOLERANCE: Duration = Duration::from_secs(300);

/// Portable far-future instant (`9999-12-31T23:59:59Z`) stored in
/// [`StellarTomlBinding::expires_at`] when `fetched_at + ttl` overflows `SystemTime`.
const BINDING_EXPIRES_AT_FALLBACK: Duration = Duration::from_secs(253_402_300_799);

/// Returns true when `fetched_at` lies more than `FUTURE_FETCH_TOLERANCE` after `now`.
///
/// The tolerance limits how far a backward clock correction can extend a cache
/// entry's life.
fn fetched_in_future(fetched_at: SystemTime, now: SystemTime) -> bool {
    cache_expires_at(now, FUTURE_FETCH_TOLERANCE).is_some_and(|limit| fetched_at > limit)
}

/// Returns true when the entry is expired at `now`.
///
/// An entry is expired when `expires_at` is `Some(t)` with `t <= now` (equality
/// counts as expired), or when `fetched_at` lies more than
/// `FUTURE_FETCH_TOLERANCE` after `now`. `None` means the entry never expires.
fn is_expired(fetched_at: SystemTime, expires_at: Option<SystemTime>, now: SystemTime) -> bool {
    expires_at.is_some_and(|exp| exp <= now) || fetched_in_future(fetched_at, now)
}

/// Returns true when the stale-if-error fallback may return the entry at `now`.
///
/// The fallback is permitted while `now` lies at or before one `ttl` past
/// `expires_at` (the deadline itself is permitted; `None` means no expiry), and
/// only when `fetched_at` lies no more than `FUTURE_FETCH_TOLERANCE` after `now`.
fn stale_fallback_permitted(
    fetched_at: SystemTime,
    expires_at: Option<SystemTime>,
    ttl: Duration,
    now: SystemTime,
) -> bool {
    expires_at
        .and_then(|exp| cache_expires_at(exp, ttl))
        .is_none_or(|deadline| now <= deadline)
        && !fetched_in_future(fetched_at, now)
}

/// Computes a cache entry's expiry instant as `fetched_at + ttl`.
///
/// Returns `None` when addition overflows `SystemTime`, meaning the entry never
/// expires.
fn cache_expires_at(fetched_at: SystemTime, ttl: Duration) -> Option<SystemTime> {
    fetched_at.checked_add(ttl)
}

/// Projects an optional expiry instant into a [`SystemTime`] for
/// [`StellarTomlBinding::expires_at`] without panicking on any platform.
fn binding_expires_at(fetched_at: SystemTime, expires_at: Option<SystemTime>) -> SystemTime {
    expires_at.unwrap_or_else(|| {
        SystemTime::UNIX_EPOCH
            .checked_add(BINDING_EXPIRES_AT_FALLBACK)
            .filter(|&fallback| fallback > fetched_at)
            .unwrap_or(fetched_at)
    })
}

/// Converts a non-negative UNIX timestamp into a [`SystemTime`], returning
/// `CacheInvalid` when it exceeds the platform's `SystemTime` range.
fn fetched_at_from_unix_s(fetched_at_unix_s: u64) -> Result<SystemTime, CounterpartyError> {
    SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(fetched_at_unix_s))
        .ok_or_else(|| CounterpartyError::CacheInvalid {
            detail: "cached fetched_at timestamp exceeds platform SystemTime range".to_owned(),
        })
}

// ─────────────────────────────────────────────────────────────────────────────
// Cache file naming
// ─────────────────────────────────────────────────────────────────────────────

/// Returns the cache file path for a given home domain.
///
/// Replaces dots with underscores and appends `.toml.cache`.
/// Valid home domains contain no underscore, so distinct domains, such as
/// `my-bank.com` and `my.bank.com`, have distinct paths.
pub fn cache_file_path(cache_dir: &Path, home_domain: &str) -> PathBuf {
    let sanitised = home_domain.replace('.', "_");
    cache_dir.join(format!("{sanitised}{CACHE_FILE_EXT}"))
}

/// Minimum header size for the [cache format](crate::counterparty::cache#cache-file-format-v2), with a one-byte domain.
const CACHE_HEADER_MIN_LEN: usize = HMAC_TAG_LEN + 2 + 1 + 8 + 4;

/// Maximum header size for the [cache format](crate::counterparty::cache#cache-file-format-v2), with the longest valid domain.
const CACHE_HEADER_MAX_LEN: usize =
    HMAC_TAG_LEN + 2 + stellar_agent_core::counterparty::MAX_HOME_DOMAIN_BYTES + 8 + 4;

/// Maximum cache file size the reader accepts: the longest header and a body
/// of [`MAX_BODY_BYTES`](crate::counterparty::fetch::MAX_BODY_BYTES).
const CACHE_FILE_MAX_LEN: usize = CACHE_HEADER_MAX_LEN + crate::counterparty::fetch::MAX_BODY_BYTES;

// ─────────────────────────────────────────────────────────────────────────────
// Cache I/O
// ─────────────────────────────────────────────────────────────────────────────

/// Writes the [cache format](crate::counterparty::cache#cache-file-format-v2) to `dest_path` through a temporary file in `cache_dir`.
///
/// Replacement is atomic on the same POSIX filesystem.
/// Returns `Io` for filesystem failures or `CacheInvalid` for unrepresentable field lengths.
fn write_cache_atomic(
    cache_dir: &Path,
    dest_path: &Path,
    tag: &[u8; HMAC_TAG_LEN],
    home_domain: &str,
    fetched_at_unix_s: u64,
    body: &[u8],
) -> Result<(), CounterpartyError> {
    use std::io::Write as _;

    // Create the temp file in the same directory as the destination so the
    // rename is on the same filesystem (POSIX rename is atomic same-device).
    let mut tmp = tempfile::NamedTempFile::new_in(cache_dir)
        .map_err(|e| CounterpartyError::Io { kind: e.kind() })?;

    tmp.write_all(tag)
        .map_err(|e| CounterpartyError::Io { kind: e.kind() })?;

    let hd_bytes = home_domain.as_bytes();
    let hd_len = u16::try_from(hd_bytes.len()).map_err(|_| CounterpartyError::CacheInvalid {
        detail: "home_domain length exceeds u16::MAX".to_owned(),
    })?;
    tmp.write_all(&hd_len.to_be_bytes())
        .map_err(|e| CounterpartyError::Io { kind: e.kind() })?;
    tmp.write_all(hd_bytes)
        .map_err(|e| CounterpartyError::Io { kind: e.kind() })?;

    //
    let fetched_at_unix_s_i64 = fetched_at_unix_s_to_i64(fetched_at_unix_s);
    tmp.write_all(&fetched_at_unix_s_i64.to_be_bytes())
        .map_err(|e| CounterpartyError::Io { kind: e.kind() })?;

    let body_len = u32::try_from(body.len()).map_err(|_| CounterpartyError::CacheInvalid {
        detail: "TOML body length exceeds u32::MAX".to_owned(),
    })?;
    tmp.write_all(&body_len.to_be_bytes())
        .map_err(|e| CounterpartyError::Io { kind: e.kind() })?;
    tmp.write_all(body)
        .map_err(|e| CounterpartyError::Io { kind: e.kind() })?;
    tmp.flush()
        .map_err(|e| CounterpartyError::Io { kind: e.kind() })?;

    // Set file permissions to 0o600 on Unix before persisting.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| CounterpartyError::Io { kind: e.kind() })?;
    }

    // Atomic rename: replaces dest_path if it exists.
    tmp.persist(dest_path).map_err(|e| CounterpartyError::Io {
        kind: e.error.kind(),
    })?;

    Ok(())
}

/// Reads the [cache format](crate::counterparty::cache#cache-file-format-v2) and returns authenticated domain, body bytes and fetch time.
///
/// Returns `Io` for read errors, `CacheInvalid` for files over
/// `CACHE_FILE_MAX_LEN` bytes, malformed or truncated headers, invalid
/// domains, bodies over `MAX_BODY_BYTES` or truncated bodies, and
/// `HmacMismatch` for failed authentication.
/// Trailing bytes after the declared body are ignored within the file size limit.
fn read_and_verify_cache(
    path: &Path,
    hmac_key: &[u8],
) -> Result<(String, Vec<u8>, SystemTime), CounterpartyError> {
    let file = std::fs::File::open(path).map_err(|e| CounterpartyError::Io { kind: e.kind() })?;
    let file_bytes = read_cache_bytes(file)?;

    if file_bytes.len() < CACHE_HEADER_MIN_LEN {
        return Err(CounterpartyError::CacheInvalid {
            detail: "cache file is too short to contain the v2 header".to_owned(),
        });
    }

    let (stored_tag_slice, rest) = file_bytes.split_at(HMAC_TAG_LEN);
    let mut stored_tag = [0u8; HMAC_TAG_LEN];
    stored_tag.copy_from_slice(stored_tag_slice);

    if rest.len() < 2 {
        return Err(CounterpartyError::CacheInvalid {
            detail: "cache file truncated at home_domain length field".to_owned(),
        });
    }
    let hd_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
    let rest = &rest[2..];

    if rest.len() < hd_len {
        return Err(CounterpartyError::CacheInvalid {
            detail: "cache file truncated in home_domain bytes".to_owned(),
        });
    }
    let (hd_bytes, rest) = rest.split_at(hd_len);

    // Validate home_domain bytes with the same strict RFC 1035 LDH gate used
    // at fetch time and at on-chain projection.
    let home_domain_str =
        std::str::from_utf8(hd_bytes).map_err(|_| CounterpartyError::CacheInvalid {
            detail: "cached home_domain is not valid UTF-8".to_owned(),
        })?;
    crate::counterparty::fetch::validate_home_domain(home_domain_str).map_err(|_| {
        CounterpartyError::CacheInvalid {
            detail: "home_domain bytes failed RFC 1035 LDH validation".to_owned(),
        }
    })?;
    let home_domain = home_domain_str.to_owned();

    if rest.len() < 8 {
        return Err(CounterpartyError::CacheInvalid {
            detail: "cache file truncated at fetched_at field".to_owned(),
        });
    }
    // SAFETY: we checked rest.len() >= 8 above; the slice-to-array conversion
    // is infallible.  Using a map_err avoids expect_used while preserving the
    // invariant comment.
    let fetched_at_bytes: [u8; 8] =
        rest[..8]
            .try_into()
            .map_err(|_| CounterpartyError::CacheInvalid {
                detail: "fetched_at slice-to-array conversion failed (unreachable)".to_owned(),
            })?;
    let fetched_at_unix_s = i64::from_be_bytes(fetched_at_bytes);
    let rest = &rest[8..];

    if rest.len() < 4 {
        return Err(CounterpartyError::CacheInvalid {
            detail: "cache file truncated at body length field".to_owned(),
        });
    }
    // SAFETY: we checked rest.len() >= 4 above.
    let body_len_bytes: [u8; 4] =
        rest[..4]
            .try_into()
            .map_err(|_| CounterpartyError::CacheInvalid {
                detail: "body_len slice-to-array conversion failed (unreachable)".to_owned(),
            })?;
    let body_len = u32::from_be_bytes(body_len_bytes) as usize;
    let rest = &rest[4..];

    if body_len > crate::counterparty::fetch::MAX_BODY_BYTES {
        return Err(CounterpartyError::CacheInvalid {
            detail: format!(
                "cache body exceeds the limit of {} bytes",
                crate::counterparty::fetch::MAX_BODY_BYTES
            ),
        });
    }

    if rest.len() < body_len {
        return Err(CounterpartyError::CacheInvalid {
            detail: "cache file truncated in TOML body bytes".to_owned(),
        });
    }
    let body = &rest[..body_len];

    verify_hmac_v2(hmac_key, &home_domain, fetched_at_unix_s, body, &stored_tag)?;

    let fetched_at = fetched_at_from_unix_s(fetched_at_i64_to_unix_s(fetched_at_unix_s))?;

    Ok((home_domain, body.to_vec(), fetched_at))
}

/// Reads at most one byte past `CACHE_FILE_MAX_LEN`, so an oversized file is
/// refused without reading the rest of it. File metadata is not consulted, as
/// the file can grow after it is opened.
///
/// Returns `Io` for read errors and `CacheInvalid` for more than
/// `CACHE_FILE_MAX_LEN` bytes.
fn read_cache_bytes(reader: impl std::io::Read) -> Result<Vec<u8>, CounterpartyError> {
    use std::io::Read as _;

    let mut file_bytes = Vec::new();
    reader
        .take(CACHE_FILE_MAX_LEN as u64 + 1)
        .read_to_end(&mut file_bytes)
        .map_err(|e| CounterpartyError::Io { kind: e.kind() })?;
    if file_bytes.len() > CACHE_FILE_MAX_LEN {
        return Err(CounterpartyError::CacheInvalid {
            detail: format!("cache file exceeds the limit of {CACHE_FILE_MAX_LEN} bytes"),
        });
    }
    Ok(file_bytes)
}

/// Reads a cache file, verifies HMAC, parses body, and checks TTL.
///
/// Returns `None` for expired entries or fetch times more than five minutes ahead.
/// Returns `Some((parsed, binding))` for an authenticated, fresh, parseable entry.
///
/// Available under `test` or `test-helpers` for integration test verification.
///
/// # Errors
///
/// Propagates `read_and_verify_cache` errors (`Io`, `CacheInvalid`, `HmacMismatch`)
/// for the [cache format](crate::counterparty::cache#cache-file-format-v2).
/// Invalid body UTF-8 returns `CacheInvalid`.
/// Propagates [`parse_minimal_sep1`] errors (`TomlInvalid`, `KindParseError`).
///
/// # Panics
///
/// Never panics.
#[cfg(any(test, feature = "test-helpers"))]
pub fn read_cache_entry(
    path: &Path,
    hmac_key: &[u8],
    ttl: Duration,
) -> Result<Option<(crate::counterparty::parser::MinimalSep1, StellarTomlBinding)>, CounterpartyError>
{
    let (home_domain, body, fetched_at) = read_and_verify_cache(path, hmac_key)?;

    let expires_at = cache_expires_at(fetched_at, ttl);

    if is_expired(fetched_at, expires_at, SystemTime::now()) {
        // Entry has expired; caller should re-fetch.
        return Ok(None);
    }

    let body_str = String::from_utf8(body).map_err(|_| CounterpartyError::CacheInvalid {
        detail: "cache body is not valid UTF-8".to_owned(),
    })?;

    // home_domain is recovered from the HMAC-protected body header, not the filename.
    let parsed = parse_minimal_sep1(&body_str)?;

    let binding = StellarTomlBinding {
        home_domain,
        fetched_at,
        expires_at: binding_expires_at(fetched_at, expires_at),
        stale: false,
        accounts: parsed.accounts.clone(),
    };

    Ok(Some((parsed, binding)))
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use crate::counterparty::{CounterpartyCacheSnapshot, resolver_for_profile};
    use keyring_core::Entry as KeyringEntry;
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_test_support::keyring_mock;
    use tempfile::TempDir;

    fn owner_of(profile_name: &str) -> OwnerKeyContext {
        OwnerKeyContext::for_profile_name(profile_name)
    }

    /// The form in which the key store holds a cache key.
    fn base64_encode_key(key: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key)
    }

    // ── HMAC helpers (v2 context-separated format with fetched_at) ──────────

    const TEST_FETCHED_AT: u64 = 1_777_552_496; // 2026-04-30T12:34:56Z

    #[test]
    fn hmac_v2_compute_and_verify_round_trip() {
        let key = [0xAB_u8; 32];
        let body = b"stellar.toml body bytes";
        let tag = compute_hmac_v2(
            &key,
            "circle.com",
            fetched_at_unix_s_to_i64(TEST_FETCHED_AT),
            body,
        )
        .unwrap();
        assert!(
            verify_hmac_v2(
                &key,
                "circle.com",
                fetched_at_unix_s_to_i64(TEST_FETCHED_AT),
                body,
                &tag
            )
            .is_ok()
        );
    }

    #[test]
    fn hmac_v2_verify_wrong_key_returns_mismatch() {
        let key1 = [0xAB_u8; 32];
        let key2 = [0xCD_u8; 32];
        let body = b"stellar.toml body bytes";
        let tag = compute_hmac_v2(
            &key1,
            "circle.com",
            fetched_at_unix_s_to_i64(TEST_FETCHED_AT),
            body,
        )
        .unwrap();
        assert!(matches!(
            verify_hmac_v2(
                &key2,
                "circle.com",
                fetched_at_unix_s_to_i64(TEST_FETCHED_AT),
                body,
                &tag
            ),
            Err(CounterpartyError::HmacMismatch)
        ));
    }

    #[test]
    fn hmac_v2_verify_corrupted_body_returns_mismatch() {
        let key = [0xAB_u8; 32];
        let body = b"stellar.toml body bytes";
        let tag = compute_hmac_v2(
            &key,
            "circle.com",
            fetched_at_unix_s_to_i64(TEST_FETCHED_AT),
            body,
        )
        .unwrap();
        let mut corrupted = body.to_vec();
        corrupted[0] ^= 0xFF;
        assert!(matches!(
            verify_hmac_v2(
                &key,
                "circle.com",
                fetched_at_unix_s_to_i64(TEST_FETCHED_AT),
                &corrupted,
                &tag
            ),
            Err(CounterpartyError::HmacMismatch)
        ));
    }

    /// Tags computed under a different home_domain must not verify.
    #[test]
    fn hmac_v2_different_home_domain_returns_mismatch() {
        let key = [0xAB_u8; 32];
        let body = b"VERSION = \"2.0.0\"";
        let tag = compute_hmac_v2(
            &key,
            "circle.com",
            fetched_at_unix_s_to_i64(TEST_FETCHED_AT),
            body,
        )
        .unwrap();
        assert!(matches!(
            verify_hmac_v2(
                &key,
                "evil.com",
                fetched_at_unix_s_to_i64(TEST_FETCHED_AT),
                body,
                &tag
            ),
            Err(CounterpartyError::HmacMismatch)
        ));
    }

    /// A tag verified with a different fetched_at must not pass,
    /// preventing TTL-replay via `touch -m`.
    #[test]
    fn hmac_v2_different_fetched_at_returns_mismatch() {
        let key = [0xAB_u8; 32];
        let body = b"VERSION = \"2.0.0\"";
        let tag = compute_hmac_v2(
            &key,
            "circle.com",
            fetched_at_unix_s_to_i64(TEST_FETCHED_AT),
            body,
        )
        .unwrap();
        // Attempt to verify with a different timestamp (simulate touch -m).
        let tampered_ts = fetched_at_unix_s_to_i64(TEST_FETCHED_AT + 7200); // +2 hours
        assert!(matches!(
            verify_hmac_v2(&key, "circle.com", tampered_ts, body, &tag),
            Err(CounterpartyError::HmacMismatch)
        ));
    }

    /// A tag with a different context label and omitted timestamp must not verify.
    #[test]
    fn hmac_v2_v1_label_tag_returns_mismatch() {
        let key = [0xAB_u8; 32];
        let body = b"VERSION = \"2.0.0\"";
        // Compute a tag using the v1 label (without fetched_at).
        use hmac::{KeyInit as _, Mac as _};
        let mut mac = HmacSha256::new_from_slice(&key).unwrap();
        mac.update(b"stellar-agent-counterparty/v1/stellar-toml-body\x00");
        mac.update(&(10u16).to_be_bytes()); // len("circle.com")
        mac.update(b"circle.com");
        mac.update(&(body.len() as u32).to_be_bytes());
        mac.update(body);
        let fake_tag_bytes = mac.finalize().into_bytes();
        let mut fake_tag = [0u8; HMAC_TAG_LEN];
        fake_tag.copy_from_slice(&fake_tag_bytes);
        assert!(matches!(
            verify_hmac_v2(
                &key,
                "circle.com",
                fetched_at_unix_s_to_i64(TEST_FETCHED_AT),
                body,
                &fake_tag
            ),
            Err(CounterpartyError::HmacMismatch)
        ));
    }

    // ── Cache file I/O ───────────────────────────────────────────────────────

    #[test]
    fn write_and_read_cache_round_trip() {
        let dir = TempDir::new().unwrap();
        let key = [0xAB_u8; 32];
        let home_domain = "circle.com";
        let body = b"VERSION = \"2.0.0\"";
        let tag = compute_hmac_v2(
            &key,
            home_domain,
            fetched_at_unix_s_to_i64(TEST_FETCHED_AT),
            body,
        )
        .unwrap();

        let path = dir.path().join("circle_com.toml.cache");
        write_cache_atomic(dir.path(), &path, &tag, home_domain, TEST_FETCHED_AT, body).unwrap();

        let (recovered_domain, read_body, fetched_at) = read_and_verify_cache(&path, &key).unwrap();
        assert_eq!(read_body, body);
        assert_eq!(recovered_domain, home_domain);
        // fetched_at is HMAC-bound and must match what was written.
        let expected_ts = SystemTime::UNIX_EPOCH + Duration::from_secs(TEST_FETCHED_AT);
        assert_eq!(
            fetched_at, expected_ts,
            "fetched_at must be recovered from HMAC-protected header"
        );

        // Mutating the file mtime forward must not change the recovered fetched_at.
        let shifted_mtime = expected_ts + Duration::from_secs(7_200);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(shifted_mtime)
            .unwrap();
        let (_, _, fetched_at_after_touch) = read_and_verify_cache(&path, &key).unwrap();
        assert_eq!(
            fetched_at_after_touch, expected_ts,
            "fetched_at must come from HMAC-protected body, not file mtime"
        );
    }

    /// A hyphenated domain round-trips through the authenticated header.
    #[test]
    fn hyphenated_domain_round_trips_correctly() {
        let dir = TempDir::new().unwrap();
        let key = [0xAB_u8; 32];
        let home_domain = "sub-domain.com";
        let body = b"VERSION = \"2.0.0\"";
        let tag = compute_hmac_v2(
            &key,
            home_domain,
            fetched_at_unix_s_to_i64(TEST_FETCHED_AT),
            body,
        )
        .unwrap();
        let path = cache_file_path(dir.path(), home_domain);
        write_cache_atomic(dir.path(), &path, &tag, home_domain, TEST_FETCHED_AT, body).unwrap();
        let (recovered_domain, _, _) = read_and_verify_cache(&path, &key).unwrap();
        assert_eq!(
            recovered_domain, home_domain,
            "hyphenated domain must round-trip via body header, not filename"
        );
    }

    #[test]
    fn read_cache_hmac_mismatch_on_flipped_byte() {
        let dir = TempDir::new().unwrap();
        let key = [0xAB_u8; 32];
        let home_domain = "circle.com";
        let body = b"VERSION = \"2.0.0\"";
        let tag = compute_hmac_v2(
            &key,
            home_domain,
            fetched_at_unix_s_to_i64(TEST_FETCHED_AT),
            body,
        )
        .unwrap();

        let path = dir.path().join("circle_com.toml.cache");
        write_cache_atomic(dir.path(), &path, &tag, home_domain, TEST_FETCHED_AT, body).unwrap();

        // Flip a byte in the TOML body region of the stored file.
        let mut file_bytes = std::fs::read(&path).unwrap();
        // v2 body starts after: tag(32) + u16_hd_len(2) + hd_bytes + i64_fetched_at(8) +
        //                        u32_body_len(4).  "circle.com" = 10 bytes.
        let body_start = HMAC_TAG_LEN + 2 + home_domain.len() + 8 + 4;
        file_bytes[body_start] ^= 0xFF;
        std::fs::write(&path, &file_bytes).unwrap();

        let result = read_and_verify_cache(&path, &key);
        assert!(
            matches!(result, Err(CounterpartyError::HmacMismatch)),
            "expected HmacMismatch, got: {result:?}"
        );
    }

    #[test]
    fn read_cache_too_short_returns_cache_invalid() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("circle_com.toml.cache");
        // Write fewer than CACHE_HEADER_MIN_LEN bytes.
        std::fs::write(&path, [0u8; 10]).unwrap();
        let key = [0xAB_u8; 32];
        let result = read_and_verify_cache(&path, &key);
        assert!(
            matches!(result, Err(CounterpartyError::CacheInvalid { .. })),
            "expected CacheInvalid, got: {result:?}"
        );
    }

    /// The longest valid home domain: four labels of 63, 63, 63 and 63 bytes.
    fn longest_home_domain() -> String {
        ["a", "b", "c", "d"].map(|c| c.repeat(63)).join(".")
    }

    /// Writes an entry for `home_domain` sealed under `key`, then appends `trailing` bytes.
    fn write_entry(
        dir: &Path,
        home_domain: &str,
        key: &[u8],
        fetched_at: u64,
        body: &[u8],
        trailing: usize,
    ) -> PathBuf {
        let tag =
            compute_hmac_v2(key, home_domain, fetched_at_unix_s_to_i64(fetched_at), body).unwrap();
        let path = cache_file_path(dir, home_domain);
        write_cache_atomic(dir, &path, &tag, home_domain, fetched_at, body).unwrap();
        if trailing > 0 {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            file.write_all(&vec![b'#'; trailing]).unwrap();
        }
        path
    }

    #[test]
    fn oversized_cache_body_returns_cache_invalid() {
        let dir = TempDir::new().unwrap();
        let key = [0xAB_u8; 32];
        let body = vec![b'a'; crate::counterparty::fetch::MAX_BODY_BYTES + 1];
        for (label, sealing_key) in [("valid tag", [0xAB_u8; 32]), ("invalid tag", [0xCD_u8; 32])] {
            let path = write_entry(
                dir.path(),
                "circle.com",
                &sealing_key,
                TEST_FETCHED_AT,
                &body,
                0,
            );
            let result = read_and_verify_cache(&path, &key);
            assert!(
                matches!(result, Err(CounterpartyError::CacheInvalid { .. })),
                "{label}: expected CacheInvalid, got: {result:?}"
            );
        }
    }

    #[test]
    fn cache_body_at_limit_round_trips() {
        let dir = TempDir::new().unwrap();
        let key = [0xAB_u8; 32];
        let home_domain = longest_home_domain();
        let body = vec![b'a'; crate::counterparty::fetch::MAX_BODY_BYTES];
        // The cache file name would carry the whole domain and pass the
        // 255-byte file name limit, so the entry is written under a short name.
        let tag = compute_hmac_v2(
            &key,
            &home_domain,
            fetched_at_unix_s_to_i64(TEST_FETCHED_AT),
            &body,
        )
        .unwrap();
        let path = dir.path().join("longest.toml.cache");
        write_cache_atomic(
            dir.path(),
            &path,
            &tag,
            &home_domain,
            TEST_FETCHED_AT,
            &body,
        )
        .unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            CACHE_FILE_MAX_LEN as u64
        );

        let (recovered_domain, read_body, fetched_at) = read_and_verify_cache(&path, &key).unwrap();
        assert_eq!(read_body, body);
        assert_eq!(recovered_domain, home_domain);
        assert_eq!(
            fetched_at,
            SystemTime::UNIX_EPOCH + Duration::from_secs(TEST_FETCHED_AT)
        );
    }

    #[test]
    fn oversized_cache_file_with_short_declared_body_is_rejected() {
        let dir = TempDir::new().unwrap();
        let key = [0xAB_u8; 32];
        let body = b"VERSION = \"2.0.0\"";
        let header_len = HMAC_TAG_LEN + 2 + "circle.com".len() + 8 + 4;
        let trailing = CACHE_FILE_MAX_LEN + 1 - header_len - body.len();
        let path = write_entry(
            dir.path(),
            "circle.com",
            &key,
            TEST_FETCHED_AT,
            body,
            trailing,
        );
        let result = read_and_verify_cache(&path, &key);
        assert!(
            matches!(result, Err(CounterpartyError::CacheInvalid { .. })),
            "expected CacheInvalid, got: {result:?}"
        );

        // An endless source ends the read one byte past the limit.
        let result = read_cache_bytes(std::io::repeat(b'#'));
        assert!(
            matches!(result, Err(CounterpartyError::CacheInvalid { .. })),
            "expected CacheInvalid, got: {result:?}"
        );
    }

    /// A cache file with a control character in the home_domain must fail with
    /// `CacheInvalid` (strict RFC 1035 LDH gate at cache-read).
    #[test]
    fn control_char_in_cached_home_domain_returns_cache_invalid() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("bad_domain.toml.cache");
        // Craft a file with "circle\x00.com" as the home_domain; bypass validation
        // by writing raw bytes directly.  The cache-read path must reject it.
        let bad_domain = b"circle\x00.com"; // 11 bytes, contains NUL
        let key = [0xAB_u8; 32];
        let body = b"VERSION = \"2.0.0\"";
        // Domain validation precedes HMAC verification.
        let tag = compute_hmac_v2(
            &key,
            "circle.com",
            fetched_at_unix_s_to_i64(TEST_FETCHED_AT),
            body,
        )
        .unwrap();
        // Write the v2 header manually with the bad domain.
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&tag);
        let hd_len = bad_domain.len() as u16;
        buf.extend_from_slice(&hd_len.to_be_bytes());
        buf.extend_from_slice(bad_domain);
        buf.extend_from_slice(&fetched_at_unix_s_to_i64(TEST_FETCHED_AT).to_be_bytes());
        let body_len = body.len() as u32;
        buf.extend_from_slice(&body_len.to_be_bytes());
        buf.extend_from_slice(body);
        std::fs::write(&path, &buf).unwrap();

        let result = read_and_verify_cache(&path, &key);
        assert!(
            matches!(result, Err(CounterpartyError::CacheInvalid { .. })),
            "NUL in cached home_domain must return CacheInvalid, got: {result:?}"
        );
    }

    /// The v2 wire timestamp is `i64`, so write saturation must be explicit
    /// rather than relying on `as` wraparound.
    #[test]
    fn write_cache_saturates_fetched_at_above_i64_max() {
        let dir = TempDir::new().unwrap();
        let key = [0xAB_u8; 32];
        let home_domain = "circle.com";
        let body = b"VERSION = \"2.0.0\"";
        let tag = compute_hmac_v2(&key, home_domain, i64::MAX, body).unwrap();
        let path = dir.path().join("circle_com.toml.cache");

        write_cache_atomic(dir.path(), &path, &tag, home_domain, u64::MAX, body).unwrap();

        let file_bytes = std::fs::read(&path).unwrap();
        let ts_start = HMAC_TAG_LEN + 2 + home_domain.len();
        let ts_end = ts_start + 8;
        assert_eq!(
            &file_bytes[ts_start..ts_end],
            i64::MAX.to_be_bytes().as_slice(),
            "u64 timestamps above i64::MAX must saturate on the v2 wire"
        );
    }

    /// Authenticated negative on-disk timestamps are projected as UNIX_EPOCH
    /// rather than wrapping to a huge future time.
    #[test]
    fn read_cache_clamps_negative_fetched_at_to_epoch() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("circle_com.toml.cache");
        let key = [0xAB_u8; 32];
        let home_domain = "circle.com";
        let body = b"VERSION = \"2.0.0\"";
        let fetched_at_unix_s = i64::MIN;
        let tag = compute_hmac_v2(&key, home_domain, fetched_at_unix_s, body).unwrap();

        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&tag);
        let hd_len = u16::try_from(home_domain.len()).unwrap();
        buf.extend_from_slice(&hd_len.to_be_bytes());
        buf.extend_from_slice(home_domain.as_bytes());
        buf.extend_from_slice(&fetched_at_unix_s.to_be_bytes());
        let body_len = u32::try_from(body.len()).unwrap();
        buf.extend_from_slice(&body_len.to_be_bytes());
        buf.extend_from_slice(body);
        std::fs::write(&path, &buf).unwrap();

        let (_, read_body, fetched_at) = read_and_verify_cache(&path, &key).unwrap();
        assert_eq!(read_body, body);
        assert_eq!(
            fetched_at,
            SystemTime::UNIX_EPOCH,
            "negative authenticated timestamps must clamp to UNIX_EPOCH"
        );
    }

    // ── File naming ──────────────────────────────────────────────────────────

    #[test]
    fn cache_file_path_sanitises_dots() {
        let dir = PathBuf::from("/tmp");
        let path = cache_file_path(&dir, "circle.com");
        assert_eq!(
            path.file_name().unwrap().to_str().unwrap(),
            "circle_com.toml.cache"
        );
    }

    #[test]
    fn cache_file_path_separates_dot_and_hyphen_domains() {
        let dir = PathBuf::from("/tmp");
        assert_eq!(
            cache_file_path(&dir, "my-bank.com"),
            dir.join("my-bank_com.toml.cache")
        );
        assert_eq!(
            cache_file_path(&dir, "my.bank.com"),
            dir.join("my_bank_com.toml.cache")
        );
    }

    /// No failure of the key store puts its raw text into the error or the log,
    /// for the open, the read and the write of the cache key.
    #[test]
    #[serial_test::serial]
    fn key_store_failures_leave_no_raw_text() {
        const RAW: &str = "raw-store-text-sentinel";
        let raw = || keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other(RAW)));
        let profile_name = "sensitive-profile-244";
        let key_ref = KeyringEntryRef::default_counterparty_key(profile_name);
        let owner = owner_of(profile_name);
        let mut errors = Vec::new();
        let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
            keyring_mock::install().unwrap();
            keyring_mock::inject_error(&key_ref.service, &key_ref.account, raw()).unwrap();
            errors.push(load_hmac_key(profile_name, &key_ref, &owner).unwrap_err());
            keyring_mock::inject_error(&key_ref.service, &key_ref.account, raw()).unwrap();
            errors.push(load_or_mint_hmac_key(profile_name, &key_ref, &owner).unwrap_err());

            set_cache_key_value(profile_name, &base64_encode_key(&OWNER_KEY));
            let owner_ref = owner_coordinate(profile_name);
            keyring_mock::inject_error(&owner_ref.service, &owner_ref.account, raw()).unwrap();
            errors.push(load_hmac_key(profile_name, &key_ref, &owner).unwrap_err());

            keyring_mock::install_with_write_error(&key_ref.service, &key_ref.account, None, raw())
                .unwrap();
            errors.push(load_or_mint_hmac_key(profile_name, &key_ref, &owner).unwrap_err());

            let _cleared = keyring_mock::DefaultStoreGuard::cleared();
            errors.push(load_hmac_key(profile_name, &key_ref, &owner).unwrap_err());
        });
        assert!(!logs.contains(RAW), "{logs}");
        for error in errors {
            assert!(
                matches!(error, CounterpartyError::KeyringUnavailable { .. }),
                "{error:?}"
            );
            let text = error.to_string();
            assert!(!text.contains(RAW), "{text}");
            assert!(!text.contains(profile_name), "{text}");
        }
    }

    /// The reserved places of the cache key of `profile_name`, each with the
    /// code and the text of its refusal.
    fn reserved_places(profile_name: &str) -> [(KeyringEntryRef, &'static str, &'static str); 3] {
        [
            (
                KeyringEntryRef::new("custom", "default-PoLiCy-PiN"),
                "validation.policy_pin_coordinate",
                "`counterparty_cache_key_id` names a policy pin; a policy pin changes only through a verified policy load",
            ),
            (
                owner_coordinate(profile_name),
                "validation.key_matches_owner_public_key",
                "the key for `counterparty_cache_key_id` is an owner public key or sits in the owner key namespace",
            ),
            (
                KeyringEntryRef::new("StElLaR-AgEnT-ToOlSeTs", "pin-key"),
                "validation.installation_key_coordinate",
                "`counterparty_cache_key_id` names the reserved service `stellar-agent-toolsets` (validation.installation_key_coordinate)",
            ),
        ]
    }

    /// A rotation refuses each reserved place before it creates the directory
    /// or the lock file, and keeps the entry there.
    #[test]
    #[serial_test::serial]
    fn a_rotation_refuses_every_reserved_key_place_first() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let cache_dir = dir.path().join("counterparty");
        for (place, code, _) in reserved_places("reserved-rotation") {
            let entry = KeyringEntry::new(&place.service, &place.account).unwrap();
            entry.set_password("untouched").unwrap();
            let error = rotate_cache_key(&cache_dir, &place).unwrap_err();
            assert!(
                matches!(&error, CacheKeyRotationError::Key(e) if e.code() == code
                    && e.to_string().contains(COUNTERPARTY_KEY_FIELD)),
                "{error:?}"
            );
            assert!(!cache_dir.exists());
            assert_eq!(entry.get_password().unwrap(), "untouched");
        }
    }

    /// Listing and refresh refuse each reserved place of the cache key with one
    /// error before they open the keyring, also without a cache directory. A
    /// policy evaluation then gets no snapshot.
    #[tokio::test]
    #[serial_test::serial]
    async fn listing_and_refresh_refuse_every_reserved_key_place() {
        keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let name = "reserved-place";
        for (place, _, text) in reserved_places(name) {
            let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
            profile.counterparty_cache_key_id = place.clone();
            let resolver = resolver_for_profile(&profile);
            let opened = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let _count = keyring_mock::count_entry_constructions(
                &place.service,
                &place.account,
                opened.clone(),
            );
            for error in [
                resolver.list_cached().await.unwrap_err(),
                resolver.refresh("circle.com").await.unwrap_err(),
                CounterpartyCacheSnapshot::from_resolver(&*resolver)
                    .await
                    .unwrap_err(),
            ] {
                assert_eq!(error.to_string(), text);
            }
            assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 0);
        }
    }

    /// The owner key at the place `policy_owner_key_id` names refuses as cache
    /// key, not only the one at the default place of the profile name.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_owner_key_at_a_custom_place_refuses_as_cache_key() {
        keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let name = "custom-owner";
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
        profile.policy_owner_key_id.account = "second".to_owned();
        let owner = &profile.policy_owner_key_id;
        KeyringEntry::new(&owner.service, &owner.account)
            .unwrap()
            .set_password(&owner_key::encode_owner_public_key(&OWNER_KEY))
            .unwrap();
        set_cache_key_value(name, &base64_encode_key(&OWNER_KEY));
        std::fs::create_dir_all(
            stellar_agent_core::profile::schema::default_counterparty_cache_dir(name).unwrap(),
        )
        .unwrap();

        let listed = resolver_for_profile(&profile).list_cached().await;
        assert!(
            matches!(listed, Err(CounterpartyError::KeyMatchesOwnerPublicKey)),
            "{listed:?}"
        );
    }

    /// The key read of a listing leaves the only worker free while the key store
    /// waits for a password.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_waiting_key_read_leaves_the_worker_free() {
        let name = "waiting-listing";
        let key_ref = KeyringEntryRef::default_counterparty_key(name);
        let waiting = crate::blocking_task::tests::WaitingRead::install(&key_ref);
        let dir = TempDir::new().unwrap();
        let resolver =
            StellarTomlResolver::new(name, key_ref, owner_of(name), dir.path(), DEFAULT_TTL)
                .unwrap();
        let listed = waiting.run(resolver.list_cached()).await;
        assert!(listed.unwrap().is_empty());
    }

    /// A rotation creates the cache directory and refuses while a refresh holds
    /// the lock, without writing the key. A failed key write stays a key error.
    #[test]
    #[serial_test::serial]
    fn a_rotation_excludes_a_refresh_and_keeps_key_errors_apart() {
        let key_ref = KeyringEntryRef::default_counterparty_key("rotation-lock");
        let dir = TempDir::new().unwrap();
        let cache_dir = dir.path().join("counterparty").join("rotation-lock");
        keyring_mock::install().unwrap();
        rotate_cache_key(&cache_dir, &key_ref).unwrap();
        let first = cache_key_value("rotation-lock");
        assert!(first.is_some());

        let lock = CacheLock::acquire(&cache_dir.join(LOCK_FILE_NAME)).unwrap();
        assert!(matches!(
            rotate_cache_key(&cache_dir, &key_ref),
            Err(CacheKeyRotationError::Cache(
                CounterpartyError::WriterLocked
            ))
        ));
        assert!(cache_key_value("rotation-lock") == first);
        drop(lock);

        keyring_mock::inject_no_logon_session(&key_ref.service, &key_ref.account).unwrap();
        let error = rotate_cache_key(&cache_dir, &key_ref).unwrap_err();
        assert!(
            matches!(&error, CacheKeyRotationError::Key(e)
                if e.code() == "auth.keyring_interactive_session_required"),
            "{error:?}"
        );
    }

    // ── Owner key refusals ───────────────────────────────────────────────────

    const OWNER_KEY: [u8; HMAC_KEY_LEN] = [0x5c; HMAC_KEY_LEN];

    fn owner_coordinate(
        profile_name: &str,
    ) -> stellar_agent_core::profile::schema::KeyringEntryRef {
        stellar_agent_core::profile::schema::KeyringEntryRef::default_owner_key(profile_name)
    }

    /// Stores the owner public key in the older form at the profile's owner
    /// coordinate.
    fn plant_older_form_owner(profile_name: &str) {
        use base64::Engine as _;
        let owner = owner_coordinate(profile_name);
        KeyringEntry::new(&owner.service, &owner.account)
            .unwrap()
            .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(OWNER_KEY))
            .unwrap();
    }

    fn set_cache_key_value(profile_name: &str, value: &str) {
        KeyringEntry::new(
            &KeyringEntryRef::default_counterparty_key(profile_name).service,
            "default",
        )
        .unwrap()
        .set_password(value)
        .unwrap();
    }

    fn cache_key_value(profile_name: &str) -> Option<String> {
        KeyringEntry::new(
            &KeyringEntryRef::default_counterparty_key(profile_name).service,
            "default",
        )
        .unwrap()
        .get_password()
        .ok()
    }

    /// A cache entry sealed under a cache key equal to the owner public key is
    /// not returned by the listing or by the stale read. The control shows the
    /// same entry is returned while no owner entry exists.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_cache_entry_sealed_under_the_owner_key_is_not_returned() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring init");
        let profile_name = "owner-sealed";
        set_cache_key_value(profile_name, &base64_encode_key(&OWNER_KEY));
        let dir = TempDir::new().unwrap();
        let home_domain = "circle.com";
        let body = b"VERSION = \"2.0.0\"\nACCOUNTS = [\"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY\"]\n";
        let fetched_at = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let tag = compute_hmac_v2(
            &OWNER_KEY,
            home_domain,
            fetched_at_unix_s_to_i64(fetched_at),
            body,
        )
        .unwrap();
        let path = cache_file_path(dir.path(), home_domain);
        write_cache_atomic(dir.path(), &path, &tag, home_domain, fetched_at, body).unwrap();
        let resolver = StellarTomlResolver::new(
            profile_name,
            KeyringEntryRef::default_counterparty_key(profile_name),
            owner_of(profile_name),
            dir.path(),
            Duration::from_secs(3600),
        )
        .unwrap();

        assert_eq!(
            resolver.list_cached().await.unwrap().len(),
            1,
            "with no owner entry the sealed entry is returned"
        );
        assert!(resolver.read_stale_binding(home_domain).unwrap().is_some());

        plant_older_form_owner(profile_name);
        assert!(matches!(
            resolver.list_cached().await,
            Err(CounterpartyError::KeyMatchesOwnerPublicKey)
        ));
        assert!(matches!(
            resolver.read_stale_binding(home_domain),
            Err(CounterpartyError::KeyMatchesOwnerPublicKey)
        ));

        // Without the directory, listing returns before it reads the key.
        std::fs::remove_dir_all(dir.path()).unwrap();
        assert!(resolver.list_cached().await.unwrap().is_empty());
    }

    /// Listing returns the valid entry and skips an authenticated, unexpired
    /// entry whose trailing bytes take its file past `CACHE_FILE_MAX_LEN`.
    #[tokio::test]
    #[serial_test::serial]
    async fn listing_skips_oversized_cache_entries() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring init");
        let profile_name = "oversized-listing";
        let key = [0x11_u8; HMAC_KEY_LEN];
        set_cache_key_value(profile_name, &base64_encode_key(&key));
        let dir = TempDir::new().unwrap();
        let body = b"VERSION = \"2.0.0\"\nACCOUNTS = [\"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY\"]\n";
        let fetched_at = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        write_entry(dir.path(), "circle.com", &key, fetched_at, body, 0);
        write_entry(
            dir.path(),
            "oversized.example",
            &key,
            fetched_at,
            body,
            CACHE_FILE_MAX_LEN,
        );
        let resolver = StellarTomlResolver::new(
            profile_name,
            KeyringEntryRef::default_counterparty_key(profile_name),
            owner_of(profile_name),
            dir.path(),
            Duration::from_secs(3600),
        )
        .unwrap();

        let domains: Vec<String> = resolver
            .list_cached()
            .await
            .unwrap()
            .into_iter()
            .map(|binding| binding.home_domain)
            .collect();
        assert_eq!(domains, ["circle.com"]);
    }

    /// Listing skips an authenticated, unexpired entry stored under another
    /// domain's filename and returns it from its own path.
    #[tokio::test]
    #[serial_test::serial]
    async fn listing_skips_an_entry_under_another_domains_filename() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring init");
        let profile_name = "misplaced-listing";
        let key = [0x11_u8; HMAC_KEY_LEN];
        set_cache_key_value(profile_name, &base64_encode_key(&key));
        let dir = TempDir::new().unwrap();
        let fetched_at = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        write_entry(
            dir.path(),
            "my-bank.com",
            &key,
            fetched_at,
            b"VERSION = \"2.0.0\"\n",
            0,
        );
        let own_path = cache_file_path(dir.path(), "my-bank.com");
        let other_path = cache_file_path(dir.path(), "my.bank.com");
        std::fs::rename(&own_path, &other_path).unwrap();
        let resolver = StellarTomlResolver::new(
            profile_name,
            KeyringEntryRef::default_counterparty_key(profile_name),
            owner_of(profile_name),
            dir.path(),
            Duration::from_secs(3600),
        )
        .unwrap();

        assert!(resolver.list_cached().await.unwrap().is_empty());

        std::fs::rename(&other_path, &own_path).unwrap();
        let listed = resolver.list_cached().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].home_domain, "my-bank.com");
    }

    /// The listing skips an authenticated body that is not valid UTF-8, even
    /// where a lossy decode would parse, and keeps the other entries.
    #[tokio::test]
    #[serial_test::serial]
    async fn listing_skips_a_body_that_is_not_utf8() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring init");
        let profile_name = "non-utf8-listing";
        let key = [0x11_u8; HMAC_KEY_LEN];
        set_cache_key_value(profile_name, &base64_encode_key(&key));
        let dir = TempDir::new().unwrap();
        let fetched_at = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for (home_domain, body) in [
            ("broken.example", &b"VERSION = \"2.0.0\" # \xff\n"[..]),
            ("intact.example", &b"VERSION = \"2.0.0\"\n"[..]),
        ] {
            write_entry(dir.path(), home_domain, &key, fetched_at, body, 0);
        }
        let resolver = StellarTomlResolver::new(
            profile_name,
            KeyringEntryRef::default_counterparty_key(profile_name),
            owner_of(profile_name),
            dir.path(),
            Duration::from_secs(3600),
        )
        .unwrap();

        let listed = resolver.list_cached().await.unwrap();
        let domains: Vec<_> = listed.iter().map(|b| b.home_domain.as_str()).collect();
        assert_eq!(domains, ["intact.example"]);
    }

    /// A cache path whose existence cannot be determined is an error, not an
    /// empty listing.
    #[cfg(unix)]
    #[tokio::test]
    #[serial_test::serial]
    async fn listing_refuses_a_cache_path_below_a_regular_file() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring init");
        let profile_name = "unreadable-listing";
        set_cache_key_value(profile_name, &base64_encode_key(&[0x11_u8; HMAC_KEY_LEN]));
        let file = tempfile::NamedTempFile::new().unwrap();
        let resolver = StellarTomlResolver::new(
            profile_name,
            KeyringEntryRef::default_counterparty_key(profile_name),
            owner_of(profile_name),
            file.path().join("cache"),
            Duration::from_secs(3600),
        )
        .unwrap();

        let listed = resolver.list_cached().await;
        assert!(
            matches!(listed, Err(CounterpartyError::Io { .. })),
            "{listed:?}"
        );
    }

    /// The load branch of the lazy-mint path refuses a cache key equal to the
    /// owner public key and never reaches the mint arm.
    #[test]
    #[serial_test::serial]
    fn load_or_mint_refuses_the_owner_key_and_mints_nothing() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring init");
        let profile_name = "owner-mint";
        let stored = base64_encode_key(&OWNER_KEY);
        set_cache_key_value(profile_name, &stored);
        plant_older_form_owner(profile_name);
        assert!(matches!(
            load_or_mint_hmac_key(
                profile_name,
                &KeyringEntryRef::default_counterparty_key(profile_name),
                &owner_of(profile_name)
            ),
            Err(CounterpartyError::KeyMatchesOwnerPublicKey)
        ));
        assert!(
            cache_key_value(profile_name).as_deref() == Some(stored.as_str()),
            "the stored cache key is left in place"
        );
    }

    /// A G-strkey owner value at the cache-key coordinate decodes to 42 bytes
    /// and is refused by both loaders without minting over it.
    #[test]
    #[serial_test::serial]
    fn a_g_strkey_owner_value_is_refused_by_both_loaders() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring init");
        let profile_name = "owner-strkey";
        let strkey = stellar_agent_core::profile::owner_key::encode_owner_public_key(&OWNER_KEY);
        set_cache_key_value(profile_name, &strkey);
        let key_ref = KeyringEntryRef::default_counterparty_key(profile_name);
        let owner = owner_of(profile_name);
        for result in [
            load_hmac_key(profile_name, &key_ref, &owner).map(|_| ()),
            load_or_mint_hmac_key(profile_name, &key_ref, &owner).map(|_| ()),
        ] {
            let err = result.expect_err("a G-strkey is not a 32-byte key");
            assert!(err.to_string().contains("expected 32 bytes"), "{err}");
        }
        assert!(cache_key_value(profile_name).as_deref() == Some(strkey.as_str()));
    }

    #[test]
    fn base64_encode_decode_round_trip() {
        let key = [0xDE_u8; 32];
        let encoded = base64_encode_key(&key);
        let decoded = base64_decode_key(&encoded).unwrap();
        // Never `assert_eq!` on secret-bearing bytes; `assert_eq!` echoes both
        // operands into the
        // panic message on failure, leaking key material to the test runner.
        // Compare via boolean equality and emit a fixed message instead.
        let matches = decoded.as_ref() == key;
        assert!(matches, "base64 round-trip produced unexpected bytes");
    }

    #[test]
    #[serial_test::serial]
    fn explicit_reference_reads_the_rotated_key() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let reference = KeyringEntryRef::new("custom-counterparty", "custom-account");
        crate::keyring::rotate_keyring_secret_32(&reference.service, &reference.account).unwrap();
        let rotated = crate::keyring::load_hmac_key_32(&reference).unwrap();
        let loaded = load_hmac_key("explicit-cache", &reference, &owner_of("explicit-cache"))
            .unwrap()
            .unwrap();
        assert_eq!(loaded.as_ref(), rotated.as_ref());
        let canonical = KeyringEntryRef::default_counterparty_key("explicit-cache");
        assert!(matches!(
            KeyringEntry::new(&canonical.service, &canonical.account)
                .unwrap()
                .get_password(),
            Err(keyring_core::Error::NoEntry)
        ));
    }

    #[test]
    #[serial_test::serial]
    fn explicit_reference_mints_only_at_the_selected_entry() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let reference = KeyringEntryRef::new("custom-counterparty", "custom-account");
        let minted =
            load_or_mint_hmac_key("explicit-cache", &reference, &owner_of("explicit-cache"))
                .unwrap();
        let loaded = crate::keyring::load_hmac_key_32(&reference).unwrap();
        assert_eq!(minted.as_ref(), loaded.as_ref());
        let canonical = KeyringEntryRef::default_counterparty_key("explicit-cache");
        assert!(matches!(
            KeyringEntry::new(&canonical.service, &canonical.account)
                .unwrap()
                .get_password(),
            Err(keyring_core::Error::NoEntry)
        ));
    }

    #[test]
    #[serial_test::serial]
    fn the_default_reference_loads_the_minted_key() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let reference = KeyringEntryRef::default_counterparty_key("default-cache");
        let minted =
            load_or_mint_hmac_key("default-cache", &reference, &owner_of("default-cache")).unwrap();
        assert_eq!(
            load_hmac_key("default-cache", &reference, &owner_of("default-cache"))
                .unwrap()
                .unwrap()
                .as_ref(),
            minted.as_ref()
        );
    }

    // Key bytes whose encodings carry every alphabet-specific character:
    // `-` and `_` in the URL-safe alphabet, `+` and `/` in the standard one.
    const ALPHABET_KEY: [u8; HMAC_KEY_LEN] = [
        0xFB, 0xFF, 0xFB, 0xFF, 0xFB, 0xFF, 0xFB, 0xFF, 0xFB, 0xFF, 0xFB, 0xFF, 0xFB, 0xFF, 0xFB,
        0xFF, 0xFB, 0xFF, 0xFB, 0xFF, 0xFB, 0xFF, 0xFB, 0xFF, 0xFB, 0xFF, 0xFB, 0xFF, 0xFB, 0xFF,
        0xFB, 0xFF,
    ];

    fn decode_detail(encoded: &str) -> String {
        match base64_decode_key(encoded) {
            Err(CounterpartyError::KeyringUnavailable { detail }) => detail,
            other => panic!(
                "expected a keyring refusal for {encoded:?}, got {:?}",
                other.map(|_| "a decoded key")
            ),
        }
    }

    #[test]
    fn cache_key_decoder_reads_url_safe_unpadded() {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ALPHABET_KEY);
        assert!(encoded.contains('-') && encoded.contains('_') && !encoded.ends_with('='));
        assert_eq!(*base64_decode_key(&encoded).unwrap(), ALPHABET_KEY);
    }

    #[test]
    fn cache_key_decoder_reads_standard_padded() {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(ALPHABET_KEY);
        assert!(encoded.contains('+') && encoded.contains('/') && encoded.ends_with('='));
        assert_eq!(*base64_decode_key(&encoded).unwrap(), ALPHABET_KEY);
    }

    #[test]
    fn cache_key_decoder_refuses_mixed_alphabets() {
        use base64::Engine as _;
        let url_safe = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ALPHABET_KEY);
        let standard = base64::engine::general_purpose::STANDARD.encode(ALPHABET_KEY);
        for mixed in [
            url_safe.replacen('-', "+", 1),
            standard.replacen('+', "-", 1),
        ] {
            assert_eq!(
                decode_detail(&mixed),
                "keyring entry contains invalid base64"
            );
        }
    }

    #[test]
    fn cache_key_decoder_refuses_invalid_trailing_bits() {
        // 32 bytes leave two unused bits in the last symbol; `B` sets one.
        let unpadded = format!("{}B", "A".repeat(42));
        let padded = format!("{}B=", "A".repeat(42));
        for encoded in [unpadded, padded] {
            assert_eq!(
                decode_detail(&encoded),
                "keyring entry contains invalid base64"
            );
        }
    }

    #[test]
    fn cache_key_decoder_refuses_31_and_33_bytes() {
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        for bytes in [vec![7_u8; 31], vec![7_u8; 33]] {
            for encoded in [URL_SAFE_NO_PAD.encode(&bytes), STANDARD.encode(&bytes)] {
                assert_eq!(
                    decode_detail(&encoded),
                    "keyring entry has unexpected length (expected 32 bytes)"
                );
            }
        }
    }

    /// Fixed instant the clock-rule unit tests evaluate at.
    fn clock_rule_now() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000)
    }

    #[test]
    fn future_fetch_tolerance_is_five_minutes() {
        assert_eq!(FUTURE_FETCH_TOLERANCE, Duration::from_secs(300));
    }

    #[test]
    fn is_expired_at_equality() {
        let now = clock_rule_now();
        assert!(is_expired(now - DEFAULT_TTL, Some(now), now));
    }

    #[test]
    fn is_expired_100_nanoseconds_before_expiry_is_live() {
        let now = clock_rule_now();
        // 100 ns is the coarsest SystemTime quantum (Windows FILETIME).
        assert!(!is_expired(now, Some(now + Duration::from_nanos(100)), now));
    }

    #[test]
    fn is_expired_future_fetch_outside_tolerance() {
        let now = clock_rule_now();
        let fetched_at = now + FUTURE_FETCH_TOLERANCE + Duration::from_secs(1);
        assert!(is_expired(fetched_at, Some(fetched_at + DEFAULT_TTL), now));
    }

    #[test]
    fn is_expired_future_fetch_at_tolerance_is_live() {
        let now = clock_rule_now();
        let fetched_at = now + FUTURE_FETCH_TOLERANCE;
        assert!(!is_expired(fetched_at, Some(fetched_at + DEFAULT_TTL), now));
    }

    #[test]
    fn is_expired_future_fetch_within_tolerance() {
        let now = clock_rule_now();
        let fetched_at = now + FUTURE_FETCH_TOLERANCE - Duration::from_secs(1);
        assert!(!is_expired(fetched_at, Some(fetched_at + DEFAULT_TTL), now));
    }

    #[test]
    fn stale_fallback_permitted_at_grace_deadline() {
        let now = clock_rule_now();
        let expires_at = now - DEFAULT_TTL;
        let fetched_at = expires_at - DEFAULT_TTL;
        assert!(stale_fallback_permitted(
            fetched_at,
            Some(expires_at),
            DEFAULT_TTL,
            now
        ));
    }

    #[test]
    fn stale_fallback_refused_100_nanoseconds_past_grace_deadline() {
        let now = clock_rule_now();
        // 100 ns is the coarsest SystemTime quantum (Windows FILETIME).
        let expires_at = now - DEFAULT_TTL - Duration::from_nanos(100);
        let fetched_at = expires_at - DEFAULT_TTL;
        assert!(!stale_fallback_permitted(
            fetched_at,
            Some(expires_at),
            DEFAULT_TTL,
            now
        ));
    }

    #[test]
    fn stale_fallback_refused_for_future_fetch_outside_tolerance() {
        let now = clock_rule_now();
        let fetched_at = now + FUTURE_FETCH_TOLERANCE + Duration::from_secs(1);
        assert!(!stale_fallback_permitted(
            fetched_at,
            Some(fetched_at + DEFAULT_TTL),
            DEFAULT_TTL,
            now
        ));
    }

    #[test]
    fn ttl_near_duration_max_keeps_entry_live_without_panicking() {
        let now = clock_rule_now();
        let near_max_ttl = Duration::MAX - Duration::from_secs(1);
        assert_eq!(cache_expires_at(now, near_max_ttl), None);
        assert!(!is_expired(now, None, now + Duration::from_secs(86_400)));
        assert!(stale_fallback_permitted(
            now,
            None,
            near_max_ttl,
            now + Duration::from_secs(86_400)
        ));

        let dir = TempDir::new().unwrap();
        let key = [0xAB_u8; 32];
        let home_domain = "circle.com";
        let body = b"VERSION = \"2.0.0\"\n";
        let fetched_at_unix_s = TEST_FETCHED_AT;
        let tag = compute_hmac_v2(
            &key,
            home_domain,
            fetched_at_unix_s_to_i64(fetched_at_unix_s),
            body,
        )
        .unwrap();
        let path = cache_file_path(dir.path(), home_domain);
        write_cache_atomic(
            dir.path(),
            &path,
            &tag,
            home_domain,
            fetched_at_unix_s,
            body,
        )
        .unwrap();

        let (_, binding) = read_cache_entry(&path, &key, near_max_ttl)
            .expect("valid entry with near-max TTL must not error")
            .expect("near-max TTL must keep the entry live");
        assert_eq!(binding.home_domain, home_domain);
        assert!(binding.expires_at > SystemTime::now());
    }

    /// Verifies out-of-range fetch timestamps return `CacheInvalid` without
    /// panicking. On Unix (`SystemTime` represents signed `i64` seconds),
    /// `u64::MAX` exercises helper overflow directly and the signed `i64::MAX`
    /// file read takes the in-range far-future-rejected branch; on Windows
    /// (`FILETIME` overflows below `i64::MAX`), the signed file read takes the
    /// overflow `CacheInvalid` branch and runs in the `windows-storage` job via
    /// `counterparty::cache::tests::`.
    #[test]
    fn signed_fetch_time_past_platform_system_time_range_reads_as_invalid() {
        assert!(matches!(
            fetched_at_from_unix_s(u64::MAX),
            Err(CounterpartyError::CacheInvalid { .. })
        ));

        let dir = TempDir::new().unwrap();
        let key = [0xAB_u8; 32];
        let home_domain = "circle.com";
        let body = b"VERSION = \"2.0.0\"\n";
        let fetched_at_unix_s = i64::MAX;
        let tag = compute_hmac_v2(&key, home_domain, fetched_at_unix_s, body).unwrap();
        let path = cache_file_path(dir.path(), home_domain);
        write_cache_atomic(
            dir.path(),
            &path,
            &tag,
            home_domain,
            u64::try_from(fetched_at_unix_s).unwrap(),
            body,
        )
        .unwrap();

        let max_i64_in_range = SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(u64::try_from(i64::MAX).unwrap()));
        let raw_read = read_and_verify_cache(&path, &key);
        let entry_read = read_cache_entry(&path, &key, DEFAULT_TTL);
        if let Some(expected) = max_i64_in_range {
            let (_, _, recovered) = raw_read.expect("in-range timestamp must read without panic");
            assert_eq!(recovered, expected);
            assert!(
                entry_read
                    .expect("in-range future timestamp must not error")
                    .is_none(),
                "far-future fetch time must be rejected as expired"
            );
        } else {
            assert!(
                matches!(raw_read, Err(CounterpartyError::CacheInvalid { .. })),
                "out-of-range signed fetch time must read as CacheInvalid, got: {raw_read:?}"
            );
            assert!(
                matches!(entry_read, Err(CounterpartyError::CacheInvalid { .. })),
                "out-of-range signed fetch time must read as CacheInvalid, got: {entry_read:?}"
            );
        }
    }

    /// The stale read refuses an entry whose fetch time lies more than the
    /// tolerance ahead of the host clock. The control shows an entry fetched
    /// now is returned under the same key.
    #[test]
    #[serial_test::serial]
    fn stale_read_refuses_an_entry_fetched_in_the_future() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring init");
        let profile_name = "future-fetch";
        let key = [0x3c_u8; HMAC_KEY_LEN];
        set_cache_key_value(profile_name, &base64_encode_key(&key));
        let dir = TempDir::new().unwrap();
        let body = b"VERSION = \"2.0.0\"\n";
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let entries = [
            ("live.example", now),
            (
                "future.example",
                now + FUTURE_FETCH_TOLERANCE.as_secs() + 60,
            ),
        ];
        for (home_domain, fetched_at) in entries {
            let tag = compute_hmac_v2(
                &key,
                home_domain,
                fetched_at_unix_s_to_i64(fetched_at),
                body,
            )
            .unwrap();
            let path = cache_file_path(dir.path(), home_domain);
            write_cache_atomic(dir.path(), &path, &tag, home_domain, fetched_at, body).unwrap();
        }
        let resolver = StellarTomlResolver::new(
            profile_name,
            KeyringEntryRef::default_counterparty_key(profile_name),
            owner_of(profile_name),
            dir.path(),
            DEFAULT_TTL,
        )
        .unwrap();

        assert!(
            resolver
                .read_stale_binding("live.example")
                .unwrap()
                .is_some()
        );
        assert!(
            resolver
                .read_stale_binding("future.example")
                .unwrap()
                .is_none()
        );
    }
}
