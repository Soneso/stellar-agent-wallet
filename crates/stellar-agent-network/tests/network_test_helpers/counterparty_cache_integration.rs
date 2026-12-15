//! Integration tests for the counterparty cache substrate.
//!
//! # Scenarios covered
//!
//! 1. **First fetch**: the default-reference fixture creates its HMAC key and cache file.
//!    A separate custom-reference test verifies the selected service and account.
//! 2. **Listing reads the cache**: after one `refresh`, `list_cached` returns
//!    the binding and the server sees one request.
//! 3. **Cache HMAC mismatch**: flipping a tag byte makes listing skip the
//!    entry and the reader return `HmacMismatch`.
//! 4. **Expiry filtering**: a one-nanosecond TTL listing returns nothing;
//!    the long-TTL control lists the same file after one fetch.
//! 5. **No keyring entry**: `list_cached` without a prior write
//!    returns an empty list.
//! 6. **Writer-locked path**: a manually held lock causes `refresh` to return
//!    `WriterLocked`.
//! 7. **Raw cache format**: a freshly written file matches the
//!    [cache format](stellar_agent_network::counterparty::cache#cache-file-format-v2).
//! 8. **Stale fallback**: tests cover the opt-in grace bound and permanent-error refusal.
//! 9. **Dot and hyphen domains**: `my-bank.com` and `my.bank.com` keep separate
//!    entries through refresh and stale fallback.
//!
//! # Test isolation and serialization
//!
//! All tests use `keyring_mock::install()` to install a fresh in-memory keyring
//! store and `#[serial]` to prevent process-global `keyring_core::DEFAULT_STORE`
//! races. Each test uses a fresh `TempDir` for the cache directory.
//!
//! # Test base-URL override
//!
//! `StellarTomlResolver::with_test_base_url` bypasses the `https://` enforcement
//! in `fetch_stellar_toml` by pointing the fetch at the wiremock mock server's
//! HTTP URL directly.  This avoids the need for a real TLS endpoint in CI.
//! Refresh still validates the domain before selecting this test path.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps are acceptable in integration tests"
)]

use std::time::{Duration, UNIX_EPOCH};

use serial_test::serial;
use stellar_agent_network::CounterpartyError;
use stellar_agent_network::counterparty::CounterpartyResolver as _;
use stellar_agent_network::counterparty::cache::{StellarTomlResolver, cache_file_path};
use stellar_agent_test_support::keyring_mock;
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::counterparty_cache_fixture::{
    build_test_resolver, mount_stellar_toml_mock, plant_cache_entry,
};

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// A valid minimal `stellar.toml` served by the mock server.
const VALID_STELLAR_TOML: &str = r#"
VERSION = "2.0.0"
FEDERATION_SERVER = "https://fed.example.com/federation"
WEB_AUTH_ENDPOINT = "https://auth.example.com"
ACCOUNTS = ["GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY"]
"#;

/// Two domains that differ only in a dot and a hyphen, each with its own account.
const SIMILAR_DOMAINS: [(&str, &str); 2] = [
    (
        "my-bank.com",
        "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
    ),
    (
        "my.bank.com",
        "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
    ),
];

/// A minimal `stellar.toml` listing `account`.
fn toml_with_account(account: &str) -> String {
    format!("VERSION = \"2.0.0\"\nACCOUNTS = [\"{account}\"]\n")
}

/// A fake domain name; the resolver validates it before fetching. The actual
/// network request is routed to the wiremock server via `test_base_url`.
const TEST_DOMAIN: &str = "testdomain.example";

/// Generates a unique profile name to avoid cross-test keyring collisions.
fn unique_profile(test_name: &str) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("test-{test_name}-{ts}")
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. First fetch mints HMAC key + writes cache
// ─────────────────────────────────────────────────────────────────────────────

/// After the first `refresh`, the keyring entry must exist and the cache file
/// must be present on disk.
#[tokio::test]
#[serial]
async fn first_fetch_mints_key_and_writes_cache() {
    keyring_mock::install().expect("mock keyring init");
    let dir = TempDir::new().expect("tmpdir");
    let profile = unique_profile("first-fetch");

    let mock_server = MockServer::start().await;
    mount_stellar_toml_mock(&mock_server, VALID_STELLAR_TOML).await;

    let resolver = build_test_resolver(
        &profile,
        dir.path(),
        Duration::from_secs(3600),
        &mock_server.uri(),
    );

    let binding = resolver
        .refresh(TEST_DOMAIN)
        .await
        .expect("first refresh must succeed");

    assert_eq!(binding.home_domain, TEST_DOMAIN);
    assert!(!binding.stale, "fresh refresh must not be marked stale");
    assert!(
        binding.expires_at > binding.fetched_at,
        "expires_at must be after fetched_at"
    );

    // This fixture selects the default service and account for its profile.
    let service = format!("stellar-agent-counterparty-{profile}");
    let entry = keyring_core::Entry::new(&service, "default").expect("entry open");
    let raw = entry
        .get_password()
        .expect("keyring entry must exist after first refresh");
    assert!(
        !raw.is_empty(),
        "keyring entry must contain a non-empty base64 key"
    );

    // Cache file must exist.
    let cache_path = cache_file_path(dir.path(), TEST_DOMAIN);
    assert!(
        cache_path.exists(),
        "cache file must exist after first refresh: {}",
        cache_path.display()
    );

    // Cache file must be at least HMAC_TAG_LEN (32) + 1 bytes.
    let meta = std::fs::metadata(&cache_path).expect("cache file metadata");
    assert!(
        meta.len() > 32,
        "cache file must contain at least the HMAC tag plus body bytes"
    );
}

/// A freshly minted file matches the [cache format](stellar_agent_network::counterparty::cache#cache-file-format-v2).
#[tokio::test]
#[serial]
async fn first_fetch_writes_v2_cache_file_format_invariants() {
    const HMAC_TAG_LEN: usize = 32;
    const HD_LEN_FIELD: usize = 2;
    const FETCHED_AT_FIELD: usize = 8;
    const BODY_LEN_FIELD: usize = 4;

    keyring_mock::install().expect("mock keyring init");
    let dir = TempDir::new().expect("tmpdir");
    let profile = unique_profile("raw-format");

    let mock_server = MockServer::start().await;
    mount_stellar_toml_mock(&mock_server, VALID_STELLAR_TOML).await;

    let resolver = build_test_resolver(
        &profile,
        dir.path(),
        Duration::from_secs(3600),
        &mock_server.uri(),
    );

    let binding = resolver
        .refresh(TEST_DOMAIN)
        .await
        .expect("first refresh must succeed");

    let cache_path = cache_file_path(dir.path(), TEST_DOMAIN);
    let file_bytes = std::fs::read(&cache_path).expect("cache file read");

    let hd_len_start = HMAC_TAG_LEN;
    let hd_len_end = hd_len_start + HD_LEN_FIELD;
    assert!(
        file_bytes.len() >= hd_len_end,
        "cache file must contain HMAC tag and home-domain length"
    );
    assert_ne!(
        &file_bytes[..HMAC_TAG_LEN],
        &[0u8; 32],
        "HMAC tag must not be all zeros"
    );

    let hd_len = u16::from_be_bytes(
        file_bytes[hd_len_start..hd_len_end]
            .try_into()
            .expect("home-domain length slice"),
    ) as usize;
    assert_eq!(hd_len, TEST_DOMAIN.len());

    let hd_start = hd_len_end;
    let hd_end = hd_start + hd_len;
    assert!(
        file_bytes.len() >= hd_end,
        "cache file must contain home-domain bytes"
    );
    assert_eq!(&file_bytes[hd_start..hd_end], TEST_DOMAIN.as_bytes());

    let fetched_at_start = hd_end;
    let fetched_at_end = fetched_at_start + FETCHED_AT_FIELD;
    assert!(
        file_bytes.len() >= fetched_at_end,
        "cache file must contain fetched-at timestamp"
    );
    let fetched_at = i64::from_be_bytes(
        file_bytes[fetched_at_start..fetched_at_end]
            .try_into()
            .expect("fetched-at slice"),
    );
    assert!(fetched_at >= 0, "fetched-at must be non-negative");
    let binding_fetched_at = binding
        .fetched_at
        .duration_since(UNIX_EPOCH)
        .expect("binding fetched_at must be after UNIX epoch")
        .as_secs();
    assert_eq!(
        u64::try_from(fetched_at).expect("non-negative"),
        binding_fetched_at
    );

    let body_len_start = fetched_at_end;
    let body_len_end = body_len_start + BODY_LEN_FIELD;
    assert!(
        file_bytes.len() >= body_len_end,
        "cache file must contain body length"
    );
    let body_len = u32::from_be_bytes(
        file_bytes[body_len_start..body_len_end]
            .try_into()
            .expect("body length slice"),
    ) as usize;

    let body_start = body_len_end;
    let body_end = body_start + body_len;
    assert_eq!(
        body_end,
        file_bytes.len(),
        "body length must consume the remaining file bytes"
    );
    let body = std::str::from_utf8(&file_bytes[body_start..body_end])
        .expect("cache body must be valid UTF-8");
    assert_eq!(body, VALID_STELLAR_TOML);
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. Listing reads the fresh cache
// ─────────────────────────────────────────────────────────────────────────────

/// After a successful first refresh, `list_cached` must return the binding
/// from the cache; the listing never contacts the server.
#[tokio::test]
#[serial]
async fn second_call_hits_cache_ttl_not_expired() {
    keyring_mock::install().expect("mock keyring init");
    let dir = TempDir::new().expect("tmpdir");
    let profile = unique_profile("cache-hit");

    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.well-known/stellar.toml"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(VALID_STELLAR_TOML)
                .insert_header("content-type", "text/toml"),
        )
        .expect(1) // exactly 1 network call expected
        .mount(&mock_server)
        .await;

    let resolver = build_test_resolver(
        &profile,
        dir.path(),
        Duration::from_secs(3600),
        &mock_server.uri(),
    );

    resolver
        .refresh(TEST_DOMAIN)
        .await
        .expect("first refresh must succeed");

    let cached = resolver
        .list_cached()
        .await
        .expect("list_cached must succeed");

    assert_eq!(cached.len(), 1, "one cached binding expected");
    assert!(
        !cached[0].stale,
        "list_cached entries must not be marked stale"
    );
    // The TTL should be valid.
    assert!(
        cached[0].expires_at > cached[0].fetched_at,
        "cached binding must have valid TTL"
    );

    // Verify that only one network call was made.
    mock_server.verify().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. Cache HMAC mismatch (corruption) → skipped by list_cached
// ─────────────────────────────────────────────────────────────────────────────

/// Flipping an HMAC tag byte after a successful write causes:
/// - `read_cache_entry` to return `CounterpartyError::HmacMismatch`.
/// - `list_cached` to skip the corrupted entry.
#[tokio::test]
#[serial]
async fn hmac_mismatch_on_corrupted_cache() {
    use base64::Engine as _;

    keyring_mock::install().expect("mock keyring init");
    let dir = TempDir::new().expect("tmpdir");
    let profile = unique_profile("hmac-mismatch");

    let mock_server = MockServer::start().await;
    mount_stellar_toml_mock(&mock_server, VALID_STELLAR_TOML).await;

    let resolver = build_test_resolver(
        &profile,
        dir.path(),
        Duration::from_secs(3600),
        &mock_server.uri(),
    );

    resolver
        .refresh(TEST_DOMAIN)
        .await
        .expect("first refresh must succeed");

    // Flip the first byte of the 32-byte HMAC tag while preserving file structure.
    let cache_path = cache_file_path(dir.path(), TEST_DOMAIN);
    let mut file_bytes = std::fs::read(&cache_path).expect("cache file read");
    file_bytes[0] ^= 0xFF;
    std::fs::write(&cache_path, &file_bytes).expect("cache file write");

    let key_ref =
        stellar_agent_core::profile::schema::KeyringEntryRef::default_counterparty_key(&profile);
    let key_b64 = keyring_core::Entry::new(&key_ref.service, &key_ref.account)
        .expect("keyring entry")
        .get_password()
        .expect("minted cache key");
    let hmac_key = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(key_b64)
        .expect("valid base64 key");
    let read_result = stellar_agent_network::counterparty::cache::read_cache_entry(
        &cache_path,
        &hmac_key,
        Duration::from_secs(3600),
    );
    assert!(
        matches!(read_result, Err(CounterpartyError::HmacMismatch)),
        "corrupted tag must return HmacMismatch; got: {read_result:?}"
    );

    let cached = resolver
        .list_cached()
        .await
        .expect("list_cached must succeed even with corrupted entries");
    assert!(
        cached.is_empty(),
        "corrupted cache entry must be skipped; got {} entries",
        cached.len()
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. Expired cache entries
// ─────────────────────────────────────────────────────────────────────────────

/// A one-nanosecond TTL hides the entry; the long-TTL control returns the same file.
#[tokio::test]
#[serial]
async fn expired_cache_entry_is_skipped_by_list_cached() {
    keyring_mock::install().expect("mock keyring init");
    let dir = TempDir::new().expect("tmpdir");
    let profile = unique_profile("expired");
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.well-known/stellar.toml"))
        .respond_with(ResponseTemplate::new(200).set_body_string(VALID_STELLAR_TOML))
        .expect(1)
        .mount(&mock_server)
        .await;

    let resolver = build_test_resolver(
        &profile,
        dir.path(),
        Duration::from_nanos(1),
        &mock_server.uri(),
    );
    resolver
        .refresh(TEST_DOMAIN)
        .await
        .expect("initial refresh");
    assert!(resolver.list_cached().await.unwrap().is_empty());
    let control = build_test_resolver(
        &profile,
        dir.path(),
        Duration::from_secs(3600),
        &mock_server.uri(),
    );
    let cached = control.list_cached().await.unwrap();
    assert_eq!(cached.len(), 1);
    assert_eq!(cached[0].home_domain, TEST_DOMAIN);
    mock_server.verify().await;
}

/// With the opt-in stale-if-error flag enabled, a transient fetch failure
/// returns an expired, HMAC-verified entry within one TTL past its expiry,
/// marked `stale = true`, with the recorded timestamps and without a rewrite.
#[tokio::test]
#[serial]
async fn stale_if_error_returns_expired_hmac_verified_cache_entry() {
    keyring_mock::install().expect("mock keyring init");
    let dir = TempDir::new().expect("tmpdir");
    let profile = unique_profile("stale-if-error");
    let fetched_at = plant_cache_entry(
        &profile,
        dir.path(),
        TEST_DOMAIN,
        VALID_STELLAR_TOML,
        Duration::from_secs(5400),
    );
    let cache_path = cache_file_path(dir.path(), TEST_DOMAIN);
    let before = std::fs::read(&cache_path).unwrap();
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&mock_server)
        .await;
    let resolver = build_test_resolver(
        &profile,
        dir.path(),
        Duration::from_secs(3600),
        &mock_server.uri(),
    )
    .with_stale_if_error(true);

    let binding = resolver
        .refresh(TEST_DOMAIN)
        .await
        .expect("bounded stale fallback");
    assert_eq!(binding.home_domain, TEST_DOMAIN);
    assert!(!binding.accounts.is_empty());
    assert!(binding.stale);
    assert_eq!(binding.fetched_at, fetched_at);
    assert_eq!(binding.expires_at, fetched_at + Duration::from_secs(3600));
    assert!(binding.expires_at < std::time::SystemTime::now());
    assert_eq!(
        std::fs::read(cache_path).unwrap(),
        before,
        "fallback must not rewrite cache"
    );
    assert!(resolver.list_cached().await.unwrap().is_empty());
    let snapshot =
        stellar_agent_network::counterparty::CounterpartyCacheSnapshot::from_resolver(&resolver)
            .await
            .unwrap();
    assert!(!snapshot.has_resolved(TEST_DOMAIN));
}

/// An entry older than one TTL past its expiry is refused by the stale-if-error
/// fallback even on a transient failure; the transient fetch error propagates.
#[tokio::test]
#[serial]
async fn stale_if_error_refuses_entry_past_grace_bound() {
    keyring_mock::install().expect("mock keyring init");
    let dir = TempDir::new().expect("tmpdir");
    let profile = unique_profile("past-grace");
    plant_cache_entry(
        &profile,
        dir.path(),
        TEST_DOMAIN,
        VALID_STELLAR_TOML,
        Duration::from_secs(9000),
    );
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&mock_server)
        .await;
    let resolver = build_test_resolver(
        &profile,
        dir.path(),
        Duration::from_secs(3600),
        &mock_server.uri(),
    )
    .with_stale_if_error(true);
    assert!(matches!(
        resolver.refresh(TEST_DOMAIN).await,
        Err(CounterpartyError::FetchFailed {
            transient: true,
            ..
        })
    ));
}

/// A non-transient fetch failure never uses the stale-if-error fallback, even
/// for an entry within one TTL past its expiry; the fetch error propagates.
#[tokio::test]
#[serial]
async fn stale_if_error_refuses_permanent_fetch_failure() {
    keyring_mock::install().expect("mock keyring init");
    let dir = TempDir::new().expect("tmpdir");
    let profile = unique_profile("permanent-failure");
    plant_cache_entry(
        &profile,
        dir.path(),
        TEST_DOMAIN,
        VALID_STELLAR_TOML,
        Duration::from_secs(5400),
    );
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&mock_server)
        .await;
    let resolver = build_test_resolver(
        &profile,
        dir.path(),
        Duration::from_secs(3600),
        &mock_server.uri(),
    )
    .with_stale_if_error(true);
    assert!(matches!(
        resolver.refresh(TEST_DOMAIN).await,
        Err(CounterpartyError::FetchFailed {
            transient: false,
            ..
        })
    ));
}

/// Each of two similar domains falls back to its own expired entry.
#[tokio::test]
#[serial]
async fn stale_if_error_returns_each_similar_domains_own_entry() {
    keyring_mock::install().expect("mock keyring init");
    let dir = TempDir::new().expect("tmpdir");
    let profile = unique_profile("stale-similar-domains");
    for (domain, account) in SIMILAR_DOMAINS {
        plant_cache_entry(
            &profile,
            dir.path(),
            domain,
            &toml_with_account(account),
            Duration::from_secs(5400),
        );
    }
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .expect(2)
        .mount(&mock_server)
        .await;
    let resolver = build_test_resolver(
        &profile,
        dir.path(),
        Duration::from_secs(3600),
        &mock_server.uri(),
    )
    .with_stale_if_error(true);

    for (domain, account) in SIMILAR_DOMAINS {
        let binding = resolver
            .refresh(domain)
            .await
            .expect("bounded stale fallback");
        assert!(binding.stale);
        assert_eq!(binding.home_domain, domain);
        assert_eq!(binding.accounts, [account]);
    }
}

/// Refreshing two similar domains, in either order, keeps both entries, and a
/// further refresh of one leaves the other's file unchanged.
#[tokio::test]
#[serial]
async fn refreshing_similar_domains_keeps_both_entries() {
    let [first, second] = SIMILAR_DOMAINS;
    for order in [[first, second], [second, first]] {
        keyring_mock::install().expect("mock keyring init");
        let dir = TempDir::new().expect("tmpdir");
        let profile = unique_profile("refresh-similar-domains");
        let mut resolvers = Vec::new();
        let mut servers = Vec::new();
        for (domain, account) in order {
            let server = MockServer::start().await;
            mount_stellar_toml_mock(&server, &toml_with_account(account)).await;
            let resolver = build_test_resolver(
                &profile,
                dir.path(),
                Duration::from_secs(3600),
                &server.uri(),
            );
            resolver.refresh(domain).await.expect("refresh");
            resolvers.push(resolver);
            servers.push(server);
        }

        let mut listed: Vec<_> = resolvers[0]
            .list_cached()
            .await
            .unwrap()
            .into_iter()
            .map(|binding| (binding.home_domain, binding.accounts))
            .collect();
        listed.sort();
        assert_eq!(
            listed,
            SIMILAR_DOMAINS.map(|(domain, account)| (domain.to_owned(), vec![account.to_owned()]))
        );

        let other_path = cache_file_path(dir.path(), order[1].0);
        let before = std::fs::read(&other_path).unwrap();
        resolvers[0].refresh(order[0].0).await.expect("refresh");
        assert_eq!(std::fs::read(&other_path).unwrap(), before);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. No keyring entry → list_cached returns empty
// ─────────────────────────────────────────────────────────────────────────────

/// When no keyring entry has been minted (fresh profile with no prior writes),
/// `list_cached` must return an empty list rather than `KeyringUnavailable`.
#[tokio::test]
#[serial]
async fn list_cached_without_keyring_entry_returns_empty() {
    keyring_mock::install().expect("mock keyring init");
    let dir = TempDir::new().expect("tmpdir");
    let profile = unique_profile("no-key");

    // Listing without refresh exercises the missing-key path.
    let client = reqwest::Client::new();
    let resolver = StellarTomlResolver::with_client(
        &profile,
        stellar_agent_core::profile::schema::KeyringEntryRef::default_counterparty_key(&profile),
        dir.path(),
        Duration::from_secs(3600),
        client,
    );

    let cached = resolver
        .list_cached()
        .await
        .expect("list_cached without keyring entry must return empty, not error");
    assert!(
        cached.is_empty(),
        "list_cached without a minted keyring entry must return empty"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 6. Writer-locked path
// ─────────────────────────────────────────────────────────────────────────────

/// A manually held lock causes `refresh` to return `WriterLocked`.
#[tokio::test]
#[serial]
async fn concurrent_refresh_second_gets_writer_locked() {
    use stellar_agent_network::counterparty::lock::CacheLock;

    keyring_mock::install().expect("mock keyring init");
    let dir = TempDir::new().expect("tmpdir");

    let lock_path = dir.path().join(".lock");

    // Acquire the lock manually so the resolver's acquire attempt fails.
    let _lock = CacheLock::acquire(&lock_path).expect("manual lock acquire");

    let mock_server = MockServer::start().await;
    mount_stellar_toml_mock(&mock_server, VALID_STELLAR_TOML).await;

    let profile = unique_profile("writer-locked");
    let resolver = build_test_resolver(
        &profile,
        dir.path(),
        Duration::from_secs(3600),
        &mock_server.uri(),
    );

    // The resolver's refresh will try to acquire the lock and fail.
    let result = resolver.refresh(TEST_DOMAIN).await;
    assert!(
        matches!(result, Err(CounterpartyError::WriterLocked)),
        "second acquire must return WriterLocked, got: {result:?}"
    );
}

#[tokio::test]
#[serial]
async fn explicit_reference_refresh_mints_at_the_profile_entry() {
    use stellar_agent_core::profile::schema::KeyringEntryRef;
    keyring_mock::install().unwrap();
    let dir = TempDir::new().unwrap();
    let server = MockServer::start().await;
    mount_stellar_toml_mock(&server, VALID_STELLAR_TOML).await;
    let name = "explicit-refresh";
    let reference = KeyringEntryRef::new("custom-cache", "custom-account");
    let resolver = StellarTomlResolver::with_test_base_url(
        name,
        reference.clone(),
        dir.path(),
        Duration::from_secs(3600),
        reqwest::Client::new(),
        server.uri(),
    );
    resolver.refresh(TEST_DOMAIN).await.unwrap();
    assert!(stellar_agent_network::keyring::load_hmac_key_32(&reference).is_ok());
    let canonical = KeyringEntryRef::default_counterparty_key(name);
    assert!(matches!(
        keyring_core::Entry::new(&canonical.service, &canonical.account)
            .unwrap()
            .get_password(),
        Err(keyring_core::Error::NoEntry)
    ));
    assert_eq!(resolver.list_cached().await.unwrap().len(), 1);
}
