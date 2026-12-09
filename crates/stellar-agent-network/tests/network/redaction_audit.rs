//! CaptureWriter-based redaction audit for the network stack.
//!
//! Wires [`stellar_agent_test_support::CaptureWriter`] to a subscriber using
//! [`stellar_agent_core::observability::RedactingJsonFormatter`] and exercises
//! the transaction-build path (drives `stellar-baselib`), the signing path
//! (drives `stellar_agent_network::signing`), and the RPC `fetch_account` path
//! (drives `stellar-rpc-client`).  After each operation, the captured output
//! is checked with [`stellar_agent_test_support::assert_no_secret_bytes`].
//!
//! # Filter level
//!
//! The common capture subscriber includes `info`, `warn`, and `error` events.
//! The counterparty fetch-failure test uses a separate `warn` filter.
//! These checks inspect formatted output captured by those subscribers.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test; panics/unwraps acceptable"
)]

use serde_json::json;
use stellar_agent_core::StellarAmount;
use stellar_agent_core::observability::RedactingJsonFormatter;
use stellar_agent_network::builder::{Asset, ClassicOpBuilder};
use stellar_agent_network::signing::SoftwareSigningKey;
use stellar_agent_network::signing::envelope_signing::attach_signature;
use stellar_agent_network::{StellarRpcClient, fetch_account};
use stellar_agent_test_support::testnet_strkeys::{
    TESTNET_FIXTURE_SEED, VERSION_PRIVATE_KEY, strkey_from_seed,
};
use stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr;
use stellar_agent_test_support::{CaptureWriter, EchoIdResponder, assert_no_secret_bytes};
use tracing_subscriber::{EnvFilter, Layer, fmt, layer::SubscriberExt};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer};

// ── Fixtures ──────────────────────────────────────────────────────────────────

const SRC_ACCOUNT: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
const DST_ACCOUNT: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";

// ── Helper: subscriber with CaptureWriter ─────────────────────────────────────

/// Build a `tracing_subscriber` registry wired to `writer` with the
/// `RedactingJsonFormatter` and an `info`-level filter.
fn make_capture_subscriber(writer: CaptureWriter) -> impl tracing::Subscriber + Send + Sync {
    let filter = EnvFilter::builder().parse_lossy("info");
    tracing_subscriber::registry().with(
        fmt::layer()
            .event_format(RedactingJsonFormatter::new())
            .with_writer(writer)
            .with_filter(filter),
    )
}

// ── Tests ─────────────────────────────────────────────────────────────────────

/// Successful transaction building leaves no secret-shaped text in captured
/// output from the redacting subscriber.
#[test]
fn build_path_does_not_leak_secret_key() {
    let s_strkey = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
    let writer = CaptureWriter::new();
    let subscriber = make_capture_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        let mut builder = ClassicOpBuilder::new(SRC_ACCOUNT, 101, TESTNET_PASSPHRASE, 100);
        builder
            .payment(
                DST_ACCOUNT,
                StellarAmount::from_stroops(10_000_000),
                &Asset::Native,
            )
            .expect("payment op must succeed");
        let _xdr = builder.build().expect("build must succeed");

        // A direct secret-field event exercises the formatter during capture.
        tracing::info!(note = %s_strkey, "redaction test marker");
    });

    let captured = writer.captured();
    // The injected S-strkey must be redacted.
    assert_no_secret_bytes(&captured);
}

/// Successful signing leaves no secret-shaped text in the redacting subscriber's
/// captured output.
///
/// Uses `SoftwareSigningKey::new_from_bytes` with `TESTNET_FIXTURE_SEED` to
/// create a signing key, then calls `attach_signature` to sign a test envelope.
///
/// # Design note
///
/// `tracing::subscriber::with_default` sets a thread-local override.
/// A blocking thread drives signing with `block_on` to keep that override
/// active while the future is polled.
#[tokio::test]
async fn signing_path_does_not_leak_secret_key() {
    let s_strkey = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);

    // Build an unsigned envelope (synchronous; no secret-key involved).
    let mut builder = ClassicOpBuilder::new(SRC_ACCOUNT, 101, TESTNET_PASSPHRASE, 100);
    builder
        .payment(
            DST_ACCOUNT,
            StellarAmount::from_stroops(10_000_000),
            &Asset::Native,
        )
        .expect("payment op");
    let unsigned_xdr = builder.build().expect("build");

    // Run signing on a blocking thread to allow block_on inside with_default.
    let unsigned_for_sign = unsigned_xdr.clone();
    let (signed_xdr, captured) = tokio::task::spawn_blocking(move || {
        let writer = CaptureWriter::new();
        let subscriber = make_capture_subscriber(writer.clone());
        let key = SoftwareSigningKey::new_from_bytes(TESTNET_FIXTURE_SEED);

        let signed = tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            // Inject the S-strkey to verify the subscriber intercepts it.
            tracing::info!(note = %s_strkey, "redaction test marker pre-sign");

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build single-thread runtime");
            let signed = rt
                .block_on(attach_signature(
                    &unsigned_for_sign,
                    &key,
                    TESTNET_PASSPHRASE,
                ))
                .expect("attach_signature must succeed");

            tracing::info!(note = %s_strkey, "redaction test marker post-sign");
            signed
        });

        (signed, writer.captured())
    })
    .await
    .expect("blocking task must not panic");

    assert_ne!(
        signed_xdr, unsigned_xdr,
        "signed envelope XDR must differ from unsigned input"
    );
    let captured_str = std::str::from_utf8(&captured).expect("captured logs must be valid UTF-8");
    assert!(
        captured_str.contains("redaction test marker pre-sign")
            && captured_str.contains("redaction test marker post-sign"),
        "capture subscriber must record signing markers"
    );
    assert_no_secret_bytes(&captured);
}

/// BIP-39 mnemonic phrases must not appear in the captured subscriber output.
///
/// Injects a 12-word mnemonic event and checks the formatted output for absence
/// of secret-shaped content.
#[test]
fn bip39_mnemonic_is_redacted_in_captured_output() {
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let writer = CaptureWriter::new();
    let subscriber = make_capture_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        // Emit the mnemonic as a field value; the subscriber must redact it.
        tracing::info!(phrase = mnemonic, "bip39 redaction test");
    });

    let captured = writer.captured();
    assert_no_secret_bytes(&captured);
}

/// An event with no secret-shaped content must pass `assert_no_secret_bytes`
/// without triggering a false positive.
#[test]
fn benign_event_passes_redaction_audit() {
    let writer = CaptureWriter::new();
    let subscriber = make_capture_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(
            operation = "stellar_pay_build",
            source = SRC_ACCOUNT,
            destination = DST_ACCOUNT,
            amount = "10 XLM",
            "payment build request"
        );
    });

    let captured = writer.captured();
    assert_no_secret_bytes(&captured);
}

// ── RPC path redaction tests ───────────────────────────────────────────────────

/// A real XDR-base64 `LedgerEntryData::Account` blob for a funded testnet
/// account. The fixture exercises `fetch_account` deserialization.
const FUNDED_ACCOUNT_XDR: &str = "AAAAAAAAAABzdv3ojkzWHMD7KUoXhrPx0GH18vHKV0ZfqpMiEblG1gAAAFwVZH3YAAABdgAAAQgAAAAFAAAA\
     AAAAAAAAAAAAAQAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAIAAAAAAAAAAAAAAAAAAAADAAAAAAAOZYQAAAAAaJsIJQ==";

/// The account address matching `FUNDED_ACCOUNT_XDR`.
const FUNDED_ACCOUNT_ADDRESS: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";

/// Captured redacting-subscriber output remains free of secret-shaped text
/// while `fetch_account` processes a response containing a fixture S-strkey.
/// The fixture places that value in an extra `_debug_hint` field.
///
/// # Design note
///
/// `tracing::subscriber::with_default` is thread-local.  The test drives the
/// async work on a single blocking thread using `spawn_blocking` + `block_on`,
/// the same pattern used by `signing_path_does_not_leak_secret_key`.
#[tokio::test]
async fn fetch_account_rpc_path_does_not_leak_secret_key() {
    let s_strkey = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
    let s_strkey_clone = s_strkey.clone();

    let mock_server = MockServer::start().await;
    let key_xdr = account_ledger_key_xdr(FUNDED_ACCOUNT_ADDRESS);

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(EchoIdResponder::new(json!({
            "entries": [
                {
                    "key": key_xdr,
                    "xdr": FUNDED_ACCOUNT_XDR,
                    "lastModifiedLedgerSeq": 2552504,
                    // This extra response field supplies secret-shaped input.
                    "_debug_hint": s_strkey_clone,
                }
            ],
            "latestLedger": 2552990
        })))
        .mount(&mock_server)
        .await;

    let mock_uri = mock_server.uri();

    let captured = tokio::task::spawn_blocking(move || {
        let writer = CaptureWriter::new();
        let subscriber = make_capture_subscriber(writer.clone());

        tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build single-thread runtime");

            // This test checks captured output without asserting the fetch result.
            let client = StellarRpcClient::new(&mock_uri).expect("mock URI must be valid");
            let _ = rt.block_on(fetch_account(&client, FUNDED_ACCOUNT_ADDRESS, &[]));

            // Direct injection exercises the formatter on this thread.
            tracing::info!(note = %s_strkey, "redaction probe via direct event");
        });

        writer.captured()
    })
    .await
    .expect("blocking task must not panic");

    assert_no_secret_bytes(&captured);
}

// ── Counterparty-substrate redaction tests ────────────────────────────────────

/// A failed counterparty fetch leaves no home-domain marker in captured
/// redacting-subscriber output at `warn` and `error` levels.
/// A benign warning confirms that capture is active.
#[tokio::test]
async fn counterparty_fetch_failed_does_not_leak_home_domain_in_log() {
    use std::time::Duration;
    use stellar_agent_core::profile::schema::KeyringEntryRef;
    use stellar_agent_network::counterparty::cache::StellarTomlResolver;
    use stellar_agent_network::counterparty::{CounterpartyError, CounterpartyResolver as _};

    // Use a domain name that would stand out if leaked.
    let unique_home_domain = "secret-counterparty-test-target.example.com";

    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.well-known/stellar.toml"))
        .respond_with(wiremock::ResponseTemplate::new(500))
        .expect(1)
        .mount(&mock_server)
        .await;
    let mock_uri = mock_server.uri();
    let cache_dir = tempfile::tempdir().expect("tempdir");
    let cache_path = cache_dir.path().to_path_buf();

    let writer = CaptureWriter::new();
    // This subscriber captures warn and error; the common helper also includes info.
    let filter = tracing_subscriber::EnvFilter::builder().parse_lossy("warn");
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .event_format(RedactingJsonFormatter::new())
            .with_writer(writer.clone())
            .with_filter(filter),
    );

    let (refresh_result, captured) = tokio::task::spawn_blocking(move || {
        let refresh_result = tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            tracing::warn!("counterparty redaction control marker");
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build runtime");
            let resolver = StellarTomlResolver::with_test_base_url(
                "redaction-audit",
                KeyringEntryRef::default_counterparty_key("redaction-audit"),
                &cache_path,
                Duration::from_secs(60),
                reqwest::Client::new(),
                &mock_uri,
            );
            rt.block_on(resolver.refresh(unique_home_domain))
        });
        (refresh_result, writer.captured_str())
    })
    .await
    .expect("blocking task must not panic");

    assert!(
        matches!(refresh_result, Err(CounterpartyError::FetchFailed { .. })),
        "failed refresh must return FetchFailed; got: {refresh_result:?}"
    );
    assert!(
        captured.contains("counterparty redaction control marker"),
        "warn capture must receive benign control events"
    );

    // The home_domain must not appear in error/warn-level log output.
    assert!(
        !captured.contains("secret-counterparty-test-target"),
        "home_domain must not appear in error/warn logs; found in: {}",
        &captured[..captured.len().min(500)]
    );
}

/// A directly injected fixture S-strkey is absent from the common subscriber's
/// captured formatted output.
#[tokio::test]
async fn counterparty_redaction_subscriber_scrubs_secret_strkey() {
    let writer = CaptureWriter::new();
    let subscriber = make_capture_subscriber(writer.clone());

    // A CRC-valid fixture S-strkey exercises the formatter's secret pattern.
    let secret_strkey = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(value = %secret_strkey, "counterparty redaction probe");
    });

    let captured = writer.captured_str();
    assert!(
        !captured.contains(&secret_strkey),
        "the redaction layer must scrub the S-strkey before it reaches the writer; got: {captured}"
    );
    assert_no_secret_bytes(&writer.captured());
}

/// A constructed cache I/O error displays its kind without the HOME path.
///
/// `CounterpartyError::Io` carries only `kind` (an `io::ErrorKind`), not the
/// full path.
#[test]
fn counterparty_cache_io_error_does_not_expose_full_path() {
    use stellar_agent_network::CounterpartyError;

    let err = CounterpartyError::Io {
        kind: std::io::ErrorKind::PermissionDenied,
    };
    let display = format!("{err}");

    assert!(
        display.contains("PermissionDenied") || display.contains("permission denied"),
        "Io error display must mention the kind"
    );
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/user".to_owned());
    assert!(
        !display.contains(&home),
        "Io error must not contain HOME path; display = {display:?}"
    );
}
