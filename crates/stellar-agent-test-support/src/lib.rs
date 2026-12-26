//! Test harness for log-capture, secret-leakage assertions, and Stellar test
//! fixtures.
//!
//! ## What this crate provides
//!
//! - [`log_capture`] + [`secret_patterns`] — capture the bytes a `tracing`
//!   fmt layer writes during a test and assert that no secret material
//!   (Stellar S-strkeys, BIP-39 mnemonic words, sensitive field values) appears
//!   in them.
//! - [`WarningCapture`] records the fields of each warning a test emits.
//! - [`keyring_mock`] — redirect `keyring_core` calls to an in-memory store
//!   during unit tests, so no OS keychain dialog appears in `cargo test`.
//! - `xdr_fixtures`, [`testnet_strkeys`], `verifier_registry`,
//!   `echo_id_responder` — Stellar XDR / strkey fixtures and HTTP/contract
//!   test doubles for consumer crates' tests.
//! - `rpc_request_count` counts a mock server's requests for one RPC method,
//!   `rpc_requests` returns all of them, and `sent_envelopes` the envelopes
//!   among them.
//! - `rpc_credential`: a mocked RPC endpoint that wants a credential or refuses
//!   a request with an HTTP status.
//! - `second_loopback_host` names a loopback mock server under a second
//!   host, reached through a forwarder on both loopback families, for the
//!   secondary endpoint of a smart-account signing path.
//! - `signed_auth` verifies the authorization entries a smart-account flow
//!   signs against the payload of CAP-0071-02.
//! - `signed_envelope` — envelopes whose signatures are real and whose
//!   source accounts are answerable by a mocked `getLedgerEntries`, for tests
//!   that exercise a submit path.
//! - `auth_tree_rpc`: a mocked RPC endpoint whose simulation hands an
//!   authorizing address an invocation tree the test chooses, for tests that
//!   drive a whole adapter submit flow.
//! - `testnet_helpers`: live-network helpers (Friendbot funding, RPC) for
//!   consumer crates' testnet-acceptance tests; behind the `testnet-helpers`
//!   feature and exercised only by those live tests.
//! - [`env_guard::StellarAgentHomeGuard`] — RAII guard overriding
//!   `STELLAR_AGENT_HOME` for tests that exercise the wallet's
//!   home-directory resolution; callers serialise with `#[serial]`.
//! - `fifo` plants a FIFO at a path the code under test reads and fails a
//!   reader that waits for a writer.
//! - [`profile_fixtures`] — profile-TOML bytes shared by both binaries'
//!   process-level tests, so a parity assertion compares one file rather than
//!   two hand-copied literals. Its
//!   [`unique_profile_name`](profile_fixtures::unique_profile_name) gives each
//!   test a profile name no other test shares.
//! - [`env_guard::ProfileEnvVarGuard`] — RAII guard clearing
//!   `STELLAR_AGENT_PROFILE` for in-process tests that exercise the
//!   "no profile was named" branch; callers serialise with `#[serial]`.
//! - [`connection_counter::ConnectionCounter`] counts the connections a
//!   loopback TCP listener accepts, for tests that assert no contact with an
//!   `https://` endpoint.
//! - `webauthn::TestAuthenticator` signs real ES256 WebAuthn assertions
//!   with a fixed P-256 key, for tests of the assertion verifiers.
//! - [`read_or_empty`] reads a file that may not exist yet and fails the test
//!   on every other read error.
//! - `window_file` reads the JSON body of a policy window file without what
//!   native coverage sets, for tests that compare whole files.
//! - [`source_order`] asserts that one call sits between two others inside a
//!   production function, for tests that pin the order of a read, an
//!   acquisition, and a signer load.
//! - [`rejected_value`] asserts that an error and its source chain never
//!   repeat a value the wallet rejected.
//! - `rule_install_fixture`: independent `add_context_rule` install-argument
//!   oracle shared by CLI and MCP production-builder parity tests.
//!
//! This crate is consumed only as a `[dev-dependencies]` entry
//! (`publish = false`); it is never a runtime dependency, so its `pub` helpers
//! carry no production reachability.
//!
//! ## Cargo features
//!
//! - `test-helpers` — XDR fixtures + wiremock doubles (heavier deps).
//! - `testnet-helpers` — live-network helpers (network-only).
//! - `verifier-registry` — WebAuthn-verifier WASM registry.
//! - `wiremock-helpers` — HTTP test doubles.

#[cfg(feature = "test-helpers")]
pub mod auth_tree_rpc;
pub mod cli_child;
pub mod command_text;
pub mod connection_counter;
#[cfg(feature = "wiremock-helpers")]
pub mod echo_id_responder;
pub mod env_guard;
#[cfg(all(unix, feature = "test-helpers"))]
pub mod fifo;
pub mod keyring_mock;
pub mod log_capture;
#[cfg(feature = "test-helpers")]
mod loopback_forwarder;
pub mod profile_fixtures;
pub mod rejected_value;
#[cfg(feature = "wiremock-helpers")]
pub mod rpc_credential;
#[cfg(feature = "test-helpers")]
pub mod rule_install_fixture;
pub mod sandbox;
pub mod secret_patterns;
#[cfg(any(feature = "test-helpers", feature = "testnet-helpers"))]
pub mod signed_auth;
#[cfg(feature = "test-helpers")]
pub mod signed_envelope;
pub mod source_order;
#[cfg(feature = "testnet-helpers")]
pub mod testnet_helpers;
pub mod testnet_strkeys;
#[cfg(any(feature = "test-helpers", feature = "testnet-helpers"))]
pub mod timing;
#[cfg(feature = "verifier-registry")]
pub mod verifier_registry;
#[cfg(feature = "test-helpers")]
pub mod webauthn;
#[cfg(feature = "test-helpers")]
pub mod window_file;
#[cfg(feature = "test-helpers")]
pub mod xdr_fixtures;

mod bip39_english;

pub use connection_counter::ConnectionCounter;
#[cfg(feature = "test-helpers")]
pub use echo_id_responder::SubmissionEchoResponder;
#[cfg(feature = "wiremock-helpers")]
pub use echo_id_responder::{
    EchoIdResponder, KeyedLedgerEntriesResponder, rpc_request_count, rpc_requests, sent_envelopes,
};
pub use env_guard::{ProfileEnvVarGuard, StellarAgentHomeGuard};
pub use log_capture::{
    CaptureWriter, RAW_TRANSPORT_LOG_TARGET, RedactionStrictSubscriber, WarningCapture,
    inert_dispatcher, with_captured_logs,
};

/// Sets a process-global [`std::sync::atomic::AtomicBool`] hook to `true` for
/// the guard's lifetime and clears it on drop, including on panic.
///
/// Callers serialize tests that share the guarded flag with `#[serial]`.
#[must_use]
pub struct AtomicBoolGuard(&'static std::sync::atomic::AtomicBool);

impl AtomicBoolGuard {
    /// Sets `flag` to `true` until the returned guard drops.
    pub fn set(flag: &'static std::sync::atomic::AtomicBool) -> Self {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        Self(flag)
    }
}

impl Drop for AtomicBoolGuard {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}
pub use secret_patterns::assert_no_secret_bytes;
#[cfg(feature = "test-helpers")]
pub use signed_envelope::{
    SignedTestEnvelope, SignedTestEnvelopeBuilder, send_transaction_hash_hex, transaction_hash_hex,
};

/// Returns the hexadecimal SHA-256 digest of a fixture file.
///
/// # Panics
/// Panics if the fixture file cannot be read.
#[cfg(feature = "test-helpers")]
#[must_use]
#[allow(
    clippy::expect_used,
    reason = "an unreadable fixture fails the calling test"
)]
pub fn file_sha256(path: &std::path::Path) -> String {
    signed_envelope::sha256_hex(&std::fs::read(path).expect("fixture file is readable"))
}

/// Returns the text of a file that the code under test creates on its first
/// write, such as an audit log. A missing file is empty.
///
/// # Panics
///
/// Panics on every other read error, so a test that asserts the absence of a
/// row cannot pass on a log it did not read.
#[must_use]
#[allow(
    clippy::panic,
    reason = "a file that cannot be read fails the calling test"
)]
pub fn read_or_empty(path: &std::path::Path) -> String {
    match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => panic!("{} cannot be read: {error}", path.display()),
    }
}

const ACCEPTANCE_PROVIDERS_ENV: &str = "STELLAR_AGENT_ACCEPTANCE_PROVIDERS";

fn secondary_url_from_manifest(text: &str) -> Result<String, &'static str> {
    if text.trim().is_empty() {
        return Err("manifest is empty");
    }
    let manifest = text
        .parse::<toml::Table>()
        .map_err(|_| "manifest is not TOML")?;
    let schema = manifest
        .get("schema")
        .and_then(toml::Value::as_integer)
        .ok_or("schema must be an integer")?;
    if schema != 1 {
        return Err("schema must equal 1");
    }
    let secondary = manifest
        .get("secondary")
        .and_then(toml::Value::as_table)
        .ok_or("secondary must be a table")?;
    let url = secondary
        .get("url")
        .and_then(toml::Value::as_str)
        .ok_or("secondary.url must be a string")?;
    if url.trim().is_empty() {
        return Err("secondary.url is empty");
    }
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return Err("secondary.url must use http or https");
    }
    Ok(url.to_owned())
}

/// The second testnet RPC endpoint of a live suite that signs a smart-account
/// authorization, from `secondary.url` in the inline TOML manifest supplied by
/// `STELLAR_AGENT_ACCEPTANCE_PROVIDERS`.
///
/// This extraction checks only `schema` and `secondary.url`. The secondary must
/// sit on a host other than the primary's. Provider preflight validates the full
/// manifest, authentication, distinct hosts and the independence attestation.
///
/// # Panics
///
/// Panics with a fixed reason when the variable is unset or not Unicode, the
/// manifest is empty or invalid, or its secondary URL is empty or lacks an
/// `http://` or `https://` prefix. Schema version 1 is required.
#[must_use]
#[allow(
    clippy::panic,
    reason = "invalid operator configuration must fail the calling live test with a fixed reason"
)]
pub fn testnet_secondary_rpc_url() -> &'static str {
    static URL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    URL.get_or_init(|| {
        let manifest = std::env::var(ACCEPTANCE_PROVIDERS_ENV).map_err(|error| match error {
            std::env::VarError::NotPresent => "variable is unset",
            std::env::VarError::NotUnicode(_) => "variable is not Unicode",
        });
        manifest
            .and_then(|text| secondary_url_from_manifest(&text))
            .unwrap_or_else(|reason| panic!("{ACCEPTANCE_PROVIDERS_ENV}: {reason}"))
    })
}

/// The URL of a loopback mock server under a second host name.
///
/// A smart-account signing path refuses a secondary endpoint on the primary's
/// host, so a test whose endpoints may report the same answers keeps one mock
/// server and passes this URL as the secondary. The URL keeps the scheme and
/// path of `uri` and names `localhost` at the port of a forwarder that copies
/// every connection to the mock.
///
/// The mock listens on `127.0.0.1` alone and `localhost` may resolve to `::1`
/// first, so `localhost` at the mock's own port can reach another process's
/// listener on `[::1]`. The forwarder listens on one port of both loopback
/// families, or on `127.0.0.1` alone on a host without an IPv6 loopback. It
/// runs on a runtime of its own, so a test that blocks its thread while a
/// subprocess uses the URL is served. One forwarder serves each mock port for
/// the rest of the process.
///
/// # Panics
///
/// Panics when `uri` is not an `http` or `https` URL on `127.0.0.1` with a
/// port, the form a `wiremock` server reports, or when the forwarder cannot
/// be set up.
#[cfg(feature = "test-helpers")]
#[must_use]
pub fn second_loopback_host(uri: &str) -> String {
    let (scheme, rest) = uri
        .split_once("://")
        .filter(|(scheme, _)| matches!(*scheme, "http" | "https"))
        .unwrap_or_else(|| panic_on_uri(uri));
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let mock_port = authority
        .strip_prefix("127.0.0.1:")
        .and_then(|port| port.parse::<u16>().ok())
        .unwrap_or_else(|| panic_on_uri(uri));
    let port = loopback_forwarder::forwarder_port(mock_port);
    format!("{scheme}://localhost:{port}{path}")
}

/// Fails the calling test on a URL [`second_loopback_host`] cannot take.
#[cfg(feature = "test-helpers")]
#[allow(
    clippy::panic,
    reason = "a fixture that cannot be set up fails the calling test"
)]
fn panic_on_uri(uri: &str) -> ! {
    panic!("second_loopback_host takes a loopback mock URL with a port, got {uri}")
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::print_stdout,
        reason = "fixtures assert child results through tagged stdout"
    )]

    use super::ACCEPTANCE_PROVIDERS_ENV;

    /// Runs `failing` and returns the formatted message of its panic.
    pub(crate) fn panic_message(failing: impl FnOnce()) -> String {
        *std::panic::catch_unwind(std::panic::AssertUnwindSafe(failing))
            .unwrap_err()
            .downcast::<String>()
            .unwrap()
    }

    const CHILD: &str = "STELLAR_AGENT_SECONDARY_URL_CHILD";
    const SENTINEL: &str = "manifest-private-sentinel";

    fn secondary_child(test: &str, manifest: Option<&std::ffi::OsStr>) -> std::process::Output {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        crate::cli_child::filter_wallet_environment(&mut command);
        command
            .args(["--exact", test, "--nocapture"])
            .env(CHILD, "1");
        command.env(
            ["STELLAR_AGENT_TESTNET_", "SECONDARY_RPC_URL"].concat(),
            "https://former.example/manifest-private-sentinel",
        );
        if let Some(value) = manifest {
            command.env(ACCEPTANCE_PROVIDERS_ENV, value);
        }
        command.output().unwrap()
    }

    #[test]
    fn secondary_url_comes_from_provider_manifest() {
        if std::env::var_os(CHILD).is_some() {
            println!("SECONDARY_URL={}", super::testnet_secondary_rpc_url());
            return;
        }
        for manifest in [
            "schema = 1\n[primary]\nurl = 'https://primary.example'\n[secondary]\nurl = 'https://secondary.example'\n[oracle]\nurl = 'https://oracle.example'",
            "schema = 1\n[secondary]\nurl = 'https://secondary.example'",
            "schema = 1\n[secondary]\nurl = 'http://secondary.example'",
        ] {
            let output = secondary_child(
                "tests::secondary_url_comes_from_provider_manifest",
                Some(manifest.as_ref()),
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{stderr}");
            let tagged: Vec<_> = stdout
                .lines()
                .filter(|line| line.starts_with("SECONDARY_URL="))
                .collect();
            let expected = if manifest.contains("'http://") {
                "SECONDARY_URL=http://secondary.example"
            } else {
                "SECONDARY_URL=https://secondary.example"
            };
            assert_eq!(tagged, [expected]);
            assert!(!stderr.contains("panicked"), "{stderr}");
        }
    }

    #[test]
    fn secondary_manifest_errors_have_no_fallback() {
        if std::env::var_os(CHILD).is_some() {
            println!("SECONDARY_URL={}", super::testnet_secondary_rpc_url());
            return;
        }
        let cases = [
            (None, "variable is unset"),
            (Some(""), "manifest is empty"),
            (Some(" \n\t"), "manifest is empty"),
            (Some("[broken"), "manifest is not TOML"),
            (
                Some("[secondary]\nurl = 'https://secondary.example'"),
                "schema must be an integer",
            ),
            (Some("schema = '1'"), "schema must be an integer"),
            (Some("schema = 2"), "schema must equal 1"),
            (Some("schema = 1"), "secondary must be a table"),
            (
                Some("schema = 1\nsecondary = 'wrong'"),
                "secondary must be a table",
            ),
            (
                Some("schema = 1\n[secondary]"),
                "secondary.url must be a string",
            ),
            (
                Some("schema = 1\n[secondary]\nurl = 7"),
                "secondary.url must be a string",
            ),
            (
                Some("schema = 1\n[secondary]\nurl = ''"),
                "secondary.url is empty",
            ),
            (
                Some("schema = 1\n[secondary]\nurl = '   '"),
                "secondary.url is empty",
            ),
            (
                Some("schema = 1\n[secondary]\nurl = 'ftp://manifest-private-sentinel'"),
                "secondary.url must use http or https",
            ),
        ];
        let cases: Vec<(Option<std::ffi::OsString>, &str)> = cases
            .into_iter()
            .map(|(value, reason)| {
                (
                    value.map(|text| {
                        if text.trim().is_empty() {
                            text.into()
                        } else {
                            format!("{text}\n# {SENTINEL}").into()
                        }
                    }),
                    reason,
                )
            })
            .collect();
        #[cfg(unix)]
        let cases = {
            use std::os::unix::ffi::OsStringExt as _;
            let mut cases = cases;
            cases.insert(
                3,
                (
                    Some(std::ffi::OsString::from_vec(
                        b"manifest-private-sentinel\xff".to_vec(),
                    )),
                    "variable is not Unicode",
                ),
            );
            cases
        };
        for (manifest, reason) in cases {
            let output = secondary_child(
                "tests::secondary_manifest_errors_have_no_fallback",
                manifest.as_deref(),
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{reason}: expected refusal");
            assert!(
                stderr.contains(&format!("{ACCEPTANCE_PROVIDERS_ENV}: {reason}")),
                "{reason}: {stderr}"
            );
            assert!(
                !stdout.contains(SENTINEL) && !stderr.contains(SENTINEL),
                "{reason}: leaked manifest"
            );
        }
    }
}
