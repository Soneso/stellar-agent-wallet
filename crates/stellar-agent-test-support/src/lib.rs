//! Helpers for the tests of the wallet crates: log and secret checks, an
//! in-memory keyring, isolated storage, mocked RPC endpoints, and live testnet
//! setup.
//!
//! The crate is published because `stellar-agent-core`,
//! `stellar-agent-network`, and `stellar-agent-defi` have it as an optional
//! dependency behind their `test-helpers` feature. Never enable that feature
//! in a production binary. The API has no stability promise.
//!
//! # Process-global state
//!
//! The guards of [`env_guard`] and the stores of [`keyring_mock`] change the
//! whole process. A test that uses one holds the same `serial_test` key
//! (`#[serial]`) as every test of its binary that reads or changes that state.
//!
//! # Cargo features
//!
//! - `wiremock-helpers`: `echo_id_responder` and `rpc_credential`.
//! - `test-helpers`: all of `wiremock-helpers`, and `auth_tree_rpc`, `fifo` (on
//!   Unix), `rule_install_fixture`, `signed_auth`, `signed_envelope`, `timing`,
//!   `webauthn`, `window_file`, `xdr_fixtures`, and `second_loopback_host`.
//! - `testnet-helpers`: `testnet_helpers`, which uses the live network, and
//!   `signed_auth` and `timing`.
//! - `verifier-registry`: `verifier_registry`.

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

/// Holds a process-global test flag at `true` until it drops, also in a panic.
///
/// The drop stores `false` whatever the flag held before, so guards of one flag
/// do not nest. Tests that share the flag run under `#[serial]`.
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

/// Returns the SHA-256 digest of a file in lowercase hex.
///
/// # Panics
///
/// Panics if the file cannot be read.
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
/// A wrong path is a missing file too, so a test that asserts the absence of a
/// row also has to show that the path is right.
///
/// # Panics
///
/// Panics on every other read error, so that such a test cannot pass on a log
/// it did not read.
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
/// authorization.
///
/// It is `secondary.url` of the TOML text in
/// `STELLAR_AGENT_ACCEPTANCE_PROVIDERS`. The first valid value holds for the
/// rest of the process.
///
/// Only `schema` and `secondary.url` are checked. The operator has to name a
/// host other than the primary's. The target
/// `provider_preflight_testnet_acceptance` of `stellar-agent-cli` checks the
/// whole manifest.
///
/// # Panics
///
/// Panics when the variable is unset or not Unicode, when the manifest is not
/// TOML of schema 1, or when the URL is missing or not `http` or `https`. The
/// message is a fixed reason and never quotes the manifest, which can hold
/// credentials.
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

/// Returns a URL that reaches the loopback mock server at `uri` under the host
/// name `localhost`.
///
/// A smart-account signing path refuses a secondary endpoint on the primary's
/// host. A test whose two endpoints may give the same answers passes this URL as
/// the secondary and needs only one mock server.
///
/// The URL keeps the scheme and path of `uri` and names the port of a forwarder.
/// The mock's own port would be unsafe: the mock listens on `127.0.0.1` alone,
/// and `localhost` can resolve to `::1`, where another process may listen. The
/// forwarder listens on both addresses, or on `127.0.0.1` alone on a host
/// without an IPv6 loopback.
///
/// The forwarder has its own runtime, so it also serves a subprocess while the
/// test blocks its thread. Keep the mock server alive while the URL is in use. The
/// forwarder runs until the process ends, so without the mock it leads to any
/// server that takes the mock's port.
///
/// # Panics
///
/// Panics when `uri` is not an `http` or `https` URL on `127.0.0.1` with a port,
/// or when the forwarder cannot be set up.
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

    /// Returns the panic message of `failing`. A literal message is a `&str` and fails
    /// here.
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
