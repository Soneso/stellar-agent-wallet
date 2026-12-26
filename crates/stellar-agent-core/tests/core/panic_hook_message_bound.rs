//! Subprocess tests for the panic message the panic hook reports: its bound,
//! and its redaction with and without an installed subscriber.
//!
//! The panic hook is process-global, so each scenario runs in a freshly
//! spawned copy of this test binary. The child initializes the JSON subscriber
//! with the panic hook, panics inside `catch_unwind`, and the parent reads the
//! `panic_message` field from the JSON event the child wrote to stderr, or the
//! line the hook writes there when no subscriber of the wallet takes the event.

#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "integration harness treats setup failures as test failures"
)]

use std::process::Command;

use serde_json::Value;
use stellar_agent_core::observability::env_var;

/// Holds the scenario the spawned copy of this test binary runs.
const HELPER_ENV: &str = "STELLAR_AGENT_PANIC_HOOK_HELPER";

/// The hook's message cap in bytes, repeated here because the hook's constant is
/// private.
const PANIC_MESSAGE_MAX_BYTES: usize = 256;

/// Marker the hook appends to a message longer than the cap.
const TRUNCATION_MARKER: &str = "...[TRUNCATED]";

/// Message that fits under the cap.
const SHORT_MESSAGE: &str = "short panic message";

/// Byte offset at which the secret strkey starts in the straddle scenario;
/// the 56-byte strkey spans the cap at [`PANIC_MESSAGE_MAX_BYTES`].
const STRADDLE_OFFSET: usize = 236;

/// The text that replaces a masked value.
const MASK: &str = "[REDACTED]";

/// An [`env_var::LOG_LEVEL`] value that is no log filter.
const INVALID_FILTER: &str = "a=b=c";

/// Prefix of a scenario that installs the subscriber with the filter behind it.
const FILTER_SCENARIO: &str = "filter ";

/// A mnemonic of 12 words from the BIP-39 list.
const PHRASE: &str =
    "abandon ability able about above absent absorb abstract absurd abuse access accident";

fn secret_strkey() -> String {
    stellar_strkey::Unredacted(&stellar_strkey::ed25519::PrivateKey([7u8; 32]))
        .to_string()
        .as_str()
        .to_owned()
}

fn straddle_message() -> String {
    let mut msg = "x".repeat(STRADDLE_OFFSET);
    msg.push_str(&secret_strkey());
    msg.push_str(&"y".repeat(64));
    msg
}

/// A message with a line break, a terminal code, a secret strkey, and a quoted
/// mnemonic that starts at [`STRADDLE_OFFSET`] once the strkey is masked and
/// spans the cap at [`PANIC_MESSAGE_MAX_BYTES`] while it is not masked itself.
fn secrets_message(strkey: &str, phrase: &str) -> String {
    let mut msg = format!("first line\n\u{1b}[31m{strkey} ");
    let masked_len = msg.len() - strkey.len() + MASK.len();
    msg.push_str(&"x".repeat(STRADDLE_OFFSET - masked_len));
    msg.push_str(&format!("\"{phrase}\""));
    msg
}

/// Runs the helper scenario and returns its stderr.
fn helper_stderr(scenario: &str) -> String {
    let current_exe = std::env::current_exe().expect("current test binary path");
    let output = Command::new(current_exe)
        .args([
            "--exact",
            "panic_hook_message_bound::helper_entrypoint",
            "--nocapture",
        ])
        .env(HELPER_ENV, scenario)
        // Read only by the scenario without a filter override.
        .env(env_var::LOG_LEVEL, INVALID_FILTER)
        .env_remove(env_var::RUST_LOG_FALLBACK)
        .output()
        .expect("helper process runs");
    let stderr = String::from_utf8(output.stderr).expect("helper stderr is UTF-8");
    assert!(output.status.success(), "helper failed; stderr:\n{stderr}");
    stderr
}

/// Runs the helper scenario and returns the JSON panic event it logged.
fn logged_panic_event(scenario: &str) -> Value {
    let stderr = helper_stderr(scenario);
    stderr
        .lines()
        .filter(|line| line.starts_with('{'))
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|event| event["target"] == "stellar_agent_core::observability::panic")
        .unwrap_or_else(|| panic!("no panic event on stderr:\n{stderr}"))
}

/// Returns the `panic_message` field of a logged panic event.
fn panic_message(event: &Value) -> String {
    event["fields"]["panic_message"]
        .as_str()
        .unwrap_or_else(|| panic!("panic event carries no panic_message: {event}"))
        .to_owned()
}

#[test]
fn panic_hook_caps_a_long_message() {
    let event = logged_panic_event("long");
    let logged = panic_message(&event);
    assert_eq!(
        event["fields"]["panic_message_truncated"],
        Value::Bool(true),
        "a cut message carries the truncation flag: {event}"
    );

    assert!(
        logged.len() <= PANIC_MESSAGE_MAX_BYTES + TRUNCATION_MARKER.len(),
        "logged panic message is {} bytes",
        logged.len()
    );
    assert!(logged.ends_with(TRUNCATION_MARKER), "{logged}");
    assert!(logged.starts_with(&"q".repeat(64)), "{logged}");
}

#[test]
fn panic_hook_redacts_a_strkey_straddling_the_cap() {
    let strkey = secret_strkey();
    let event = logged_panic_event("straddle");
    let logged = panic_message(&event);
    assert_eq!(
        event["fields"]["panic_message_truncated"],
        Value::Bool(true),
        "a cut message carries the truncation flag: {event}"
    );

    assert!(
        logged.len() <= PANIC_MESSAGE_MAX_BYTES + TRUNCATION_MARKER.len(),
        "logged panic message is {} bytes",
        logged.len()
    );
    assert!(logged.starts_with(&"x".repeat(STRADDLE_OFFSET)), "{logged}");
    // No eight-character window of the strkey reaches the log.
    for start in 0..=strkey.len() - 8 {
        let fragment = &strkey[start..start + 8];
        assert!(
            !logged.contains(fragment),
            "logged panic message carries strkey fragment {fragment:?}: {logged}"
        );
    }
}

#[test]
fn panic_hook_logs_a_short_message_whole_without_the_truncation_flag() {
    let event = logged_panic_event("short");
    assert_eq!(panic_message(&event), SHORT_MESSAGE);
    assert!(
        event["fields"].get("panic_message_truncated").is_none(),
        "a message that fits carries no truncation flag: {event}"
    );
}

/// The hook masks the message by the same rules whether it logs the panic or
/// writes its one line to stderr itself: after a failed initialization, and when
/// the filter drops the event.
#[test]
fn panic_hook_redacts_with_and_without_a_subscriber() {
    let masked = secrets_message(MASK, MASK);

    assert_eq!(panic_message(&logged_panic_event("secrets")), masked);

    let filtered = ["off", "stellar_agent_cli=debug", "[{request_id}]=error"]
        .map(|filter| format!("{FILTER_SCENARIO}{filter}"));
    for scenario in ["invalid filter", "foreign subscriber", "second logger"]
        .into_iter()
        .chain(filtered.iter().map(String::as_str))
    {
        let stderr = helper_stderr(scenario);
        assert!(stderr.starts_with("panic at "), "{scenario}: {stderr}");
        assert!(
            stderr.ends_with(&format!(": {masked:?}\n")),
            "{scenario}: {stderr}"
        );
        assert_eq!(stderr.lines().count(), 1, "{scenario}: {stderr}");
    }
}

#[test]
fn helper_entrypoint() {
    let Ok(scenario) = std::env::var(HELPER_ENV) else {
        return;
    };
    let message = match scenario.as_str() {
        "long" => "q".repeat(10 * 1024),
        "short" => SHORT_MESSAGE.to_owned(),
        "straddle" => straddle_message(),
        other
            if other.starts_with(FILTER_SCENARIO)
                || [
                    "secrets",
                    "invalid filter",
                    "foreign subscriber",
                    "second logger",
                ]
                .contains(&other) =>
        {
            secrets_message(&secret_strkey(), PHRASE)
        }
        other => panic!("unknown scenario {other}"),
    };

    let mut config = stellar_agent_core::observability::SubscriberConfig::default()
        .with_format_override(Some(stellar_agent_core::observability::FormatChoice::Json))
        .with_filter_override(Some(tracing_subscriber::EnvFilter::new("info")))
        .with_install_log_bridge(false)
        .with_install_panic_hook(true);
    let installs = match scenario.as_str() {
        "invalid filter" => {
            config = config.with_filter_override(None);
            false
        }
        "foreign subscriber" => {
            // Writes to stderr, so an event of the hook would add a line there.
            tracing::subscriber::set_global_default(
                tracing_subscriber::fmt()
                    .with_writer(std::io::stderr)
                    .finish(),
            )
            .expect("the foreign subscriber installs first");
            false
        }
        "second logger" => {
            tracing_log::LogTracer::init().expect("the other logger installs first");
            config = config.with_install_log_bridge(true);
            false
        }
        other => {
            if let Some(filter) = other.strip_prefix(FILTER_SCENARIO) {
                config =
                    config.with_filter_override(Some(tracing_subscriber::EnvFilter::new(filter)));
            }
            true
        }
    };
    let installed = stellar_agent_core::observability::init_subscriber_with(config);
    assert_eq!(installed.is_ok(), installs, "{scenario}: {installed:?}");

    let caught = std::panic::catch_unwind(move || panic!("{message}"));
    assert!(caught.is_err(), "the helper closure panics");
}
