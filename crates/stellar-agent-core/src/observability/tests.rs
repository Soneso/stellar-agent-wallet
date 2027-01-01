//! Unit and integration tests for [`super`] (the `observability` module).
//!
//! `super::*` glob-imports every production item including private helpers
//! used by the redaction invariants.

#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "test-only: panics are acceptable in test assertions"
)]

use super::*;
use stellar_agent_test_support::assert_no_secret_bytes;

/// The scenario a child process of this test binary runs.
const CHILD_SCENARIO: &str = "STELLAR_AGENT_OBSERVABILITY_CHILD";

/// A child ends within milliseconds; the limit only bounds a deadlock.
const CHILD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// A command that runs only `test` of this module, with `scenario` in
/// [`CHILD_SCENARIO`].
fn child_command(test: &str, scenario: &str) -> std::process::Command {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            &format!("observability::tests::{test}"),
            "--nocapture",
        ])
        .env(CHILD_SCENARIO, scenario);
    command
}

/// Runs a [`child_command`], asserts that its test passes within
/// [`CHILD_DEADLINE`], and returns its stderr.
fn child_stderr(mut command: std::process::Command) -> String {
    use std::io::{Read as _, Seek as _};

    // Files, unlike pipes, never block a child that writes much.
    let files = [tempfile::tempfile().unwrap(), tempfile::tempfile().unwrap()];
    let mut child = command
        .stdout(files[0].try_clone().unwrap())
        .stderr(files[1].try_clone().unwrap())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + CHILD_DEADLINE;
    let mut status = child.try_wait().unwrap();
    while status.is_none() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
        status = child.try_wait().unwrap();
    }
    if status.is_none() {
        child.kill().unwrap();
        child.wait().unwrap();
    }
    let [stdout, stderr] = files.map(|mut file| {
        let mut text = String::new();
        file.rewind().unwrap();
        file.read_to_string(&mut text).unwrap();
        text
    });
    assert!(
        status.is_some_and(|status| status.success()) && stdout.contains("1 passed; 0 failed"),
        "{command:?} ended with {status:?} (None: killed at the deadline): \
         stdout={stdout} stderr={stderr}"
    );
    stderr
}

/// Installs the subscriber as a binary does, with `format` on stderr.
fn install_subscriber(format: &str) {
    init_subscriber_with(
        SubscriberConfig::default()
            .with_format_override(Some(FormatChoice::parse_format_str(format)))
            .with_filter_override(Some(EnvFilter::new("info"))),
    )
    .unwrap();
}

#[test]
fn redact_path_in_message_strips_home_prefix() {
    let out = redact_path_in_message_with_home(
        "open: /tmp/wallet-test/.config/stellar-agent/testnet/secrets.json: Permission denied",
        "/tmp/wallet-test",
    );

    assert!(out.contains("<HOME>/.config/stellar-agent/testnet/secrets.json"));
    assert!(!out.contains("/tmp/wallet-test"));
}

#[test]
fn redact_path_in_message_passthrough_when_no_home_match() {
    assert_eq!(
        redact_path_in_message_with_home("connection refused", "/tmp/wallet-test"),
        "connection refused"
    );
}

#[test]
fn redact_path_in_message_strips_the_account_home_when_home_is_unset() {
    let test = "redact_path_in_message_strips_the_account_home_when_home_is_unset";
    if std::env::var_os(CHILD_SCENARIO).is_none() {
        let mut command = child_command(test, "home unset");
        command.env_remove("HOME");
        child_stderr(command);
        return;
    }
    let home = account_home().unwrap();
    assert_eq!(
        redact_path_in_message(&format!("open: {}/x: ENOENT", home.display())),
        "open: <HOME>/x: ENOENT"
    );
}

/// Only the home folder itself is replaced: not a folder whose name starts with
/// its name, not the tail of a longer path, and no bare root.
#[test]
fn redact_path_in_message_replaces_whole_home_folders_only() {
    for (home, message, expected) in [
        ("/home/al", "/home/al/x", "<HOME>/x"),
        ("/home/al", "/home/al", "<HOME>"),
        ("/home/al", "in /home/al.", "in <HOME>."),
        ("/home/al", "/home/alice", "/home/alice"),
        ("/home/al", "/home/al\u{e9}", "/home/al\u{e9}"),
        ("/home/al", "/home/al.bak", "/home/al.bak"),
        ("/home/al", "/home/al_x", "/home/al_x"),
        ("/home/al", "/home/al-x", "/home/al-x"),
        ("/home/al", "/home/al-x /home/al/x", "/home/al-x <HOME>/x"),
        ("/home/al/", "/home/al/x", "<HOME>/x"),
        ("/root", "/var/chroot/root/cfg", "/var/chroot/root/cfg"),
        ("/root", "/root/root/cfg", "<HOME>/root/cfg"),
        ("/home/al", "/x7/home/al/x", "/x7/home/al/x"),
        ("/home/al", "/x_/home/al/x", "/x_/home/al/x"),
        ("/home/al", "/x-/home/al/x", "/x-/home/al/x"),
        ("/home/al", "/x./home/al/x", "/x./home/al/x"),
        ("/home/al", "/\u{e9}/home/al/x", "/\u{e9}/home/al/x"),
        ("/home/al", "https://x/home/al/y", "https://x/home/al/y"),
        ("/home/al", "file:///home/al/x", "file://<HOME>/x"),
        ("/home/al", r#""read:\n/home/al/x""#, r#""read:\n<HOME>/x""#),
        (r"C:\Users\Al", r"C:\Users\Al\x", r"<HOME>\x"),
        (r"C:\Users\Al", r"C:\\Users\\Al\\x", r"<HOME>\\x"),
        (r"C:\Users\Al", r"C:\Users\Alice", r"C:\Users\Alice"),
        (r"C:\", r"C:\x", r"C:\x"),
    ] {
        assert_eq!(
            redact_path_in_message_with_home(message, home),
            expected,
            "home {home}, message {message}"
        );
    }
}

#[test]
fn redact_path_in_message_passthrough_when_home_is_root() {
    // HOME=/ is treated as no-redaction: literal-replace on "/" would shred
    // every path separator. The input passes through unchanged.
    assert_eq!(
        redact_path_in_message_with_home(
            "open: /tmp/wallet-test/.config/stellar-agent/testnet/secrets.json: Permission denied",
            "/",
        ),
        "open: /tmp/wallet-test/.config/stellar-agent/testnet/secrets.json: Permission denied"
    );
}

#[test]
fn redact_first5_last5_typical() {
    assert_eq!(redact_first5_last5("ABCDE12345FGHIJ"), "ABCDE...FGHIJ");
}

#[test]
fn redact_first5_last5_short_passthrough() {
    assert_eq!(redact_first5_last5("ABCDE"), "ABCDE");
}

#[test]
fn redact_first5_last5_unicode_counts_chars() {
    assert_eq!(redact_first5_last5("abcdé12345fghij"), "abcdé...fghij");
}

#[test]
fn redacted_strkey_from_full_is_serde_transparent() {
    let full = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
    let redacted = RedactedStrkey::from_full(full);
    assert_eq!(redacted.as_str(), "CAAAA...AD2KM");
    assert_eq!(
        serde_json::to_string(&redacted).unwrap(),
        "\"CAAAA...AD2KM\""
    );
}

#[test]
fn redacted_strkey_wraps_already_redacted_legacy_values() {
    let redacted = RedactedStrkey::from_already_redacted("CAAAA...AD2KM");
    assert_eq!(redacted.as_str(), "CAAAA...AD2KM");
}

#[test]
fn redacted_strkey_deserialize_round_trip_is_serde_transparent() {
    let json = "\"CAAAA...AD2KM\"";
    let parsed: RedactedStrkey = serde_json::from_str(json).unwrap();
    assert_eq!(parsed.as_str(), "CAAAA...AD2KM");
    assert_eq!(serde_json::to_string(&parsed).unwrap(), json);
}

/// `RedactedStrkey` derives `Hash` so callers can use it as a `HashMap` or
/// `HashSet` key (for example, audit-row deduplication).
#[test]
fn redacted_strkey_is_hash() {
    use std::collections::HashSet;
    let mut set: HashSet<RedactedStrkey> = HashSet::new();
    set.insert(RedactedStrkey::from_already_redacted("CAAAA...AD2KM"));
    set.insert(RedactedStrkey::from_already_redacted("CBBBB...YYYYY"));
    assert_eq!(set.len(), 2);
}

#[test]
fn is_loopback_http_url_accepts_loopback_hosts() {
    assert!(is_loopback_http_url("http://localhost:3000/approve/nonce"));
    assert!(is_loopback_http_url("http://127.0.0.1:3000/register/nonce"));
    assert!(is_loopback_http_url("http://[::1]:3000/approve/nonce"));
}

#[test]
fn is_loopback_http_url_rejects_non_loopback_or_non_http() {
    assert!(!is_loopback_http_url(
        "https://localhost:3000/approve/nonce"
    ));
    assert!(!is_loopback_http_url("http://evil.com/approve/nonce"));
    assert!(!is_loopback_http_url("not a url"));
}

#[test]
fn is_loopback_http_url_rejects_userinfo_bypass_form() {
    let parsed = url::Url::parse("http://localhost:3000@evil.com/path").unwrap();
    assert_eq!(parsed.host_str(), Some("evil.com"));
    assert!(!is_loopback_http_url(parsed.as_str()));
}

// ── FormatChoice precedence ───────────────────────────────────────────────

#[test]
fn format_choice_override_json() {
    assert_eq!(
        FormatChoice::from_env_and_tty(Some("json")),
        FormatChoice::Json
    );
}

#[test]
fn format_choice_override_pretty() {
    assert_eq!(
        FormatChoice::from_env_and_tty(Some("pretty")),
        FormatChoice::Pretty
    );
}

#[test]
fn format_choice_override_case_insensitive() {
    assert_eq!(
        FormatChoice::from_env_and_tty(Some("PRETTY")),
        FormatChoice::Pretty
    );
    assert_eq!(
        FormatChoice::from_env_and_tty(Some("JSON")),
        FormatChoice::Json
    );
}

#[test]
fn format_choice_override_unknown_falls_back_to_json() {
    assert_eq!(
        FormatChoice::from_env_and_tty(Some("unknown")),
        FormatChoice::Json
    );
}

#[test]
fn format_choice_parse_format_str_covers_both_variants() {
    assert_eq!(
        FormatChoice::parse_format_str("pretty"),
        FormatChoice::Pretty
    );
    assert_eq!(
        FormatChoice::parse_format_str("PRETTY"),
        FormatChoice::Pretty
    );
    assert_eq!(FormatChoice::parse_format_str("json"), FormatChoice::Json);
    assert_eq!(FormatChoice::parse_format_str("JSON"), FormatChoice::Json);
    assert_eq!(FormatChoice::parse_format_str(""), FormatChoice::Json);
    assert_eq!(FormatChoice::parse_format_str("other"), FormatChoice::Json);
}

// ── S/T/X-strkey validation ───────────────────────────────────────────────

// Synthesis helpers, version-byte constants, and the fixture seed are from
// `stellar-agent-test-support::testnet_strkeys`. The oracle validator is in
// `stellar-agent-test-support::secret_patterns` and is deliberately a
// separate implementation; see that module's docs.
use stellar_agent_test_support::testnet_strkeys::{
    TESTNET_FIXTURE_SEED, VERSION_HASH_X, VERSION_PRE_AUTH_TX, VERSION_PRIVATE_KEY,
    VERSION_PUBLIC_KEY, strkey_from_seed,
};

#[test]
fn s_strkey_valid_known_key() {
    let strkey = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
    assert!(
        is_valid_sensitive_strkey(&strkey),
        "synthesized S-strkey must be recognized as sensitive"
    );
}

#[test]
fn s_strkey_wrong_length() {
    assert!(!is_valid_sensitive_strkey("SABCDE"));
}

#[test]
fn s_strkey_all_a_fails_version_byte() {
    // "S" + 55 "A"s is 56 chars of valid base32 but does not produce
    // version byte 0x90, 0x98, or 0xB8 after decoding; must return false.
    let fake = "S".to_owned() + &"A".repeat(55);
    assert!(!is_valid_sensitive_strkey(&fake));
}

#[test]
fn s_strkey_bit_flip_fails_crc() {
    let mut flipped = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
    let last = flipped.pop().unwrap_or('A');
    flipped.push(if last == 'A' { 'B' } else { 'A' });
    assert!(
        !is_valid_sensitive_strkey(&flipped),
        "bit-flip should invalidate CRC"
    );
}

#[test]
fn s_strkey_invalid_base32_char() {
    let bad = "S".to_owned() + &"0".repeat(55);
    assert!(!is_valid_sensitive_strkey(&bad));
}

/// T-strkey (`PreAuthTx`, version byte `0x98 = 19 << 3`) must be detected as
/// sensitive and return `true`.
#[test]
fn t_strkey_detected() {
    let strkey = strkey_from_seed(VERSION_PRE_AUTH_TX, &TESTNET_FIXTURE_SEED);
    assert!(
        is_valid_sensitive_strkey(&strkey),
        "T-strkey (PreAuthTx) must be recognized as sensitive"
    );
}

/// X-strkey (`HashX`, version byte `0xB8 = 23 << 3`) must be detected as
/// sensitive and return `true`.
#[test]
fn x_strkey_detected() {
    let strkey = strkey_from_seed(VERSION_HASH_X, &TESTNET_FIXTURE_SEED);
    assert!(
        is_valid_sensitive_strkey(&strkey),
        "X-strkey (HashX) must be recognized as sensitive"
    );
}

/// A G-strkey (`PublicKeyEd25519`, version byte `0x30 = 6 << 3`) is not a
/// sensitive strkey for `is_valid_sensitive_strkey`; event-field Layer 2 leaves
/// it intact to preserve Layer-1 rendering.
#[test]
fn g_strkey_not_redacted() {
    let strkey = strkey_from_seed(VERSION_PUBLIC_KEY, &TESTNET_FIXTURE_SEED);
    assert!(
        !is_valid_sensitive_strkey(&strkey),
        "G-strkey (PublicKeyEd25519) must NOT be flagged by Layer 2"
    );
}

// ── redact_strkeys ────────────────────────────────────────────────────────

#[test]
fn redact_strkeys_replaces_valid_sk() {
    let strkey = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
    let input = format!("prefix {strkey} suffix");
    let (out, did) = redact_strkeys(&input);
    assert!(did);
    assert!(out.contains("[REDACTED]"), "expected [REDACTED] in: {out}");
    assert!(!out.contains(&strkey), "raw strkey must not appear: {out}");
}

#[test]
fn redact_strkeys_leaves_benign_string() {
    let (out, did) = redact_strkeys("nothing sensitive here");
    assert!(!did);
    assert_eq!(out, "nothing sensitive here");
}

/// Adversarial UTF-8 input: `"S" + "A".repeat(54) + "é"` is 57 bytes (the
/// multi-byte `é` spans bytes 56-57). A naive `input[pos..pos+56]` slice would
/// panic at a non-char boundary. `redact_strkeys` validates the 56-byte window
/// is pure ASCII base32 before treating it as a `str`, so it skips the window
/// containing the non-base32 `é` byte without panicking.
#[test]
fn redact_strkeys_handles_adversarial_utf8() {
    let mut input = String::from("S");
    input.push_str(&"A".repeat(54));
    input.push('é');
    assert_eq!(input.len(), 57, "precondition: 57 bytes");
    let (out, did) = redact_strkeys(&input);
    assert!(!did, "adversarial string should not be redacted");
    assert_eq!(out, input, "output should equal input when no strkey found");
}

#[test]
fn redact_strkeys_valid_key_followed_by_multibyte_char() {
    let strkey = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
    let input = format!("{strkey}é");
    let (out, did) = redact_strkeys(&input);
    assert!(did, "valid S-strkey must be redacted");
    assert!(
        out.contains("[REDACTED]"),
        "output must contain [REDACTED]: {out}"
    );
    assert!(
        out.contains('é'),
        "multibyte char after strkey must be preserved: {out}"
    );
    assert!(!out.contains(&strkey), "raw strkey must not appear: {out}");
}

// ── is_bip39_mnemonic ─────────────────────────────────────────────────────

/// A mnemonic of 12 words from the BIP-39 list.
const PHRASE: &str =
    "abandon ability able about above absent absorb abstract absurd abuse access accident";

#[test]
fn bip39_mnemonic_12_words_detected() {
    let phrase = "abandon ability able about above absent absorb abstract \
                  absurd abuse access accident";
    assert!(is_bip39_mnemonic(phrase));
}

#[test]
fn bip39_mnemonic_24_words_detected() {
    let phrase = "abandon ability able about above absent absorb abstract \
                  absurd abuse access accident account accuse achieve acid \
                  acoustic acquire across act action actor actress actual";
    assert!(is_bip39_mnemonic(phrase));
}

#[test]
fn bip39_mnemonic_11_words_not_detected() {
    let phrase = "abandon ability able about above absent absorb abstract \
                  absurd abuse access";
    assert!(!is_bip39_mnemonic(phrase));
}

#[test]
fn bip39_mnemonic_non_bip39_word_not_detected() {
    let phrase = "abandon ability able about above absent absorb abstract \
                  absurd abuse access notaword";
    assert!(!is_bip39_mnemonic(phrase));
}

#[test]
fn bip39_mnemonic_uppercase_not_detected() {
    let phrase = "Abandon ability able about above absent absorb abstract \
                  absurd abuse access accident";
    assert!(!is_bip39_mnemonic(phrase));
}

// ── redact_value: neutral names / redact list ─────────────────────────────

#[test]
fn pass_through_public_key() {
    let (out, did) = redact_value("public_key", "GAAAA..ZZZZZ");
    assert!(!did);
    assert_eq!(out, "GAAAA..ZZZZZ");
}

#[test]
fn pass_through_account() {
    let (out, did) = redact_value("account", "GAAAA..ZZZZZ");
    assert!(!did);
    assert_eq!(out, "GAAAA..ZZZZZ");
}

#[test]
fn pass_through_case_insensitive() {
    let (out, did) = redact_value("PUBLIC_KEY", "some_value");
    assert!(!did);
    assert_eq!(out, "some_value");
}

#[test]
fn redact_secret_field() {
    let (out, did) = redact_value("secret", "mysecretvalue");
    assert!(did);
    assert_eq!(out, "[REDACTED]");
}

#[test]
fn redact_password_field() {
    let (out, did) = redact_value("password", "hunter2");
    assert!(did);
    assert_eq!(out, "[REDACTED]");
}

#[test]
fn redact_case_insensitive() {
    let (out, did) = redact_value("SECRET", "val");
    assert!(did);
    assert_eq!(out, "[REDACTED]");
}

#[test]
fn benign_field_not_redacted() {
    let (out, did) = redact_value("operation", "sign");
    assert!(!did);
    assert_eq!(out, "sign");
}

// ── numeric and bool field name redaction ─────────────────────────────

/// `record_u64` with a name on the REDACT list must emit
/// `[REDACTED]` rather than the raw number.
#[test]
fn integration_secret_u64_field_is_redacted() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(secret = 12345u64);
    });

    let out = writer.captured_str();
    assert!(
        out.contains("[REDACTED]"),
        "secret u64 field must be redacted: {out}"
    );
    assert!(
        !out.contains("12345"),
        "raw u64 value must not appear: {out}"
    );
}

/// `record_i64` with a name on the REDACT list must emit `[REDACTED]`.
#[test]
fn integration_secret_i64_field_is_redacted() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(entropy = -9999i64);
    });

    let out = writer.captured_str();
    assert!(
        out.contains("[REDACTED]"),
        "entropy i64 field must be redacted: {out}"
    );
    assert!(
        !out.contains("-9999"),
        "raw i64 value must not appear: {out}"
    );
}

/// `record_f64` with a name on the REDACT list must emit `[REDACTED]`.
#[test]
fn integration_secret_f64_field_is_redacted() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(seed = 1.23456789f64);
    });

    let out = writer.captured_str();
    assert!(
        out.contains("[REDACTED]"),
        "seed f64 field must be redacted: {out}"
    );
    assert!(
        !out.contains("1.23456789"),
        "raw f64 value must not appear: {out}"
    );
}

/// `record_bool` with a name on the REDACT list must emit `[REDACTED]`.
#[test]
fn integration_secret_bool_field_is_redacted() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(key = true);
    });

    let out = writer.captured_str();
    assert!(
        out.contains("[REDACTED]"),
        "key bool field must be redacted: {out}"
    );
    assert!(
        !out.contains("true"),
        "raw bool value must not appear when field is on redact list: {out}"
    );
}

/// Numeric fields NOT on the REDACT list must pass through unchanged.
#[test]
fn integration_benign_u64_passes_through() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(block_count = 42u64);
    });

    let out = writer.captured_str();
    assert!(out.contains("42"), "benign u64 must not be redacted: {out}");
    assert!(
        !out.contains("[REDACTED]"),
        "no redaction expected for benign field: {out}"
    );
}

// ── log.* bridge fields are suppressed ───────────────────────────────────

/// The `tracing-log` bridge adds fields with these names to each `log::*` event.
#[test]
fn field_collector_drops_log_dot_fields() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(
            log.module_path = "my::module",
            log.file = ?"src/my.rs",
            log.line = 42u64,
            operation = "sign"
        );
    });

    let event: serde_json::Value =
        serde_json::from_str(writer.captured_str().trim()).expect("valid JSON");
    assert_eq!(event["fields"], serde_json::json!({ "operation": "sign" }));
}

// ── REDACTION_FIRED_TARGET events are emitted in JSON format ──────────

/// Events whose target is `REDACTION_FIRED_TARGET` serialize normally and are
/// not dropped. Emitting the warning event directly exercises the formatter
/// without relying on a re-entrant dispatch from `emit_redaction_warning`.
#[test]
fn redaction_fired_target_event_is_formatted_not_dropped() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::warn!(
            target: "stellar_agent_core::observability::redaction_fired",
            "Layer 2 redaction fired — audit callers for unguarded secret material"
        );
    });

    let out = writer.captured_str();
    assert!(
        !out.is_empty(),
        "REDACTION_FIRED_TARGET event must produce output in JSON mode, got empty string"
    );
    assert!(
        out.contains("stellar_agent_core::observability::redaction_fired"),
        "target must appear in JSON output: {out}"
    );
    assert!(
        out.contains("Layer 2 redaction fired"),
        "warning message must appear in JSON output: {out}"
    );
}

// ── Integration-level: subscriber + test-support capture writer ──────────

use stellar_agent_test_support::CaptureWriter;

fn make_json_subscriber(writer: CaptureWriter) -> impl tracing::Subscriber + Send + Sync {
    tracing_subscriber::registry().with(
        fmt::layer()
            .event_format(RedactingJsonFormatter::without_time())
            .with_writer(writer),
    )
}

#[test]
fn integration_benign_account_passes_through() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(account = "GAAAA..ZZZZZ", operation = "sign");
    });

    let out = writer.captured_str();
    assert!(
        out.contains("GAAAA..ZZZZZ"),
        "pass-through account should be present: {out}"
    );
    assert!(
        !out.contains("[REDACTED]"),
        "should not see REDACTED for benign account: {out}"
    );
}

#[test]
fn integration_secret_field_is_redacted() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(secret = "leak");
    });

    let out = writer.captured_str();
    assert!(
        out.contains("[REDACTED]"),
        "secret field must be redacted: {out}"
    );
    assert!(
        !out.contains("\"leak\"") && !out.contains("leak"),
        "raw secret value must not appear: {out}"
    );
}

#[test]
fn integration_strkey_in_value_is_redacted() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());
    let strkey = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
    let strkey_prefix = strkey[..6].to_owned();

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        // "note" is not on the redact list; only the S-strkey scan fires.
        tracing::info!(note = %strkey);
    });

    let out = writer.captured_str();
    assert!(
        out.contains("[REDACTED]"),
        "S-strkey in value must be redacted: {out}"
    );
    assert!(
        !out.contains(&strkey_prefix),
        "S-strkey prefix must not appear: {out}"
    );
}

// ── SubscriberConfig + init_subscriber_with: pure-function tests ─────────
//
// These tests exercise the pure helpers (`resolve_env_filter_from`,
// `resolve_ansi`) that `init_subscriber_with` composes. The tests of the
// installed subscriber run in child processes, at the end of this module and in
// `tests/core/panic_hook_message_bound.rs`.

/// A filter expression `EnvFilter::builder().parse(...)` rejects outright.
/// `"=INFO"` has an empty target before the equals sign: an unambiguous
/// syntax error.  Used by the error-path tests below.
const INVALID_FILTER: &str = "=INFO";

#[test]
fn resolve_env_filter_from_primary_stellar_agent_log() {
    assert!(resolve_env_filter_from(Some("debug"), None).is_ok());
}

#[test]
fn resolve_env_filter_from_primary_stellar_agent_log_complex_expression() {
    assert!(
        resolve_env_filter_from(Some("stellar_agent_core=debug,stellar_xdr=warn,info"), None)
            .is_ok()
    );
}

#[test]
fn resolve_env_filter_from_invalid_stellar_agent_log_falls_back_to_rust_log() {
    assert!(resolve_env_filter_from(Some(INVALID_FILTER), Some("info")).is_ok());
}

#[test]
fn resolve_env_filter_from_invalid_stellar_agent_log_and_rust_log_errors() {
    let err = resolve_env_filter_from(Some(INVALID_FILTER), Some(INVALID_FILTER));
    assert!(
        matches!(err, Err(InitError::Filter)),
        "expected InitError::Filter, got {err:?}"
    );
}

#[test]
fn resolve_env_filter_from_stellar_unset_rust_log_valid() {
    assert!(resolve_env_filter_from(None, Some("trace")).is_ok());
}

#[test]
fn resolve_env_filter_from_stellar_unset_rust_log_invalid_falls_back_to_default() {
    assert!(resolve_env_filter_from(None, Some(INVALID_FILTER)).is_ok());
}

#[test]
fn resolve_env_filter_from_both_unset_returns_default_info() {
    assert!(resolve_env_filter_from(None, None).is_ok());
}

#[test]
fn resolve_ansi_tty_no_no_color() {
    assert!(resolve_ansi(true, false));
}

#[test]
fn resolve_ansi_tty_with_no_color() {
    assert!(!resolve_ansi(true, true));
}

#[test]
fn resolve_ansi_no_tty_no_color_unset() {
    assert!(!resolve_ansi(false, false));
}

#[test]
fn resolve_ansi_no_tty_with_no_color() {
    assert!(!resolve_ansi(false, true));
}

#[test]
fn subscriber_config_default_values() {
    let cfg = SubscriberConfig::default();
    assert_eq!(cfg.format_override, None);
    assert!(cfg.filter_override.is_none());
    assert!(cfg.writer_factory.is_none());
    assert!(cfg.install_panic_hook);
    assert!(cfg.install_log_bridge);
}

#[test]
fn subscriber_config_functional_update_preserves_defaults() {
    let cfg = SubscriberConfig {
        install_panic_hook: false,
        ..SubscriberConfig::default()
    };
    assert!(!cfg.install_panic_hook);
    assert!(cfg.install_log_bridge);
    assert_eq!(cfg.format_override, None);
}

#[test]
fn subscriber_config_with_setters_chain_preserves_other_fields() {
    let cfg = SubscriberConfig::default()
        .with_format_override(Some(FormatChoice::Json))
        .with_filter_override(Some(EnvFilter::builder().parse_lossy("debug")))
        .with_install_panic_hook(false)
        .with_install_log_bridge(false);

    assert_eq!(cfg.format_override, Some(FormatChoice::Json));
    assert!(cfg.filter_override.is_some());
    assert!(
        cfg.writer_factory.is_none(),
        "writer_factory stays None (no setter called)"
    );
    assert!(!cfg.install_panic_hook);
    assert!(!cfg.install_log_bridge);
}

#[test]
fn subscriber_config_with_setters_individually_flip_each_field() {
    // A setter must leave the other fields at their defaults.
    let cfg = SubscriberConfig::default().with_install_panic_hook(false);
    assert!(!cfg.install_panic_hook);
    assert!(cfg.install_log_bridge);
    assert_eq!(cfg.format_override, None);

    let cfg = SubscriberConfig::default().with_install_log_bridge(false);
    assert!(cfg.install_panic_hook);
    assert!(!cfg.install_log_bridge);

    let cfg = SubscriberConfig::default().with_format_override(Some(FormatChoice::Pretty));
    assert_eq!(cfg.format_override, Some(FormatChoice::Pretty));
    assert!(cfg.install_panic_hook);
    assert!(cfg.install_log_bridge);
}

#[test]
fn subscriber_config_with_writer_factory_sets_factory_field() {
    // Closures have no equality, so the test checks only that one is set.
    let factory: BoxedMakeWriterFn =
        Box::new(|| Box::new(std::io::sink()) as Box<dyn std::io::Write + Send>);
    let cfg = SubscriberConfig::default().with_writer_factory(Some(factory));
    assert!(cfg.writer_factory.is_some());
    assert!(cfg.install_panic_hook);
    assert!(cfg.install_log_bridge);
}

#[test]
fn subscriber_config_debug_omits_sensitive_fields() {
    let cfg = SubscriberConfig {
        format_override: Some(FormatChoice::Json),
        filter_override: Some(EnvFilter::builder().parse_lossy("credmarker7=info")),
        ..SubscriberConfig::default()
    };
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("format_override"));
    assert!(dbg.contains("Json"));
    assert!(
        dbg.contains("<EnvFilter>"),
        "filter should render as placeholder: {dbg}"
    );
    assert!(dbg.contains("install_panic_hook"));
    assert!(!dbg.contains("credmarker7"), "{dbg}");
}

// ── FieldCollector size-cap tests ─────────────────────────────────────────

#[test]
fn redact_rendering_small_value_not_truncated() {
    let value = redact_rendering("note", format_args!("{:?}", "hello"), MAX_FIELD_BYTES);
    assert!(!value.cut, "small value must not be truncated");
    assert!(!value.redacted, "benign value must not count as masked");
    assert_eq!(value.text, "\"hello\"");
}

struct RepeatedChunks {
    ch: &'static str,
    chunk_len: usize,
    repeats: usize,
}

impl RepeatedChunks {
    fn write_all(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let chunk = self.ch.repeat(self.chunk_len);
        for _ in 0..self.repeats {
            f.write_str(&chunk)?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for RepeatedChunks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.write_all(f)
    }
}

impl std::fmt::Display for RepeatedChunks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.write_all(f)
    }
}

#[test]
fn redact_rendering_exact_cap_not_truncated() {
    let exact = "a".repeat(MAX_FIELD_BYTES);
    let value = redact_rendering("note", format_args!("{exact}"), MAX_FIELD_BYTES);
    assert!(!value.cut, "a value at the cap must not be truncated");
    assert_eq!(value.text, exact);
}

#[test]
fn redact_rendering_oversized_value_is_truncated() {
    let oversized = "x".repeat(MAX_FIELD_BYTES + 100);
    let value = redact_rendering("note", format_args!("{oversized:?}"), MAX_FIELD_BYTES);
    assert!(value.cut, "oversized value must be truncated");
    assert!(
        value.text.ends_with(TRUNCATION_SUFFIX),
        "truncated value must end with TRUNCATION_SUFFIX: {}",
        value.text
    );
    assert!(
        value.text.len() <= MAX_FIELD_BYTES + TRUNCATION_SUFFIX.len(),
        "truncated output length must not greatly exceed cap"
    );
}

/// A redact-listed name ends before the value renders: a value beyond the
/// capture limit counts as masked and not as cut.
#[test]
fn redact_rendering_does_not_render_a_redact_listed_field() {
    let big = "x".repeat(MAX_PRE_REDACT_BYTES + 1);
    let value = redact_rendering("secret", format_args!("{big}"), MAX_FIELD_BYTES);
    assert_eq!(value.text, REDACTED);
    assert!(value.redacted);
    assert!(!value.cut);
}

#[test]
fn redact_rendering_small_error_not_truncated() {
    let err = std::io::Error::new(std::io::ErrorKind::NotFound, "not found");
    let value = redact_rendering("error", format_args!("{err}"), MAX_FIELD_BYTES);
    assert!(!value.cut, "small error must not be truncated");
    assert_eq!(value.text, "not found");
}

// ── Span emission tests ───────────────────────────────────────────────────

#[test]
fn span_emission_includes_span_and_spans_keys() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        let span = tracing::info_span!("my_operation", tool = "stellar_pay_commit");
        let _guard = span.enter();
        tracing::info!(result = "ok");
    });

    let out = writer.captured_str();
    assert!(
        out.contains("\"span\""),
        "JSON output must contain \"span\" key when inside a span: {out}"
    );
    assert!(
        out.contains("\"spans\""),
        "JSON output must contain \"spans\" key when inside a span: {out}"
    );
    assert!(
        out.contains("my_operation"),
        "span name must appear in output: {out}"
    );
}

#[test]
fn span_keys_absent_when_no_span_context() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(result = "ok");
    });

    let out = writer.captured_str();
    assert!(
        !out.contains("\"span\""),
        "JSON output must not contain \"span\" key when outside a span: {out}"
    );
    assert!(
        !out.contains("\"spans\""),
        "JSON output must not contain \"spans\" key when outside a span: {out}"
    );
}

#[test]
fn nested_spans_appear_in_spans_array() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        let outer = tracing::info_span!("outer_span");
        let _og = outer.enter();
        let inner = tracing::info_span!("inner_span");
        let _ig = inner.enter();
        tracing::info!(msg = "nested");
    });

    let out = writer.captured_str();
    assert!(
        out.contains("outer_span"),
        "outer span name must appear: {out}"
    );
    assert!(
        out.contains("inner_span"),
        "inner span name must appear: {out}"
    );
    let span_idx = out.find("\"span\"").expect("span key must exist");
    let spans_idx = out.find("\"spans\"").expect("spans key must exist");
    assert!(spans_idx > span_idx, "spans must follow span in output");
}

/// The formatter masks a strkey in a span field although this subscriber's field
/// formatter masks nothing.
#[test]
fn span_field_strkey_is_redacted() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());
    let strkey = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
    let strkey_prefix = strkey[..6].to_owned();

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        let span = tracing::info_span!("signing", key = %strkey);
        let _guard = span.enter();
        tracing::info!(msg = "signing");
    });

    let out = writer.captured_str();
    assert!(
        !out.contains(&strkey_prefix),
        "S-strkey prefix must not appear in span fields: {out}"
    );
    assert!(
        out.contains("[REDACTED]"),
        "span field with S-strkey must be redacted: {out}"
    );
}

// ── Truncation boundary must not leak strkeys ─────────────────────────────

/// An S-strkey placed at byte position `MAX_FIELD_BYTES - 30` must appear as
/// `[REDACTED]` in the output even though truncation would otherwise have
/// split the 56-byte strkey.
///
/// The correct order is: render → redact (strkeys replaced with `[REDACTED]`)
/// → cap at `MAX_FIELD_BYTES`.  Reversing the order (cap first, redact second)
/// would allow the portion of the strkey before the cap boundary to appear in
/// the output.
#[test]
fn truncation_does_not_leak_strkey_across_cap_boundary() {
    let strkey = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
    assert_eq!(strkey.len(), 56, "strkey must be 56 bytes");

    // Place the strkey at MAX_FIELD_BYTES - 30 so it straddles the cap boundary
    // (leaving 29 bytes of the strkey before the cap after the opening Debug quote).
    let prefix = "x".repeat(MAX_FIELD_BYTES - 30);
    let suffix = "y".repeat(MAX_FIELD_BYTES); // enough to ensure truncation fires
    let input = format!("{prefix}{strkey}{suffix}");

    let RedactedText {
        text: out,
        cut: truncated,
        redacted,
    } = redact_rendering("note", format_args!("{input:?}"), MAX_FIELD_BYTES);
    assert!(redacted, "the masked strkey must be reported");

    assert!(truncated, "must be truncated given the oversized input");

    assert!(
        !out.contains(&strkey),
        "full strkey must not appear in truncated output: {out}"
    );

    // A cap before redaction would leave the first 29 characters.
    let strkey_10 = &strkey[..10];
    assert!(
        !out.contains(strkey_10),
        "10-char strkey prefix must not appear in output: {out}"
    );

    assert!(
        out.ends_with("...[TRUNCATED]"),
        "truncated output must end with TRUNCATION_SUFFIX: {out}"
    );
}

/// A strkey cut at the capture limit is never recognized, so masking the text
/// before it must leave enough bytes for the final cap to remove it. Masked
/// strkeys, and quoted mnemonics at and beyond the checked length, shrink the
/// text most.
#[test]
fn a_strkey_cut_at_the_capture_limit_never_reaches_the_output() {
    /// Bytes of the last strkey before the capture limit.
    const OVERLAP: usize = 40;
    let strkey = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
    let filled = MAX_PRE_REDACT_BYTES - OVERLAP;

    let quoted = |slices: usize| {
        // One quote before each slice and one after the last.
        let slice_len = (filled - 1) / slices - 1;
        format!("\"{PHRASE:slice_len$}").repeat(slices) + "\""
    };
    let checked_slices = MAX_PRE_REDACT_BYTES / (1 + MAX_QUOTED_MNEMONIC_BYTES);
    for prefix in [
        strkey.repeat(filled / SENSITIVE_STRKEY_LEN),
        quoted(checked_slices),
        // 64 KiB per slice: masking these would leave under 200 bytes.
        quoted(16),
    ] {
        let padding = "x".repeat(filled - prefix.len());
        let value = redact_rendering(
            "note",
            format_args!("{prefix}{padding}{strkey}"),
            MAX_FIELD_BYTES,
        );
        assert!(value.cut);
        assert!(
            !value.text.contains(&strkey[..8]),
            "a strkey fragment reached the output: {}",
            value.text
        );
    }
}

// ── field_truncated_for_redaction emitted as top-level key ───────────────

/// When a Debug field value exceeds `MAX_FIELD_BYTES`, the JSON output must
/// contain a top-level `"truncated":true` key.
#[test]
fn truncated_field_emits_top_level_json_key() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    // Writes MAX_FIELD_BYTES + 2048 bytes in 1 KiB chunks to trip the cap.
    let oversized = RepeatedChunks {
        ch: "z",
        chunk_len: 1024,
        repeats: MAX_FIELD_BYTES / 1024 + 2,
    };

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(data = ?oversized);
    });

    let out = writer.captured_str();
    assert!(
        out.contains("\"truncated\":true"),
        "JSON output must contain top-level truncated:true when a field is capped: {out}"
    );
}

// ── A rendering beyond the capture limit ──────────────────────────────────

/// A rendering beyond the capture limit [`MAX_PRE_REDACT_BYTES`] ends as one
/// capped value: at most [`MAX_FIELD_BYTES`] and one [`TRUNCATION_SUFFIX`].
#[test]
fn redact_rendering_bounds_unbounded_debug_impl() {
    let beyond_capture = RepeatedChunks {
        ch: "a",
        chunk_len: 1024,
        repeats: MAX_PRE_REDACT_BYTES / 1024 + 2,
    };

    let RedactedText {
        text: out,
        cut: truncated,
        ..
    } = redact_rendering("note", format_args!("{beyond_capture:?}"), MAX_FIELD_BYTES);

    assert!(
        truncated,
        "a value beyond the capture limit must trigger truncation"
    );
    assert!(
        out.len() <= MAX_FIELD_BYTES + TRUNCATION_SUFFIX.len(),
        "output must be bounded by MAX_FIELD_BYTES + suffix len; got {} bytes",
        out.len()
    );
    assert!(
        out.ends_with("...[TRUNCATED]"),
        "output must end with TRUNCATION_SUFFIX: {out}"
    );
}

// ── LimitedWriter direct tests ────────────────────────────────────────────

#[test]
fn limited_writer_exact_fit_does_not_overflow() {
    use std::fmt::Write as _;
    let mut w = LimitedWriter::new(5);
    w.write_str("hello").unwrap();
    let (s, overflowed) = w.into_string();
    assert_eq!(s, "hello");
    assert!(!overflowed);
}

#[test]
fn limited_writer_overflow_by_one_sets_flag_and_appends_suffix() {
    use std::fmt::Write as _;
    let mut w = LimitedWriter::new(4);
    w.write_str("hello").unwrap();
    let (s, overflowed) = w.into_string();
    assert!(overflowed);
    assert!(
        s.ends_with(TRUNCATION_SUFFIX),
        "must end with TRUNCATION_SUFFIX: {s:?}"
    );
    assert!(s.starts_with("hell"), "kept prefix must be present: {s:?}");
}

#[test]
fn limited_writer_subsequent_writes_after_overflow_are_dropped() {
    use std::fmt::Write as _;
    let mut w = LimitedWriter::new(3);
    w.write_str("abc").unwrap(); // exactly fits; buf="abc", no overflow
    w.write_str("SHOULD_BE_GONE").unwrap(); // overflows: suffix appended, overflowed=true
    w.write_str("ALSO_GONE").unwrap(); // already overflowed: dropped silently
    let (s, overflowed) = w.into_string();
    assert!(overflowed);
    assert!(
        !s.contains("SHOULD_BE_GONE"),
        "overflow content must be absent: {s:?}"
    );
    assert!(
        !s.contains("ALSO_GONE"),
        "post-overflow content must be absent: {s:?}"
    );
    assert!(s.starts_with("abc"), "prefix must be present: {s:?}");
}

/// `é` has two bytes, of which the limit leaves room for one.
#[test]
fn limited_writer_truncates_at_char_boundary_for_multibyte() {
    use std::fmt::Write as _;
    let mut w = LimitedWriter::new(2);
    w.write_str("aé").unwrap();
    assert_eq!(w.into_string(), (format!("a{TRUNCATION_SUFFIX}"), true));
}

/// `new` allocates at most [`LIMITED_WRITER_INITIAL_CAP_BYTES`]; allocating this
/// limit in full would abort.
#[test]
fn limited_writer_large_limit_does_not_panic() {
    use std::fmt::Write as _;
    let mut w = LimitedWriter::new(usize::MAX / 2);
    w.write_str("small").unwrap();
    let (s, overflowed) = w.into_string();
    assert_eq!(s, "small");
    assert!(!overflowed);
}

// ── cap_string direct tests ───────────────────────────────────────────────

#[test]
fn cap_string_within_limit_passes_through() {
    let input = "hello world".to_owned();
    let (out, truncated) = cap_string(input.clone(), 100);
    assert_eq!(out, input);
    assert!(!truncated);
}

#[test]
fn cap_string_at_exact_limit_passes_through() {
    let input = "hello".to_owned();
    let (out, truncated) = cap_string(input.clone(), 5);
    assert_eq!(out, input);
    assert!(!truncated);
}

#[test]
fn cap_string_over_limit_is_truncated_and_suffixed() {
    let input = "abcdefghij".to_owned();
    let (out, truncated) = cap_string(input, 5);
    assert!(truncated);
    assert!(
        out.ends_with(TRUNCATION_SUFFIX),
        "must end with TRUNCATION_SUFFIX: {out:?}"
    );
    assert!(out.starts_with("abcde"), "prefix must be kept: {out:?}");
}

/// `é` has two bytes, of which the limit leaves room for one.
#[test]
fn cap_string_truncates_at_char_boundary_for_multibyte() {
    assert_eq!(
        cap_string("aébc".to_owned(), 2),
        (format!("a{TRUNCATION_SUFFIX}"), true)
    );
}

// ── write_json_str escape coverage ───────────────────────────────────────

/// `write_json_str` must escape `"` and `\` per RFC 8259.
#[test]
fn write_json_str_escapes_double_quote_and_backslash() {
    // Exercise `write_json_str` through the JSON subscriber.
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(message = "say \"hello\" and \\goodbye\\");
    });

    let out = writer.captured_str();
    assert!(
        out.contains("\\\""),
        "double-quote must be escaped as \\\": {out}"
    );
    assert!(
        out.contains("\\\\"),
        "backslash must be escaped as \\\\: {out}"
    );
    let _parsed: serde_json::Value = serde_json::from_str(out.trim()).expect("must be valid JSON");
}

/// `write_json_str` must escape `\n`, `\r`, and `\t`.
#[test]
fn write_json_str_escapes_newline_cr_tab() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(message = "line1\nline2\r\ttabbed");
    });

    let out = writer.captured_str();
    assert!(out.contains("\\n"), "newline must be escaped as \\n: {out}");
    assert!(out.contains("\\r"), "CR must be escaped as \\r: {out}");
    assert!(out.contains("\\t"), "tab must be escaped as \\t: {out}");
    let _parsed: serde_json::Value = serde_json::from_str(out.trim()).expect("must be valid JSON");
}

/// `write_json_str` must escape control characters U+0000–U+001F as
/// `\uXXXX`.
#[test]
fn write_json_str_escapes_control_characters() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        // U+0001 (SOH) is a control character below U+0020.
        tracing::info!(message = "\x01ctrl");
    });

    let out = writer.captured_str();
    assert!(
        !out.contains('\x01'),
        "raw control char must not appear: {out}"
    );
    assert!(
        out.contains("\\u0001"),
        "control char must appear as \\u0001 escape: {out}"
    );
    let _parsed: serde_json::Value = serde_json::from_str(out.trim()).expect("must be valid JSON");
}

// ── write_json_fields sort order ──────────────────────────────────────────

/// Compares positions in the raw line, because `serde_json` sorts the keys of an
/// object it parses.
#[test]
fn json_fields_are_sorted_lexicographically() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(zebra = "last", alpha = "first", message = "sort-test");
    });

    let out = writer.captured_str();
    let alpha_pos = out.find("\"alpha\"").expect("alpha key");
    let zebra_pos = out.find("\"zebra\"").expect("zebra key");
    assert!(alpha_pos < zebra_pos, "alpha must precede zebra: {out}");
}

/// Non-string field types (u64, i64, f64, bool) that are NOT on the redact
/// list must appear as bare JSON values (number or boolean), not quoted strings.
#[test]
fn json_fields_non_string_types_are_bare_json_values() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(count = 99u64, delta = -7i64, ratio = 0.5f64, active = false);
    });

    let out = writer.captured_str();
    let parsed: serde_json::Value = serde_json::from_str(out.trim()).expect("valid JSON");
    let fields = &parsed["fields"];
    assert_eq!(
        fields["count"],
        serde_json::json!(99u64),
        "u64 must be bare JSON number"
    );
    assert_eq!(
        fields["delta"],
        serde_json::json!(-7i64),
        "i64 must be bare JSON number"
    );
    let ratio = fields["ratio"].as_f64().expect("ratio must be f64");
    assert!(
        (ratio - 0.5f64).abs() < f64::EPSILON,
        "f64 must survive JSON round-trip"
    );
    assert_eq!(
        fields["active"],
        serde_json::json!(false),
        "bool must be bare JSON boolean"
    );
}

// ── write_pretty_fields coverage ──────────────────────────────────────────

/// The pretty format writes one line per event: the message without a key,
/// quoted like every string value, then the other fields as `key="value"`.
#[test]
fn pretty_format_writes_one_line_with_quoted_values() {
    let writer = CaptureWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        fmt::layer()
            .without_time()
            .with_writer(writer.clone())
            .with_ansi(false)
            .fmt_fields(RedactingLayer),
    );

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(operation = "sign", "hello\npretty");
    });

    assert_eq!(
        writer.captured_str(),
        format!(
            " INFO {}: \"hello\\npretty\" operation=\"sign\"\n",
            module_path!()
        )
    );
}

// ── should_redact_by_name direct tests ───────────────────────────────────

/// Names that usually carry public values are not on the redact list.
#[test]
fn should_redact_by_name_pass_through_fields_are_never_redacted() {
    for name in &[
        "public_key",
        "pubkey",
        "account_id",
        "account",
        "contract_address",
        "contract",
        "muxed_account",
        "tx_hash",
        "transaction_hash",
        "counterparty",
        "destination",
        "source",
    ] {
        assert!(
            !should_redact_by_name(name),
            "pass-through field '{name}' must not be flagged for redaction"
        );
        let upper = name.to_uppercase();
        assert!(
            !should_redact_by_name(&upper),
            "pass-through field '{upper}' (uppercased) must not be flagged"
        );
    }
}

#[test]
fn should_redact_by_name_redact_list_fields_are_flagged() {
    for name in &[
        "key",
        "private_key",
        "privatekey",
        "priv",
        "sk",
        "signing_key",
        "seed",
        "seed_phrase",
        "secret",
        "secret_key",
        "mnemonic",
        "passphrase",
        "password",
        "keypair",
        "credential",
        "credentials",
        "entropy",
        "wif",
        "xdr_secret",
        "auth_cred",
    ] {
        assert!(
            should_redact_by_name(name),
            "redact-list field '{name}' must be flagged for redaction"
        );
        let mixed = {
            let mut s = name.to_uppercase();
            if let Some(first) = s.chars().next() {
                s = first.to_lowercase().to_string() + &s[first.len_utf8()..];
            }
            s
        };
        assert!(
            should_redact_by_name(&mixed),
            "redact-list field '{mixed}' (mixed case) must be flagged"
        );
    }
}

#[test]
fn should_redact_by_name_unknown_field_is_not_flagged() {
    assert!(!should_redact_by_name("operation"));
    assert!(!should_redact_by_name("block_height"));
    assert!(!should_redact_by_name("result"));
    assert!(!should_redact_by_name(""));
}

// ── redact_value: BIP-39 content path ────────────────────────────────────

/// The value alone triggers the rule; the field name is not on the redact list.
#[test]
fn redact_value_bip39_in_content_triggers_redaction() {
    let phrase = "abandon ability able about above absent absorb abstract \
                  absurd abuse access accident";
    let (out, did) = redact_value("note", phrase);
    assert!(did, "BIP-39 mnemonic in field value must trigger redaction");
    assert_eq!(out, "[REDACTED]");
}

/// A field name that usually carries a public value exempts nothing.
#[test]
fn redact_value_masks_a_mnemonic_under_an_account_name() {
    assert_eq!(redact_value("source", PHRASE), (REDACTED.to_owned(), true));
}

/// The check covers a quoted part of up to [`MAX_QUOTED_MNEMONIC_BYTES`] raw
/// bytes; the backslashes before the closing quote count and stay.
#[test]
fn redact_value_bounds_the_quoted_mnemonic_check() {
    let quoted = |bytes: usize| format!("\"{PHRASE:\\<bytes$}\"");

    let backslashes = "\\".repeat(MAX_QUOTED_MNEMONIC_BYTES - PHRASE.len());
    assert_eq!(
        redact_value("note", &quoted(MAX_QUOTED_MNEMONIC_BYTES)),
        (format!("\"{REDACTED}{backslashes}\""), true)
    );

    let longer = quoted(MAX_QUOTED_MNEMONIC_BYTES + 1);
    assert_eq!(redact_value("note", &longer), (longer.clone(), false));
}

/// A text with a line end keeps it as an escape in its `Debug` form, which
/// `serde` quotes in its errors. The phrase is masked and the escapes stay.
#[test]
fn redact_value_masks_a_mnemonic_between_escaped_white_space() {
    for (before, after) in [("", "\n"), ("", "\r\n"), ("\r\n\t", "\t\n\n")] {
        let text = format!("{before}{PHRASE}{after}");
        let error = serde_json::from_value::<u8>(text.clone().into()).unwrap_err();
        for value in [format!("{text:?}"), error.to_string(), format!("{error:?}")] {
            assert_eq!(
                redact_value("note", &value),
                (value.replace(PHRASE, REDACTED), true)
            );
        }
    }
}

/// The value alone triggers the rule; the field name is not on the redact list.
#[test]
fn redact_value_strkey_in_content_triggers_redaction() {
    let strkey = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
    let value = format!("key={strkey}");
    let (out, did) = redact_value("note", &value);
    assert!(did, "S-strkey in field value must trigger redaction");
    assert!(!out.contains(&strkey), "raw strkey must not appear: {out}");
    assert!(
        out.contains("[REDACTED]"),
        "output must contain [REDACTED]: {out}"
    );
}

// ── redact_strkeys: multiple strkeys in one input ─────────────────────────

#[test]
fn redact_strkeys_replaces_two_consecutive_strkeys() {
    let s1 = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
    let s2 = strkey_from_seed(VERSION_PRE_AUTH_TX, &TESTNET_FIXTURE_SEED);
    let input = format!("{s1} {s2}");
    let (out, did) = redact_strkeys(&input);
    assert!(did, "both strkeys must be redacted");
    assert!(!out.contains(&s1), "first strkey must be absent: {out}");
    assert!(!out.contains(&s2), "second strkey must be absent: {out}");
    let count = out.matches("[REDACTED]").count();
    assert_eq!(count, 2, "must see exactly two [REDACTED] tokens: {out}");
}

#[test]
fn redact_strkeys_replaces_x_strkey_in_text() {
    let x = strkey_from_seed(VERSION_HASH_X, &TESTNET_FIXTURE_SEED);
    let input = format!("hash={x}&other=abc");
    let (out, did) = redact_strkeys(&input);
    assert!(did, "X-strkey must be redacted");
    assert!(!out.contains(&x), "raw X-strkey must not appear: {out}");
    assert!(
        out.contains("[REDACTED]"),
        "output must contain [REDACTED]: {out}"
    );
}

#[test]
fn redact_strkeys_replaces_t_strkey_in_text() {
    let t = strkey_from_seed(VERSION_PRE_AUTH_TX, &TESTNET_FIXTURE_SEED);
    let input = format!("preauth={t}:nonce=123");
    let (out, did) = redact_strkeys(&input);
    assert!(did, "T-strkey must be redacted");
    assert!(!out.contains(&t), "raw T-strkey must not appear: {out}");
    assert!(
        out.contains("[REDACTED]"),
        "output must contain [REDACTED]: {out}"
    );
}

/// A G-strkey (public key) must not be redacted by `redact_strkeys`.
/// Event-field Layer 2 passes G-strkeys through to preserve Layer 1's
/// first-5-last-5 rendering.
#[test]
fn redact_strkeys_does_not_redact_g_strkey() {
    let g = strkey_from_seed(VERSION_PUBLIC_KEY, &TESTNET_FIXTURE_SEED);
    let input = format!("account={g}");
    let (out, did) = redact_strkeys(&input);
    assert!(!did, "G-strkey must not be redacted by redact_strkeys");
    assert_eq!(out, input, "input must pass through unchanged");
}

/// Input shorter than a strkey returns before the scan.
#[test]
fn redact_strkeys_short_input_passes_through() {
    let short = "SABC".to_owned();
    let (out, did) = redact_strkeys(&short);
    assert!(!did);
    assert_eq!(out, short);
}

// ── is_base32_byte coverage ───────────────────────────────────────────────

#[test]
fn is_base32_byte_accepts_all_valid_chars() {
    for b in b'A'..=b'Z' {
        assert!(is_base32_byte(b), "'{}'({b}) must be base32", char::from(b));
    }
    for b in b'2'..=b'7' {
        assert!(is_base32_byte(b), "'{}'({b}) must be base32", char::from(b));
    }
}

#[test]
fn is_base32_byte_rejects_non_base32_chars() {
    let non_base32: &[u8] = &[
        b'0', b'1', b'8', b'9', b'a', b'z', b' ', b'!', b'/', 0x00, 0x7F,
    ];
    for &b in non_base32 {
        assert!(!is_base32_byte(b), "byte {b:#04x} must NOT be base32");
    }
}

// ── RedactedStrkey trait impl coverage ────────────────────────────────────

#[test]
fn redacted_strkey_deref_to_str() {
    let r = RedactedStrkey::from_already_redacted("GAAAA...ZZZZZ");
    let s: &str = std::ops::Deref::deref(&r);
    assert_eq!(s, "GAAAA...ZZZZZ");
}

#[test]
fn redacted_strkey_as_ref_str() {
    let r = RedactedStrkey::from_already_redacted("CAAAA...12345");
    let s: &str = r.as_ref();
    assert_eq!(s, "CAAAA...12345");
}

#[test]
fn redacted_strkey_into_string() {
    let r = RedactedStrkey::from_already_redacted("XAAAA...YYYYY");
    let s: String = r.into();
    assert_eq!(s, "XAAAA...YYYYY");
}

#[test]
fn redacted_strkey_clone_equality() {
    let orig = RedactedStrkey::from_already_redacted("CLONE...VALUE");
    let cloned = orig.clone();
    assert_eq!(orig, cloned);
    assert_eq!(orig.as_str(), cloned.as_str());
}

#[test]
fn redacted_strkey_default_is_empty_str() {
    let d = RedactedStrkey::default();
    assert_eq!(d.as_str(), "");
}

#[test]
fn redacted_strkey_partial_eq_str_ref() {
    let r = RedactedStrkey::from_already_redacted("HELLO...WORLD");
    assert_eq!(r, "HELLO...WORLD");
    assert_ne!(r, "different");
}

#[test]
fn redacted_strkey_partial_eq_reverse_str_ref() {
    let r = RedactedStrkey::from_already_redacted("REVRS...EQUAL");
    let s: &str = "REVRS...EQUAL";
    assert!(
        s == r,
        "reverse PartialEq: &str == RedactedStrkey must hold"
    );
}

#[test]
fn redacted_strkey_partial_eq_string() {
    let r = RedactedStrkey::from_already_redacted("OWNED...VALUE");
    let owned = String::from("OWNED...VALUE");
    assert_eq!(r, owned);
    let other = String::from("DIFFERENT");
    assert_ne!(r, other);
}

#[test]
fn redacted_strkey_partial_eq_reverse_string() {
    let r = RedactedStrkey::from_already_redacted("STRIN...GSIDE");
    let owned = String::from("STRIN...GSIDE");
    assert!(
        owned == r,
        "reverse PartialEq: String == RedactedStrkey must hold"
    );
}

#[test]
fn redacted_strkey_display_writes_inner_string() {
    let r = RedactedStrkey::from_already_redacted("DISPL...AYVAL");
    assert_eq!(format!("{r}"), "DISPL...AYVAL");
}

// ── redact_path_in_message_with_home: empty home ──────────────────────────

/// An empty home folder would match at every position of the message.
#[test]
fn redact_path_in_message_with_empty_home_is_passthrough() {
    let msg = "open: /home/alice/.config/agent/secrets.json: ENOENT";
    assert_eq!(
        redact_path_in_message_with_home(msg, ""),
        msg,
        "empty home must not redact anything"
    );
}

// ── redact_first5_last5: boundary cases ──────────────────────────────────

/// Exactly 9 chars (one below the 10-char threshold) must pass through.
#[test]
fn redact_first5_last5_nine_chars_is_passthrough() {
    let s = "123456789";
    assert_eq!(s.chars().count(), 9);
    assert_eq!(redact_first5_last5(s), s);
}

/// Exactly 10 chars must be redacted (the boundary where overlap becomes
/// impossible: first 5 + last 5 = exactly 10, head/tail do not overlap).
#[test]
fn redact_first5_last5_ten_chars_is_redacted() {
    let s = "1234567890";
    assert_eq!(s.chars().count(), 10);
    assert_eq!(redact_first5_last5(s), "12345...67890");
}

#[test]
fn redact_first5_last5_empty_string_is_passthrough() {
    assert_eq!(redact_first5_last5(""), "");
}

// ── redact_rendering: oversized Display value ─────────────────────────────

/// The value stays below the capture limit, so only the final cap cuts it.
#[test]
fn redact_rendering_oversized_display_is_truncated() {
    let big_display = RepeatedChunks {
        ch: "y",
        chunk_len: 1024,
        repeats: MAX_FIELD_BYTES / 1024 + 2,
    };

    let RedactedText {
        text: out,
        cut: truncated,
        ..
    } = redact_rendering("note", format_args!("{big_display}"), MAX_FIELD_BYTES);
    assert!(truncated, "oversized Display must trigger truncation");
    assert!(
        out.ends_with("...[TRUNCATED]"),
        "output must end with TRUNCATION_SUFFIX: {out}"
    );
    assert!(
        out.len() <= MAX_FIELD_BYTES + TRUNCATION_SUFFIX.len(),
        "output must be bounded by MAX_FIELD_BYTES + suffix len; got {} bytes",
        out.len()
    );
}

// ── FieldCollector: benign f64 and bool pass-through via subscriber ───────

#[test]
fn integration_benign_f64_passes_through() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(price = 1.5f64);
    });

    let out = writer.captured_str();
    let parsed: serde_json::Value = serde_json::from_str(out.trim()).expect("valid JSON");
    let price = parsed["fields"]["price"]
        .as_f64()
        .expect("price must be f64");
    assert!(
        (price - 1.5f64).abs() < f64::EPSILON,
        "f64 must round-trip: {price}"
    );
}

#[test]
fn integration_benign_bool_passes_through() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(active = true);
    });

    let out = writer.captured_str();
    let parsed: serde_json::Value = serde_json::from_str(out.trim()).expect("valid JSON");
    assert_eq!(
        parsed["fields"]["active"],
        serde_json::json!(true),
        "bool must round-trip as bare JSON: {out}"
    );
}

// ── JSON output schema: field ordering invariant ──────────────────────────

/// The JSON output must contain keys in the declared schema order:
/// `timestamp` (absent in test subscriber) → `level` → `fields` → `target`.
#[test]
fn json_output_schema_key_order_level_before_fields_before_target() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(message = "schema-order");
    });

    let out = writer.captured_str();
    let level_pos = out.find("\"level\"").expect("level key must exist");
    let fields_pos = out.find("\"fields\"").expect("fields key must exist");
    let target_pos = out.find("\"target\"").expect("target key must exist");
    assert!(level_pos < fields_pos, "level must precede fields: {out}");
    assert!(fields_pos < target_pos, "fields must precede target: {out}");
}

// ── SubscriberConfig: with_filter_override(None) clears filter ────────────

#[test]
fn subscriber_config_with_filter_override_none_clears_it() {
    let cfg = SubscriberConfig::default()
        .with_filter_override(Some(EnvFilter::builder().parse_lossy("debug")))
        .with_filter_override(None);
    assert!(
        cfg.filter_override.is_none(),
        "filter_override must be cleared"
    );
}

// ── resolve_env_filter_from: invalid primary without fallback ─────────────

#[test]
fn resolve_env_filter_from_invalid_stellar_agent_log_no_rust_log_errors() {
    let err = resolve_env_filter_from(Some(INVALID_FILTER), None);
    assert!(
        matches!(err, Err(InitError::Filter)),
        "must return InitError::Filter when primary is invalid and rust_log is None: {err:?}"
    );
}

// ── FormatChoice: Debug impl ──────────────────────────────────────────────

#[test]
fn format_choice_debug_output() {
    assert!(format!("{:?}", FormatChoice::Json).contains("Json"));
    assert!(format!("{:?}", FormatChoice::Pretty).contains("Pretty"));
}

#[test]
fn format_choice_copy_and_eq() {
    let a = FormatChoice::Json;
    let b = a; // Copy
    assert_eq!(a, b);
    assert_ne!(FormatChoice::Json, FormatChoice::Pretty);
}

// ── RedactingJsonFormatter: constructor coverage ──────────────────────────

#[test]
fn redacting_json_formatter_new_has_timestamp() {
    let fmt = RedactingJsonFormatter::new();
    let writer_with_ts = CaptureWriter::new();
    let sub_with_ts = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .event_format(fmt)
            .with_writer(writer_with_ts.clone()),
    );
    tracing::subscriber::with_default(sub_with_ts, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(message = "ts-test");
    });
    let out = writer_with_ts.captured_str();
    assert!(
        out.contains("\"timestamp\""),
        "RedactingJsonFormatter::new() must include timestamp: {out}"
    );
    let _parsed: serde_json::Value = serde_json::from_str(out.trim()).expect("valid JSON");
}

#[test]
fn redacting_json_formatter_without_time_omits_timestamp() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(message = "no-ts");
    });
    let out = writer.captured_str();
    assert!(
        !out.contains("\"timestamp\""),
        "without_time formatter must omit timestamp: {out}"
    );
    let _parsed: serde_json::Value = serde_json::from_str(out.trim()).expect("valid JSON");
}

// ── Integer redaction in integration: benign i64 passes through ───────────

#[test]
fn integration_benign_i64_passes_through() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(sequence = -42i64);
    });

    let out = writer.captured_str();
    let parsed: serde_json::Value = serde_json::from_str(out.trim()).expect("valid JSON");
    assert_eq!(
        parsed["fields"]["sequence"],
        serde_json::json!(-42i64),
        "benign i64 must round-trip: {out}"
    );
}

// ── REDACTION_FIRED_TARGET constant coverage ──────────────────────────────

/// Pins the `REDACTION_FIRED_TARGET` value emitted by `emit_redaction_warning`.
#[test]
fn redaction_fired_target_constant_value() {
    assert_eq!(
        REDACTION_FIRED_TARGET,
        "stellar_agent_core::observability::redaction_fired"
    );
}

// ── Multiple redactions in one JSON event ─────────────────────────────────

#[test]
fn integration_multiple_sensitive_fields_all_redacted() {
    let writer = CaptureWriter::new();
    let subscriber = make_json_subscriber(writer.clone());

    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tracing::info!(secret = "s1", password = "p1", operation = "tx");
    });

    let out = writer.captured_str();
    let parsed: serde_json::Value = serde_json::from_str(out.trim()).expect("valid JSON");
    assert_eq!(
        parsed["fields"]["secret"], "[REDACTED]",
        "secret must be redacted: {out}"
    );
    assert_eq!(
        parsed["fields"]["password"], "[REDACTED]",
        "password must be redacted: {out}"
    );
    assert_eq!(
        parsed["fields"]["operation"], "tx",
        "operation must pass through: {out}"
    );
    assert!(
        !out.contains("\"s1\"") && !out.contains("\"p1\""),
        "raw secret values must not appear: {out}"
    );
}

/// Whether `filter` enables a TRACE event on the RPC client's raw transport
/// target, a TRACE event on a wallet target, and an INFO event on that target.
fn raw_trace_own_trace_and_own_info_enabled(filter: EnvFilter) -> (bool, bool, bool) {
    tracing::subscriber::with_default(tracing_subscriber::registry().with(filter), || {
        tracing::callsite::rebuild_interest_cache();
        (
            tracing::enabled!(target: "jsonrpsee", tracing::Level::TRACE),
            tracing::enabled!(target: "stellar_agent_network::client", tracing::Level::TRACE),
            tracing::enabled!(target: "stellar_agent_network::client", tracing::Level::INFO),
        )
    })
}

/// No `STELLAR_AGENT_LOG` or `RUST_LOG` value turns the raw transport target
/// on, while a value that enables TRACE keeps the wallet's own events.
#[test]
fn resolved_filter_keeps_raw_transport_logging_off() {
    for (value, own) in [
        ("trace", true),
        ("jsonrpsee=trace", false),
        ("trace,jsonrpsee=trace", true),
        ("jsonrpsee=trace,stellar_agent_network=trace", true),
    ] {
        for (stellar_agent_log, rust_log) in [(Some(value), None), (None, Some(value))] {
            let filter = resolve_env_filter_from(stellar_agent_log, rust_log).unwrap();
            assert_eq!(
                raw_trace_own_trace_and_own_info_enabled(filter),
                (false, own, own),
                "{stellar_agent_log:?} {rust_log:?}"
            );
        }
    }
}

#[test]
fn resolved_filter_treats_an_empty_variable_as_unset() {
    let default_level = (false, false, true);
    let trace = (false, true, true);
    for empty in ["", " \t"] {
        for (stellar_agent_log, rust_log, enabled) in [
            (Some(empty), None, default_level),
            (None, Some(empty), default_level),
            (Some(empty), Some(empty), default_level),
            (Some(empty), Some("trace"), trace),
        ] {
            let filter = resolve_env_filter_from(stellar_agent_log, rust_log).unwrap();
            assert_eq!(
                raw_trace_own_trace_and_own_info_enabled(filter),
                enabled,
                "{stellar_agent_log:?} {rust_log:?}"
            );
        }
        let invalid = resolve_env_filter_from(Some(INVALID_FILTER), Some(empty));
        assert!(matches!(invalid, Err(InitError::Filter)), "{invalid:?}");
    }
}

/// The strict harness drops the raw transport prefix the wallet's subscriber keeps off.
#[test]
fn strict_harness_raw_transport_prefix_matches_wallet() {
    assert_eq!(
        RAW_TRANSPORT_LOG_TARGET,
        stellar_agent_test_support::RAW_TRANSPORT_LOG_TARGET
    );
}

/// The rmcp events that quote a client's message stay out of the log at the
/// most verbose operator directive, and the other events of those targets and
/// of rmcp's other targets stay in.
#[test]
fn held_rmcp_events_stay_out_at_the_most_verbose_directive() {
    let _inert = stellar_agent_test_support::log_capture::inert_dispatcher();
    for directive in [
        "trace",
        "rmcp=trace",
        "trace,rmcp::service::server=trace,rmcp::transport::async_rw=trace",
    ] {
        let capture = CaptureWriter::new();
        let sink = capture.clone();
        let subscriber = build_subscriber(
            Some(EnvFilter::new(directive)),
            Some(FormatChoice::Json),
            Some(Box::new(move || Box::new(sink.clone()))),
            false,
        )
        .unwrap();
        tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            tracing::warn!(target: "rmcp::service::server", client_requested = "credmarker7");
            tracing::debug!(target: "rmcp::transport::async_rw", "frame credmarker7");
            tracing::error!(target: "rmcp::service::server", "server error kept");
            tracing::info!(target: "rmcp::transport::async_rw", "codec info kept");
            tracing::warn!(target: "rmcp::service::client", "other target kept");
            let frame = "credmarker7";
            tracing::info!(target: "rmcp::service", peer_info = frame, "initialized");
            tracing::trace!(target: "rmcp::service", evt = frame, "new event");
            tracing::debug!(target: "rmcp::service", request = frame, "received request");
            tracing::info!(target: "rmcp::service", notification = frame, "notification");
            tracing::debug!(target: "rmcp::service", method = frame, "received request");
            tracing::info!(target: "rmcp::service", reason = frame, "cancelled");
            tracing::debug!(target: "rmcp::service", id = frame, "response message");
            tracing::debug!(target: "rmcp::service", request_id = frame, "unknown subscription");
            tracing::trace!(target: "rmcp::service", result = frame, "response payload");
            tracing::trace!(target: "rmcp::service", progress_token = frame, "channel is full");
            tracing::warn!(target: "rmcp::service", error = frame, "response error");
            tracing::info!(target: "rmcp::service", error = frame, "info error");
            tracing::debug!(target: "rmcp::service", error = frame, "peer error");
            tracing::trace!(target: "rmcp::service", error = frame, "trace error");
            tracing::error!(target: "rmcp::service", error = "broken pipe", "send failure kept");
            tracing::warn!(target: "rmcp::service::client", error = "e", "other error kept");
            tracing::info!(target: "rmcp::service", quit_reason = "Closed", "serve finished");
            tracing::info!(target: "rmcp::service", "session event kept");
        });
        tracing::callsite::rebuild_interest_cache();
        let text = String::from_utf8(capture.captured()).unwrap();
        assert!(!text.contains("credmarker7"), "{directive}: {text}");
        for kept in [
            "server error kept",
            "codec info kept",
            "other target kept",
            "send failure kept",
            "broken pipe",
            "other error kept",
            "serve finished",
            "session event kept",
        ] {
            assert!(text.contains(kept), "{directive}: {text}");
        }
    }
}

#[test]
fn rejected_input_filter_helper_has_fixed_diagnostics() {
    let error = resolve_env_filter_from(Some("=CREDMARKER7"), None).unwrap_err();
    assert!(matches!(error, InitError::Filter));
    assert_eq!(
        error.to_string(),
        "STELLAR_AGENT_LOG must be a valid log-filter expression"
    );
    assert_eq!(format!("{error:?}"), "Filter");
    assert!(std::error::Error::source(&error).is_none());
}

#[test]
fn json_span_redaction_emits_exactly_one_warning() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    if std::env::var_os(CHILD_SCENARIO).is_none() {
        child_stderr(child_command(
            "json_span_redaction_emits_exactly_one_warning",
            "recursion guard",
        ));
        return;
    }

    struct RecursionGuardLayer(Arc<AtomicUsize>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for RecursionGuardLayer {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if event.metadata().target() == REDACTION_FIRED_TARGET {
                let count = self.0.fetch_add(1, Ordering::SeqCst) + 1;
                assert!(
                    count <= 5,
                    "recursive span redaction warning fired {count} times with no re-entry guard"
                );
            }
        }
    }

    let strkey = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
    let counter = Arc::new(AtomicUsize::new(0));
    let capture = CaptureWriter::new();
    let sink = capture.clone();
    let subscriber = tracing_subscriber::registry()
        .with(RecursionGuardLayer(Arc::clone(&counter)))
        .with(
            fmt::layer()
                .event_format(RedactingJsonFormatter::without_time())
                .with_writer(move || sink.clone()),
        );

    tracing::subscriber::set_global_default(subscriber).unwrap();
    let span = tracing::info_span!("span_with_strkey", account = strkey.as_str());
    let _guard = span.enter();
    tracing::info!("event inside span");
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "span redaction must emit exactly one warning"
    );

    counter.store(0, Ordering::SeqCst);
    tracing::info!(secret = "top-secret", "event and span both need redaction");
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "combined event and span redaction must emit exactly one warning"
    );
}

// ── The installed subscriber, in child processes ──────────────────────────

/// Both formats mask every secret at every place a call site can put it, and
/// write no terminal code and no invalid JSON.
#[test]
fn installed_formats_hide_every_secret() {
    /// Stands for a value that only its field name marks as secret.
    const PASSPHRASE: &str = "hunter2";
    /// Values the child logs in events, one per event.
    const EVENT_SECRETS: usize = 13;
    /// Values the child logs in fields of one span.
    const SPAN_SECRETS: usize = 2;

    let Ok(format) = std::env::var(CHILD_SCENARIO) else {
        for format in ["json", "pretty"] {
            let log = child_stderr(child_command("installed_formats_hide_every_secret", format));
            assert_no_secret_bytes(log.as_bytes());
            assert!(!log.contains(PASSPHRASE), "{format}: {log}");
            assert!(!log.contains('\u{1b}'), "{format}: {log}");
            // JSON writes the innermost span under `span` and in `spans`.
            let span_copies = if format == "json" { 2 } else { 1 };
            assert_eq!(
                log.matches(REDACTED).count(),
                EVENT_SECRETS + span_copies * SPAN_SECRETS,
                "{format}: {log}"
            );
            if format == "pretty" {
                assert!(log.contains("nan=NaN"), "{log}");
                continue;
            }
            let events: Vec<serde_json::Value> = log
                .lines()
                .map(|line| serde_json::from_str(line).expect("each line is JSON"))
                .collect();
            let spans = events.iter().flat_map(|event| {
                std::iter::once(&event["span"])
                    .chain(event["spans"].as_array().into_iter().flatten())
            });
            for fields in spans.filter_map(|span| span["fields"].as_str()) {
                assert!(!fields.contains('\u{1b}'), "{fields:?}");
            }
            let numbers = events
                .iter()
                .find(|event| event["fields"]["message"] == "numbers")
                .expect("the event with non-finite numbers");
            for name in ["nan", "infinity", "negative_infinity"] {
                assert!(numbers["fields"][name].is_null(), "{numbers}");
            }
        }
        return;
    };

    install_subscriber(&format);
    let seed = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
    let error = std::io::Error::other(format!("rejected {seed}"));

    tracing::info!(passphrase = PASSPHRASE);
    tracing::info!("rejected {seed}");
    tracing::info!(note = seed.as_str());
    tracing::info!(note = %seed);
    tracing::info!(note = ?seed);
    tracing::info!(error = &error as &(dyn std::error::Error + 'static));
    tracing::info!(account = seed.as_str());

    tracing::info!(note = PHRASE);
    tracing::info!(note = ?PHRASE);
    tracing::info!("rejected `{PHRASE}`");
    tracing::info!(note = ?format!("bad phrase \"{PHRASE}\""));
    tracing::info!(note = ?format!("bad phrase '{PHRASE}'"));
    tracing::info!("can't parse \"{PHRASE}\" because it's bad");

    tracing::info_span!("unlock", passphrase = PASSPHRASE, note = %seed)
        .in_scope(|| tracing::info!("inside the span"));

    tracing::info!("terminal code \u{1b}[31m");
    tracing::info!(
        nan = f64::NAN,
        infinity = f64::INFINITY,
        negative_infinity = f64::NEG_INFINITY,
        "numbers"
    );
}

/// A record of the `log` crate shows the target it was logged with in both
/// formats, and its message is redacted.
#[test]
fn a_log_record_shows_its_own_target_in_both_formats() {
    let Ok(format) = std::env::var(CHILD_SCENARIO) else {
        for format in ["json", "pretty"] {
            let log = child_stderr(child_command(
                "a_log_record_shows_its_own_target_in_both_formats",
                format,
            ));
            assert_no_secret_bytes(log.as_bytes());
            let line = log
                .lines()
                .find(|line| line.contains("log record"))
                .expect("the record reaches the output");
            assert!(line.contains(REDACTED), "{line}");
            if format == "json" {
                let event: serde_json::Value = serde_json::from_str(line).unwrap();
                assert_eq!(event["target"], "reqwest::connect", "{line}");
            } else {
                assert!(line.contains(" reqwest::connect: "), "{line}");
            }
        }
        return;
    };
    install_subscriber(&format);
    let seed = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
    tracing_log::log::info!(target: "reqwest::connect", "log record {seed}");
}

/// A directive for the crate that wrote a `log` record selects the record.
#[test]
fn a_directive_selects_log_records_by_their_own_target() {
    if std::env::var_os(CHILD_SCENARIO).is_none() {
        let log = child_stderr(child_command(
            "a_directive_selects_log_records_by_their_own_target",
            "directive",
        ));
        assert!(log.contains("selected record"), "{log}");
        assert!(!log.contains("other record"), "{log}");
        return;
    }
    init_subscriber_with(
        SubscriberConfig::default()
            .with_format_override(Some(FormatChoice::Json))
            .with_filter_override(Some(EnvFilter::new("warn,reqwest=debug"))),
    )
    .unwrap();
    tracing_log::log::debug!(target: "reqwest::connect", "selected record");
    tracing_log::log::debug!(target: "hyper", "other record");
}

/// A secret recorded into the entered span is masked with one warning. The
/// warning must wait for the span's lock: logged under it, the process hangs.
#[test]
fn a_secret_recorded_late_is_masked_without_a_deadlock() {
    let Ok(format) = std::env::var(CHILD_SCENARIO) else {
        for format in ["json", "pretty"] {
            let log = child_stderr(child_command(
                "a_secret_recorded_late_is_masked_without_a_deadlock",
                format,
            ));
            assert!(!log.contains("hunter2"), "{format}: {log}");
            assert!(log.contains(REDACTED), "{format}: {log}");
            assert_eq!(log.matches(REDACTION_FIRED_TARGET).count(), 1, "{log}");
        }
        return;
    };
    install_subscriber(&format);
    let span = tracing::info_span!("unlock", passphrase = tracing::field::Empty);
    let _entered = span.enter();
    span.record("passphrase", "hunter2");
    tracing::info!("inside the span");
}

/// Each event, span, or panic that masked something warns once; a public key
/// in a span does not warn, although JSON shortens it.
#[test]
fn each_masked_event_span_and_panic_warns_once() {
    if let Ok(scenario) = std::env::var(CHILD_SCENARIO) {
        let (format, site) = scenario.split_once(' ').unwrap();
        install_subscriber(format);
        let seed = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
        let public_key = strkey_from_seed(VERSION_PUBLIC_KEY, &TESTNET_FIXTURE_SEED);
        match site {
            "event" => tracing::info!(note = %seed, other = %seed),
            "span" => tracing::info_span!("sign", secret = "s", note = %seed)
                .in_scope(|| tracing::info!("inside the span")),
            "panic" => {
                std::panic::catch_unwind(|| panic!("rejected {seed}")).unwrap_err();
            }
            "public" => tracing::info_span!("sign", account = %public_key)
                .in_scope(|| tracing::info!("inside the span")),
            other => panic!("unknown site {other}"),
        }
        return;
    }
    for format in ["json", "pretty"] {
        for (site, warnings) in [("event", 1), ("span", 1), ("panic", 1), ("public", 0)] {
            let log = child_stderr(child_command(
                "each_masked_event_span_and_panic_warns_once",
                &format!("{format} {site}"),
            ));
            assert_eq!(
                log.matches(REDACTION_FIRED_TARGET).count(),
                warnings,
                "{format} {site}: {log}"
            );
        }
    }
}
