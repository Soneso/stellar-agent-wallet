//! Source-scan regression test for the keyring-failure classification
//! discipline (issue #94).
//!
//! Core classifies keyring failures with fixed labels and exports
//! `classify_keyring_operation_error`, `KeyringOperation`, and its own
//! `map_keyring_operation_error` for core's callers. Network re-exports the
//! classifier and operation type. Network defines `map_keyring_operation_error`
//! to add typed headless DPAPI protect diagnostics. Every crate outside core
//! routes keyring errors through the network functions.
//! Missing reads report `AuthError::KeyringNotFound`. Construction and other
//! read failures report `AuthError::KeyringPlatformError`. Non-interactive
//! Windows sessions report `AuthError::KeyringInteractiveSessionRequired`.
//!
//! This test enforces the issue's acceptance criterion — "no production call
//! site hand-rolls `KeyringNotFound` around a keyring operation" — as a
//! per-occurrence rule: within a bounded window after each raw keyring-op
//! occurrence, an `AuthError::KeyringNotFound { ... }` construction is
//! forbidden unless the occurrence is on the explicit allow-set below. The
//! per-occurrence granularity is what makes the rule mutation-gateable: any
//! single arm that regresses to the hand-rolled shape fails this test.
//!
//! The scan reads what `source_scan` leaves. Comments and the interior of
//! literals are blank, so a message text like `"AuthError::KeyringNotFound"` (a
//! diagnostic label) is not mistaken for a construction. Inline modules behind a
//! `test` gate, which includes `any(test, ...)`, are removed. Functions behind a
//! gate stay, and a module in a file of its own is read as production.
//!
//! A second test applies the same scan to the decode of simulation results.

#![allow(clippy::expect_used, clippy::panic, reason = "test-only")]

use crate::source_scan::{clean_source, collect_rs_files, relative_path, strip_test_modules};

/// A raw keyring-op occurrence that is permitted to sit near an
/// `AuthError::KeyringNotFound { ... }` construction/pattern, with the reason.
///
/// `file` is a path suffix; `anchor` is a token that must appear inside the
/// occurrence's forbidden window (so the exemption is pinned to the specific
/// code region — a brand-new raw op elsewhere in the same file is NOT
/// exempted).
struct AllowEntry {
    file: &'static str,
    anchor: &'static str,
    invariant: &'static str,
}

/// The exhaustive allow-set. Any occurrence not covered here that constructs
/// `AuthError::KeyringNotFound` within its window is a discipline violation.
const ALLOW_SET: &[AllowEntry] = &[
    // The classifier home. Constructs KeyringNotFound as its OUTPUT; no raw
    // keyring op runs inside these functions, so this entry is a forward guard
    // rather than a currently-firing occurrence.
    AllowEntry {
        file: "stellar-agent-core/src/keyring_errors.rs",
        anchor: "classify_keyring_operation_error",
        invariant: "the classifier itself maps keyring_core::Error into AuthError; \
                    KeyringNotFound is the classified OUTPUT, not a hand-roll",
    },
    // Non-AuthError typed errors: NoEntry is distinguished, every other cause
    // keeps the raw text inside the crate-local error and nothing is discarded.
    // These do not construct AuthError::KeyringNotFound, so they are forward
    // guards; full surface-layer classification is a candidate follow-up.
    AllowEntry {
        file: "stellar-agent-network/src/policy_state/store.rs",
        anchor: "WindowStoreError::Keyring",
        invariant: "generation-counter keyring failures are carried in \
                    WindowStoreError::Keyring; NoEntry distinguished (first-run signal)",
    },
    AllowEntry {
        file: "stellar-agent-network/src/counterparty/cache.rs",
        anchor: "CounterpartyError::KeyringUnavailable",
        invariant: "counterparty HMAC-key keyring failures are carried in \
                    CounterpartyError::KeyringUnavailable; NoEntry distinguished",
    },
    // url::Url::set_password — matches the `.set_password(` needle but is not a
    // keyring API.
    AllowEntry {
        file: "stellar-agent-network/src/redact.rs",
        anchor: "set_password(None)",
        invariant: "url::Url::set_password redacts a URL userinfo password; not a \
                    keyring operation",
    },
];

/// Raw keyring-op needles. `Entry::new(` covers both `KeyringEntry::new(` and
/// `keyring_core::Entry::new(`. Known limitation: an alias import
/// (`use keyring_core::Entry as X; X::new(...)`) evades the constructor
/// needle; the credential-op needles match by method name regardless of any
/// alias, and entry construction cannot produce the interactive-session case,
/// so the misreport class stays covered.
const RAW_OP_NEEDLES: &[&str] = &["Entry::new(", ".get_password(", ".set_password("];

/// The forbidden construction/pattern.
const FORBIDDEN: &str = "AuthError::KeyringNotFound {";

/// Number of lines after (and including) a raw-op occurrence's line that form
/// the forbidden window. The bound is deliberately tight: every hand-rolled
/// arm this rule guards against sits inside the `map_err` closure a few lines
/// after its raw op, while the nearest LEGITIMATE `KeyringNotFound` (the
/// S-strkey parse rewrap after `signer_from_keyring`'s classified
/// `get_password` in network/src/keyring.rs) sits 12 lines after the op and
/// must stay OUTSIDE the window — an allow-set exemption there would also
/// mask a regression of the classified arm itself.
const WINDOW_LINES: usize = 10;

#[test]
fn no_production_call_site_hand_rolls_keyring_not_found() {
    for allow in ALLOW_SET {
        assert!(
            !allow.invariant.trim().is_empty(),
            "allow-set entry for {} (anchor `{}`) must document its invariant",
            allow.file,
            allow.anchor
        );
    }

    let mut total_raw_ops = 0usize;
    let mut violations = Vec::new();

    for (rel, production) in production_sources() {
        let lines: Vec<&str> = production.lines().collect();

        for (idx, line) in lines.iter().enumerate() {
            if !RAW_OP_NEEDLES.iter().any(|n| line.contains(n)) {
                continue;
            }
            total_raw_ops += 1;

            let window_end = (idx + WINDOW_LINES).min(lines.len().saturating_sub(1));
            let window = lines[idx..=window_end].join("\n");
            if !window.contains(FORBIDDEN) {
                continue;
            }

            // A forbidden construction sits in this occurrence's window. It is
            // permitted only if an allow-set entry for this file has its anchor
            // inside the window.
            let exempt = ALLOW_SET
                .iter()
                .any(|a| rel.ends_with(a.file) && window.contains(a.anchor));
            if !exempt {
                violations.push(format!(
                    "{rel}:{} — a raw keyring op is followed within {WINDOW_LINES} lines by \
                     `{FORBIDDEN} ... }}`; route the failure through \
                     `map_keyring_operation_error(&e, operation, &<coord>.service)` (or add an allow-set entry \
                     with a documented invariant if this is a legitimate exemption)",
                    idx + 1
                ));
            }
        }
    }

    assert!(
        total_raw_ops > 15,
        "expected the scan to see the known production keyring-op sites; found {total_raw_ops}"
    );
    assert!(
        violations.is_empty(),
        "keyring-classification discipline violated:\n{}",
        violations.join("\n")
    );
}

/// The length an endpoint declares in a simulation result is bounded only by
/// the wallet's own decode; `results()` of the RPC client bounds the depth.
#[test]
fn no_production_source_decodes_simulation_results_through_the_rpc_client() {
    let calls: Vec<String> = production_sources()
        .into_iter()
        .filter(|(rel, source)| {
            !rel.starts_with("stellar-agent-test-support/") && source.contains(".results()")
        })
        .map(|(rel, _)| rel)
        .collect();
    assert!(
        calls.is_empty(),
        "use stellar_agent_network::simulated_resources::decode_simulation_results in place of \
         `.results()`: {calls:?}"
    );
}

/// Every source below `crates/*/src` by its path from `crates/`, without its
/// comments, literals, and test modules.
fn production_sources() -> Vec<(String, String)> {
    let crates_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/ is the parent of this crate's manifest dir");

    let mut rs_files = Vec::new();
    let mut crates_scanned = 0usize;
    for entry in std::fs::read_dir(crates_root).expect("read crates/") {
        let crate_dir = entry.expect("crates/ entry").path();
        let src = crate_dir.join("src");
        if src.is_dir() {
            crates_scanned += 1;
            collect_rs_files(&src, &mut rs_files);
        }
    }
    assert!(
        crates_scanned >= 30,
        "expected to scan every workspace crate's src/ tree; found only {crates_scanned}"
    );
    rs_files
        .iter()
        .map(|path| {
            let source = std::fs::read_to_string(path).expect("read source");
            (
                relative_path(path, crates_root),
                strip_test_modules(&clean_source(&source)),
            )
        })
        .collect()
}
