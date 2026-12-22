//! Source-scan pin: every CLI verb that builds a signer checks the profile's
//! halt marker and refuses a protected profile its route does not support.
//!
//! Each verb checks halt after loading the profile and applying its pure
//! structural/build and endpoint checks, because
//! the signer constructors are shared with the MCP server and several verbs
//! make RPC requests before they build a signer. `profile_halt.rs` runs one
//! invocation per existing check site and proves each refuses before any
//! signer read or request. That placement has no single chokepoint a new
//! verb would pass through, so this scan holds the rule for files and verbs
//! the subprocess suite does not name yet:
//!
//! - every production file under `src/` that calls a signer constructor also
//!   calls `ensure_cli_write_supported(`, `defi_entry(` or the smart-account
//!   `write_entry(`, which check halt first. The exceptions are the files in
//!   `DEFINITION_FILES`, the two enrollment files, and the files that
//!   `CHECKED_ENTRIES` names with `ensure_cli_write_admitted(`;
//! - in the multi-verb files `smart_account/rules.rs` and
//!   `smart_account/signers.rs`, every function that loads the command
//!   profile also calls the check, except the named read verbs.
//!
//! The scan reads production code only: everything from the top-level
//! `#[cfg(test)]` test module on is dropped, and `//` comment lines never
//! count.

#![allow(clippy::expect_used, clippy::panic, reason = "test-only")]

use std::path::{Path, PathBuf};

/// Call forms that build or resolve a signing key.
const SIGNER_CONSTRUCTORS: &[&str] = &[
    "resolve_software_signer_from_snapshot(",
    "resolve_software_signer_from_env(",
    "enrolled_keyring_signer(",
    "submit_defi(",
    // Also matches `lazy_signer_from_keyring(`.
    "signer_from_keyring(",
    "mainnet_signer(",
    "resolve_signer(",
    "resolve_signer_for_role(",
    "resolve_rule_signer(",
    "software_signer_after_preflight(",
    "hardware_signer_after_preflight(",
    "ledger_signer_after_preflight(",
    "CommonHandlerContext::new(",
    "CommonHandlerContext::new_admitted(",
    "resolve_deployer_keypair(",
    "require_enrolled_signer(",
];

// Checks of the loaded profile; each checks the halt marker first.
const WRITE_ADMITTED: &str = "ensure_cli_write_admitted(";
const WRITE_SUPPORTED: &str = "ensure_cli_write_supported(";

/// The smart-account write entry, which checks route support after the
/// profile load and before the network context.
const WRITE_ENTRY: &str = "write_entry(";

/// Whether `line` refuses a protected profile its route does not support.
/// `.write_entry(` appends an audit row and is no check.
fn refuses_unsupported(line: &str) -> bool {
    line.contains(WRITE_SUPPORTED)
        || line.contains("defi_entry(")
        || (line.contains(WRITE_ENTRY) && !line.contains(".write_entry("))
}

/// Entries that delegate the halt check, as file, function and check.
const CHECKED_ENTRIES: &[(&str, &str, &str)] = &[
    ("commands/pay.rs", "run_loaded", WRITE_ADMITTED),
    ("commands/claim.rs", "claim_outcome_loaded", WRITE_ADMITTED),
    (
        "commands/accounts/create.rs",
        "run_with_dependencies",
        WRITE_ADMITTED,
    ),
    (
        "commands/trustline.rs",
        "run_with_dependencies",
        WRITE_ADMITTED,
    ),
    (
        "commands/accounts/deploy_c.rs",
        "run_with_dependencies",
        WRITE_SUPPORTED,
    ),
    ("commands/mpp.rs", "authorize", WRITE_SUPPORTED),
    ("commands/trade.rs", "run_with_dependencies", "defi_entry("),
    ("commands/pool/init.rs", "execute", WRITE_SUPPORTED),
    (
        "commands/smart_account/deploy.rs",
        "preflight",
        WRITE_SUPPORTED,
    ),
    (
        "commands/smart_account/migrate_verifier.rs",
        "run",
        WRITE_SUPPORTED,
    ),
    (
        "commands/vault.rs",
        "run_operation_with_dependencies",
        "defi_entry(",
    ),
    (
        "commands/submission_record.rs",
        "defi_entry",
        WRITE_SUPPORTED,
    ),
];

/// Files that define the signer constructors or the shared mainnet pipeline;
/// their callers hold the check.
const DEFINITION_FILES: &[&str] = &[
    "common/mainnet_write.rs",
    "commands/smart_account/common.rs",
    "common/signer_ceremony.rs",
];

/// Multi-verb files whose profile-loading functions are checked one by one.
const MULTI_VERB_FILES: &[&str] = &[
    "commands/smart_account/rules.rs",
    "commands/smart_account/signers.rs",
];

/// Read verbs in the multi-verb files: they build no signer. `read_context`
/// is the shared setup of `signers list` and `signers refresh`.
const READ_VERBS: &[(&str, &str)] = &[
    ("commands/smart_account/rules.rs", "get_run"),
    ("commands/smart_account/rules.rs", "verify_pins_run"),
    ("commands/smart_account/rules.rs", "get_spending_limit_run"),
    ("commands/smart_account/signers.rs", "read_context"),
];

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("source directory reads") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// The production lines of a source file: up to the first top-level
/// `#[cfg(test)]` line that gates a `mod`, without `//` comment lines.
fn production_lines(source: &str) -> Vec<&str> {
    let all: Vec<&str> = source.lines().collect();
    let end = all
        .windows(2)
        .position(|pair| {
            pair[0] == "#[cfg(test)]"
                && (pair[1].starts_with("mod ") || pair[1].starts_with("pub(crate) mod "))
        })
        .unwrap_or(all.len());
    all[..end]
        .iter()
        .copied()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect()
}

fn relative(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .expect("path under src")
        .to_string_lossy()
        .replace('\\', "/")
}

#[test]
fn cli_admission_delegation_checks_disk_then_loaded_protection() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let source =
        std::fs::read_to_string(root.join("common/profile_access.rs")).expect("helper source");
    let lines = production_lines(&source);
    let functions = top_level_functions(&lines);
    let (_, body) = functions
        .iter()
        .find(|(name, _)| name == "ensure_cli_write_admitted")
        .expect("production helper");
    let body = body.join("\n");
    let disk = body
        .find("halt::ensure_not_halted(name)?")
        .expect("disk halt propagates");
    let loaded = body
        .find("protections::runtime_write_latch(")
        .expect("loaded latch");
    assert!(disk < loaded);
    assert!(body[loaded..].contains("profile.protection_requirements()"));
    stellar_agent_test_support::source_order::assert_calls_in_order(
        "common/profile_access.rs",
        &source,
        "pub(crate) fn ensure_cli_write_supported(",
        &[WRITE_ADMITTED, "protections::refuse_unsupported_write("],
    );
    for &(file, entry, check) in CHECKED_ENTRIES {
        let source = std::fs::read_to_string(root.join(file)).expect("caller source");
        let lines = production_lines(&source);
        let functions = top_level_functions(&lines);
        let (_, body) = functions
            .iter()
            .find(|(name, _)| name == entry)
            .expect("production caller");
        assert!(
            body.iter().any(|line| line.contains(check)),
            "{file}::{entry}"
        );
    }
}

/// The top-level functions of `lines` as `(name, body lines)`, split at each
/// line that starts a top-level `fn`.
fn top_level_functions<'a>(lines: &[&'a str]) -> Vec<(String, Vec<&'a str>)> {
    let mut functions: Vec<(String, Vec<&'a str>)> = Vec::new();
    for line in lines {
        let starts_fn = !line.starts_with(' ')
            && line.contains("fn ")
            && !line.trim_start().starts_with("impl");
        if starts_fn {
            let rest = line.split_once("fn ").expect("fn line").1;
            let name = rest
                .split(['(', '<', ' '])
                .next()
                .expect("function name")
                .to_owned();
            functions.push((name, vec![line]));
        } else if let Some((_, body)) = functions.last_mut() {
            body.push(line);
        }
    }
    functions
}

#[test]
fn every_signer_building_file_checks_the_halt_marker() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&root, &mut files);
    let mut signer_files = Vec::new();
    let mut violations = Vec::new();
    for path in files {
        let source = std::fs::read_to_string(&path).expect("source reads");
        let lines = production_lines(&source);
        let name = relative(&path, &root);
        let builds_signer = lines
            .iter()
            .any(|line| SIGNER_CONSTRUCTORS.iter().any(|call| line.contains(call)));
        if !builds_signer {
            continue;
        }
        signer_files.push(name.clone());
        if DEFINITION_FILES.contains(&name.as_str()) {
            continue;
        }
        let enrollment: Option<&[&str]> = match name.as_str() {
            "commands/profile/enroll_signer.rs" => {
                Some(&["run_with_dependencies", "keyring_seed_public_key"])
            }
            "commands/profile/enroll_owner_key.rs" => Some(&["run_with_dependencies"]),
            _ => None,
        };
        if let Some(expected) = enrollment {
            let authors: Vec<_> = top_level_functions(&lines)
                .into_iter()
                .filter(|(_, body)| {
                    body.iter()
                        .any(|line| SIGNER_CONSTRUCTORS.iter().any(|call| line.contains(call)))
                })
                .map(|(function, _)| function)
                .collect();
            assert_eq!(
                authors, expected,
                "only the enrollment entry and its stored-seed check derive a key: {name}"
            );
            continue;
        }
        let supports_protected = CHECKED_ENTRIES
            .iter()
            .any(|(file, _, check)| *file == name && *check == WRITE_ADMITTED);
        if !supports_protected && !lines.iter().any(|line| refuses_unsupported(line)) {
            violations.push(format!(
                "{name}: builds a signer and does not refuse an unsupported protected profile"
            ));
        }
    }
    assert!(violations.is_empty(), "{}", violations.join("\n"));
    for file in MULTI_VERB_FILES.iter().chain(DEFINITION_FILES) {
        assert!(
            signer_files.iter().any(|seen| seen == file),
            "the scan must see {file} as a signer-building file"
        );
    }
}

#[test]
fn every_write_verb_in_the_multi_verb_files_checks_the_halt_marker() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut violations = Vec::new();
    let mut checked = 0usize;
    let mut read_seen = Vec::new();
    for file in MULTI_VERB_FILES {
        let source = std::fs::read_to_string(root.join(file)).expect("source reads");
        let lines = production_lines(&source);
        for (function, body) in top_level_functions(&lines) {
            if !body.iter().any(|line| {
                line.contains("load_profile_or_synthesize_testnet(") || line.contains(WRITE_ENTRY)
            }) {
                continue;
            }
            if READ_VERBS.contains(&(file, function.as_str())) {
                read_seen.push((*file, function));
                continue;
            }
            checked += 1;
            if !body.iter().any(|line| refuses_unsupported(line)) {
                violations.push(format!(
                    "{file}::{function} loads the profile and does not refuse an unsupported protected profile"
                ));
            }
        }
    }
    assert!(violations.is_empty(), "{}", violations.join("\n"));
    assert_eq!(
        read_seen.len(),
        READ_VERBS.len(),
        "every listed read verb must still load the profile: {read_seen:?}"
    );
    assert_eq!(
        checked, 13,
        "seven rules and six signers write verbs load the profile; a change in this number means a verb was added or removed"
    );
}

/// The smart-account `write_entry` checks the halt marker after the profile
/// load and before the network context, so a verb that calls it checks the
/// marker before its keyring, signer, and any RPC request.
#[test]
fn the_smart_account_write_entry_checks_the_halt_marker() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let source = std::fs::read_to_string(root.join("commands/smart_account/common.rs"))
        .expect("common source");
    stellar_agent_test_support::source_order::assert_calls_in_order(
        "commands/smart_account/common.rs",
        &source,
        "pub(super) fn write_entry(",
        &[
            "load_profile_or_synthesize_testnet(",
            WRITE_SUPPORTED,
            "network_context_for_command(",
        ],
    );
}
