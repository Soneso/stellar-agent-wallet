//! Source-scan regression test for the profile-access choke point.
//!
//! Every production profile load in this crate must go through
//! `src/common/profile_access.rs`, because that is the one place a loaded
//! profile is reconciled against the name the operator selected. A command
//! that calls `profile::loader::load` directly gets a `Profile` nobody
//! checked, bypassing reconciliation for that command silently because the
//! command still works for a self-consistent profile.
//!
//! The allowlist is the security-relevant part of this file. An entry added
//! later without the reasoning below re-exempts a command from the
//! reconciliation, so each entry states the invariant that makes the exemption
//! safe.
//!
//! # Scope
//!
//! `crates/stellar-agent-cli/src/` ENTIRE, not `src/commands/`. The shared
//! signer ceremony lives at `src/common/signer_ceremony.rs` and resolves the
//! `[wallet]` security posture that governs every `--*-secret-env` unlock. A
//! scan limited to the command tree would miss precisely the helper that most
//! needs the rule.
//!
//! # Known limits of a source scan
//!
//! This is a textual rule, not a type-level one, and the gaps are named here so
//! a reader does not mistake it for a proof:
//!
//! - **Loader import-form evasion.** `BARE_IMPORT_MARKERS` rejects common direct
//!   `load` import strings outright rather than scanning for bare `load(`
//!   calls. Differently formatted or multi-line imports, reordered brace
//!   lists, glob imports, and rename imports (`use ...::load as fetch;`) still
//!   evade those literal markers.
//! - **Alias imports of the module.** `use ...::profile::loader as l;` then
//!   `l::load(` evades the module-qualified needles.
//! - **`#[cfg(any(test, feature = "..."))]` modules are stripped** along with
//!   `#[cfg(test)]` ones, because the attribute walk keys on a bare `test`
//!   token anywhere in the predicate outside `not(...)`. A production path
//!   gated behind such a module would not be scanned.
//!
//! Each gap requires an author to write an unusual import specifically to
//! bypass the rule. The rule catches the ordinary regression (a direct
//! `loader::load(` added to a command) per occurrence.
//!
//! # Mechanics
//!
//! Comments and string / char / raw-string interiors are blanked before
//! matching, so a `loader::load(` inside a doc comment or a diagnostic string
//! is not mistaken for a call. `#[cfg(test)]`-gated `mod` blocks are removed
//! attribute-awarely and brace-matched, so unit-test fixtures that construct a
//! divergent profile deliberately (notably `commands/policy_engine.rs`'s
//! window-state round trip) are out of scope: they exercise state
//! keying BELOW the choke point and must keep doing so.

#![allow(clippy::expect_used, clippy::panic, reason = "test-only")]

use crate::source_scan::{
    clean_source, collect_rs_files, is_ident_boundary, relative_path, strip_test_modules,
};

/// A production call site permitted to invoke the profile loader directly.
///
/// `file` is a path suffix relative to `crates/`; `anchor` is a token that must
/// appear within [`WINDOW_LINES`] of the occurrence, so the exemption is pinned
/// to one code region rather than to a whole file. A new direct load elsewhere
/// in the same file is still a violation.
struct AllowEntry {
    file: &'static str,
    anchor: &'static str,
    /// Lines either side of the occurrence in which one `|`-separated anchor must appear.
    ///
    /// Structural entries use `0` (the anchor is on the call's own line), so
    /// two exemptions in the same file cannot absorb each other's occurrences.
    /// An entry justified by a comment block needs a window wide enough to
    /// reach it.
    window: usize,
    /// How many occurrences this entry is expected to cover. Pinned so a new
    /// direct load added inside the same anchored region is a violation rather
    /// than something the existing exemption quietly absorbs.
    occurrences: usize,
    invariant: &'static str,
}

/// The exhaustive allow-set.
const ALLOW_SET: &[AllowEntry] = &[
    // The choke point itself. Structural: the reconciliation is implemented
    // here, so this is where the loader is called.
    AllowEntry {
        file: "stellar-agent-cli/src/common/profile_access.rs",
        anchor: "profile_loader::|profile_ownership::",
        window: 0,
        // The reconciled load, the injected raw load, and the ownership reader.
        occurrences: 3,
        invariant: "the choke point implements the reconciliation; the loader has to be \
                    called somewhere and this module is that somewhere",
    },
    // The blessed unreconciled loader. It exists so the dependency-injection
    // seams have one raw load to inject; its CALLERS reconcile. Anchored to its
    // own definition, so a command body calling it scans as a violation.
    AllowEntry {
        file: "stellar-agent-cli/src/common/profile_access.rs",
        anchor: "pub(crate) fn injected_profile_load",
        window: 0,
        occurrences: 1,
        invariant: "the definition of the seam-injected raw load; every caller reconciles \
                    through `reconcile_loaded_profile` or \
                    `load_profile_or_synthesize_testnet_with`. A call to it from a command \
                    body is a violation, which is why the needle set includes it",
    },
    // `profile show` displays the offending field.
    AllowEntry {
        file: "stellar-agent-cli/src/commands/profile/show.rs",
        anchor: "RECONCILIATION-EXEMPT",
        window: WINDOW_LINES,
        occurrences: 1,
        invariant: "the command exists to DISPLAY policy_owner_key_id, which is what an \
                    operator reads to repair a mismatch; refusing here would make a \
                    mismatched profile impossible to inspect and leave the refusal's own \
                    recovery advice uncompletable. It performs no keyed operation: no \
                    store is opened, no key minted, nothing signed, and no per-profile \
                    path derived from the loaded contents",
    },
];

/// Needles that name a direct profile-loader call.
///
/// `load_from_dir` is deliberately absent: it takes an explicit directory and
/// has zero production call sites in this crate (every occurrence is a test
/// fixture). Adding it would make the rule fire on those fixtures without
/// closing any production path.
/// The needles are deliberately NON-OVERLAPPING. `loader::load(` is a suffix of
/// every module-qualified form this crate uses (`profile_loader::load(`,
/// `profile::loader::load(`, `stellar_agent_core::profile::loader::load(`), so
/// one needle covers all of them and counts each call site exactly once. Adding
/// the longer forms as separate needles would count one call two or three
/// times and make the per-occurrence budget meaningless.
const LOADER_NEEDLES: &[&str] = &[
    "loader::load(",
    "::read_ownership_document(",
    // The blessed unreconciled loader is watched too: without it, a command
    // body could call the one function whose contract is "the caller must
    // reconcile" and scan clean.
    "injected_profile_load(",
];

/// Import markers that reject unqualified profile readers and ownership globs.
///
/// The scan rejects these imports directly rather than matching bare `load(`
/// calls, which would match unrelated helpers named `load` across the tree.
const BARE_IMPORT_MARKERS: &[&str] = &[
    "use stellar_agent_core::profile::loader::load;",
    "profile::loader::{load",
    "loader::{self, load",
    "loader::{load",
    "ownership::read_ownership_document",
    "ownership::*",
    "ownership::{*",
];

/// The window an entry justified by a comment block uses.
///
/// Wide enough to reach an in-source justification written immediately above
/// the call (`profile/show.rs` puts its anchor there), and narrow enough that
/// a second, unjustified load further down the same function does not inherit
/// the exemption. Structural entries use a window of `0` instead.
const WINDOW_LINES: usize = 22;

#[test]
fn no_production_call_site_loads_a_profile_outside_the_choke_point() {
    for allow in ALLOW_SET {
        assert!(
            !allow.invariant.trim().is_empty(),
            "allow-set entry for {} (anchor `{}`) must document its invariant",
            allow.file,
            allow.anchor
        );
    }

    let crates_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/ is the parent of this crate's manifest dir");
    let cli_src = crates_root.join("stellar-agent-cli").join("src");
    assert!(cli_src.is_dir(), "the CLI src/ tree must exist");

    let mut rs_files = Vec::new();
    collect_rs_files(&cli_src, &mut rs_files);
    assert!(
        rs_files.len() > 50,
        "expected to scan the whole CLI src/ tree; found only {} files",
        rs_files.len()
    );

    // The scan must reach `src/common/`, not just `src/commands/`: the signer
    // ceremony is the fail-open site a commands-only scope would miss.
    assert!(
        rs_files
            .iter()
            .any(|p| p.ends_with("common/signer_ceremony.rs")),
        "the scan scope must include src/common/, where the shared signer ceremony lives"
    );

    let mut total_occurrences = 0usize;
    let mut exempt_counts = vec![0usize; ALLOW_SET.len()];
    let mut violations = Vec::new();

    for path in &rs_files {
        let source = std::fs::read_to_string(path).expect("read source");
        let rel = relative_path(path, crates_root);
        scan_source(
            &source,
            &rel,
            &mut total_occurrences,
            &mut exempt_counts,
            &mut violations,
        );
    }

    assert!(
        violations.is_empty(),
        "profile-reconciliation discipline violated:\n{}",
        violations.join("\n")
    );
    // Every allow-set entry must cover exactly the occurrences it claims. A
    // stale entry is a standing permission for a call site that no longer
    // exists; an undercount means a new direct load was absorbed by an existing
    // exemption instead of being reported.
    for (entry, matched) in ALLOW_SET.iter().zip(&exempt_counts) {
        assert_eq!(
            *matched, entry.occurrences,
            "allow-set entry {} (anchor `{}`) claims {} occurrence(s) but matched {matched}",
            entry.file, entry.anchor, entry.occurrences
        );
    }
    let expected_exempt: usize = ALLOW_SET.iter().map(|a| a.occurrences).sum();
    assert_eq!(
        total_occurrences, expected_exempt,
        "every production loader occurrence must be an allow-set one; the scan saw \
         {total_occurrences} against {expected_exempt} allowed"
    );
}

fn scan_source(
    source: &str,
    rel: &str,
    total_occurrences: &mut usize,
    exempt_counts: &mut [usize],
    violations: &mut Vec<String>,
) {
    let production = strip_test_modules(&clean_source(source));
    let lines: Vec<&str> = production.lines().collect();
    // Both passes preserve newlines, so line N of `production` is line N of
    // `source`. Occurrences are found in the cleaned text (no comment or
    // string false positives); allow-set anchors are matched against the
    // ORIGINAL, because an in-source justification is a comment and the
    // cleaned text has none.
    let original_lines: Vec<&str> = source.lines().collect();
    assert_eq!(
        lines.len(),
        original_lines.len(),
        "the cleaning passes must preserve line numbering in {}",
        rel
    );

    // The bare-call import form is refused outright: routing a command
    // through it would defeat the module-qualified needles below.
    for statement in production.split(';') {
        let Some(import) = statement
            .rmatch_indices("use")
            .find_map(|(start, keyword)| {
                let import = &statement[start + keyword.len()..];
                (is_ident_boundary(statement.as_bytes(), start)
                    && import.starts_with(char::is_whitespace))
                .then_some(import)
            })
        else {
            continue;
        };
        let compact: String = format!("use {import};")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let bare_ownership =
            compact.contains("ownership::{") && compact.contains("read_ownership_document");
        if bare_ownership
            || BARE_IMPORT_MARKERS.iter().any(|marker| {
                let marker: String = marker.chars().filter(|c| !c.is_whitespace()).collect();
                compact.contains(&marker)
            })
        {
            violations.push(format!("{rel} imports a profile reader in bare or glob form; use crate::common::profile_access"));
        }
    }

    for (idx, line) in lines.iter().enumerate() {
        // Count MATCHES, not lines: two calls on one line are two
        // occurrences, and a line-granular count would let the second hide
        // behind the first's exemption.
        let matches: usize = LOADER_NEEDLES.iter().map(|n| line.matches(n).count()).sum();
        if matches == 0 {
            continue;
        }
        *total_occurrences += matches;

        let exempt = ALLOW_SET.iter().position(|a| {
            if !rel.ends_with(a.file) {
                return false;
            }
            let start = idx.saturating_sub(a.window);
            let end = (idx + a.window).min(original_lines.len().saturating_sub(1));
            a.anchor
                .split('|')
                .any(|anchor| original_lines[start..=end].join("\n").contains(anchor))
        });
        if let Some(entry) = exempt {
            exempt_counts[entry] += matches;
            continue;
        }
        violations.push(format!(
            "{rel}:{}, a production profile load bypasses the reconciliation choke \
                 point; route it through `crate::common::profile_access` \
                 (`load_profile_reconciled`, \
                 `load_profile_or_synthesize_testnet`, `reconcile_loaded_profile`, or \
                 `injected_profile_load` for a dependency-injection seam whose CALLER \
                 reconciles). Adding an allow-set entry instead bypasses reconciliation for this \
                 command and requires the invariant that makes it safe.",
            idx + 1
        ));
    }
}

#[test]
fn loader_and_ownership_reader_outside_accessor_are_rejected() {
    for call in [
        "profile_loader::load(name, None)",
        "ownership::read_ownership_document(name, dir)",
    ] {
        let source = format!("fn command() {{ {call}; }}");
        let mut count = 0;
        let mut exemptions = vec![0; ALLOW_SET.len()];
        let mut violations = Vec::new();
        scan_source(
            &source,
            "command.rs",
            &mut count,
            &mut exemptions,
            &mut violations,
        );
        assert_eq!(violations.len(), 1, "{call}");
        assert_eq!(count, 1);
    }
}

#[test]
fn bare_and_glob_ownership_imports_cannot_bypass_the_accessor() {
    for import in [
        "use stellar_agent_core::profile::ownership::read_ownership_document;",
        "use\nstellar_agent_core::profile::ownership::read_ownership_document;",
        "use\tstellar_agent_core::profile::loader::load;",
        "use stellar_agent_core::profile::{ownership::read_ownership_document, Profile};",
        "use\tstellar_agent_core::profile::{ownership::read_ownership_document, self as reuse};",
        "use stellar_agent_core::profile::ownership::{read_ownership_document, ProfileInventory};",
        "use stellar_agent_core::profile::{ownership::*, schema::*};",
        "use stellar_agent_core::profile::ownership::{ProfileInventory, read_ownership_document as read};",
        "use stellar_agent_core::profile::ownership :: {\n *\n };",
    ] {
        let mut count = 0;
        let mut exemptions = vec![0; ALLOW_SET.len()];
        let mut violations = Vec::new();
        scan_source(
            import,
            "command.rs",
            &mut count,
            &mut exemptions,
            &mut violations,
        );
        assert_eq!(violations.len(), 1, "{import}");
    }
}
