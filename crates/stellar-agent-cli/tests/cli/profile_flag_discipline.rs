//! Source-scan regression test: nothing substitutes the literal `"default"`
//! for a profile selector, in either of the two shapes that can (issue #113).
//!
//! Every command that falls back to a default profile resolves it in one order:
//! `--profile`, then `STELLAR_AGENT_PROFILE`, then `"default"`. Commands that
//! require the flag, and `audit verify`, do not read the variable. Two
//! constructs defeat the order, and neither is caught by the compiler:
//!
//! 1. **A clap `default_value` on the profile flag.** Clap substitutes the
//!    literal before the command runs, so `resolve_profile_name` can never see
//!    that no name was supplied and the environment variable is unreachable.
//!    `Option<String>` with a `default_value` compiles.
//! 2. **A handler-side `.unwrap_or("default")`.** The flag is a clean
//!    `Option<String>`, and the call site discards the `None` that the
//!    environment variable would have filled. This shape is invisible to a
//!    `default_value` scan.
//!
//! `Option<String>` plus `resolve_profile_name(args.profile.as_deref())` is the
//! only shape that honours the documented order. This test enforces both rules.
//!
//! # The rule keys on the FIELD, never on the literal
//!
//! `default_value = "default"` is legitimate on flags that are not profile
//! selectors — `smart_account/rules.rs`'s `--context` selector is exactly that
//! and must keep its default. Scanning for the literal would either break that
//! flag or force an exemption that hides a real profile-field regression.
//!
//! A field counts as a profile selector when it is NAMED `profile` **or** its
//! clap attributes declare `long = "profile"`. The second half closes the
//! rename evasion: `#[arg(long = "profile", default_value = "default")] pub
//! profile_override: String` is the same defect on the same flag.
//!
//! # Scope
//!
//! Every `.rs` file under this crate's `src/`, production code only:
//! `#[cfg(test)]`-gated modules are stripped attribute-awarely (a fixture
//! struct in a test module may carry whatever clap attributes it needs).
//!
//! Known blind spots of the line-based scan, none of which occurs in this tree
//! (rustfmt splits attributes onto their own lines):
//!
//! - An attribute and its field on ONE line (`#[arg(long)] pub profile: String,`)
//!   is read as an attribute line and the field is not admitted.
//! - A field declared through a macro expansion is not source-visible.
//!
//! Both `#[arg(...)]` and the older `#[clap(...)]` spelling are admitted.

#![allow(clippy::expect_used, clippy::panic, reason = "test-only")]

use crate::source_scan::{
    clean_source, collect_rs_files, is_ident_boundary, relative_path, strip_test_modules,
};

/// A clap field named `profile` that is permitted to carry a `default_value`,
/// with the reason and the work that removes it.
///
/// `file` is a path suffix relative to this crate's `src/`.
struct AllowEntry {
    file: &'static str,
    justification: &'static str,
}

/// The exhaustive allow-set.
///
/// EMPTY, and asserted empty below. Every CLI verb resolves its profile
/// through `resolve_profile_name`, and the synthesis-backed verbs (`pay`,
/// `claim`, `accounts create`) refuse a named-but-missing profile rather than
/// substituting the permissive zero-config fallback, so no clap profile
/// selector has a reason to carry a `default_value`.
///
/// An entry added here re-creates the defect for that command: clap
/// substitutes the literal before the command runs, `resolve_profile_name`
/// never observes an absent name, and `STELLAR_AGENT_PROFILE` becomes
/// unreadable. Adding one therefore requires justifying — in the entry itself
/// — why that command must ignore the documented resolution order.
const ALLOW_SET: &[AllowEntry] = &[];

/// Exact number of clap profile selectors in production code.
///
/// Pinned exactly, not as a floor: a scanner bug that dropped a whole
/// visibility class (say every `pub(crate)` field) would still clear a loose
/// floor and report a clean tree. Adding or removing a profile-selecting
/// subcommand is expected to move this number — update it in the same commit.
const PROFILE_FIELDS: usize = 94;

/// Call-site shapes that substitute the literal `"default"` for an absent
/// profile name, discarding the environment variable the flag left `None` for.
const MANUAL_DEFAULT_NEEDLES: &[&str] = &[
    r#"unwrap_or("default")"#,
    r#"unwrap_or_else(|| "default""#,
    r#"unwrap_or_default_profile"#,
];

/// Lines before a manual-default occurrence that are searched for the `profile`
/// context. Covers the rustfmt-split builder chain
/// (`args\n.profile\n.as_deref()\n.unwrap_or("default")`).
const MANUAL_DEFAULT_WINDOW: usize = 4;

#[test]
fn no_clap_profile_field_carries_a_default_value() {
    // The allow-set is empty and stays empty. A non-empty set means some
    // command was exempted from the documented resolution order; the
    // exemption has to be argued in the PR that adds it, not absorbed here.
    assert!(
        ALLOW_SET.is_empty(),
        "the profile-flag allow-set must stay empty: {:?}",
        ALLOW_SET.iter().map(|a| a.file).collect::<Vec<_>>()
    );
    for allow in ALLOW_SET {
        assert!(
            !allow.justification.trim().is_empty(),
            "allow-set entry for {} must document its justification",
            allow.file
        );
    }

    let src_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut rs_files = Vec::new();
    collect_rs_files(&src_root, &mut rs_files);
    assert!(
        rs_files.len() > 50,
        "expected to scan this crate's whole src/ tree; found only {} files",
        rs_files.len()
    );

    let mut seen: Vec<String> = Vec::new();
    let mut defaulted: Vec<(String, usize)> = Vec::new();
    let mut manual_defaults: Vec<String> = Vec::new();

    for path in &rs_files {
        let source = std::fs::read_to_string(path).expect("read source");
        let raw_lines: Vec<&str> = source.lines().collect();
        // `clean_source` and `strip_test_modules` both preserve line numbering,
        // so a field's attribute span indexes the raw lines too. The raw text is
        // needed for `long = "profile"`, whose literal the cleaning pass blanks.
        let production = strip_test_modules(&clean_source(&source));
        let rel = relative_path(path, &src_root);

        for field in clap_fields(&production, &raw_lines, is_profile_selector) {
            seen.push(format!("{rel}:{}", field.line));
            if field.attrs.contains("default_value") {
                defaulted.push((rel.clone(), field.line));
            }
        }

        // The call-site shape: an `Option<String>` flag whose `None` — the very
        // signal the environment variable fills — is thrown away at the use site.
        //
        // The needle carries a string LITERAL, which the cleaning pass blanks,
        // so the raw line supplies the match. The cleaned line still gates it:
        // the `unwrap_or` identifier survives cleaning, while a doc comment
        // quoting the same call does not, so prose cannot raise a violation.
        let production_lines: Vec<&str> = production.lines().collect();
        for (idx, cleaned_line) in production_lines.iter().enumerate() {
            if !cleaned_line.contains("unwrap_or") {
                continue;
            }
            let raw = raw_lines.get(idx).copied().unwrap_or_default();
            if !MANUAL_DEFAULT_NEEDLES.iter().any(|n| raw.contains(n)) {
                continue;
            }
            let start = idx.saturating_sub(MANUAL_DEFAULT_WINDOW);
            let window = production_lines[start..=idx].join(" ");
            if window.contains("profile") {
                manual_defaults.push(format!(
                    "{rel}:{} — a profile name falls back to the literal \"default\" at the \
                     call site, so STELLAR_AGENT_PROFILE is discarded even though the flag \
                     is optional; resolve with `resolve_profile_name(args.profile.as_deref())`",
                    idx + 1
                ));
            }
        }
    }

    assert_eq!(
        seen.len(),
        PROFILE_FIELDS,
        "the scan must see every clap profile selector; a change in this number means a \
         selector was added or removed (update the constant) or the scanner stopped \
         matching a shape (fix the scanner). Seen:\n{}",
        seen.join("\n")
    );
    assert!(
        manual_defaults.is_empty(),
        "profile-flag discipline violated:\n{}",
        manual_defaults.join("\n")
    );

    // Every defaulted field must be allow-listed…
    let violations: Vec<String> = defaulted
        .iter()
        .filter(|(file, _)| !ALLOW_SET.iter().any(|a| file == a.file))
        .map(|(file, line)| {
            format!(
                "{file}:{line} — a clap profile selector (a field named `profile`, or one \
                 declaring `long = \"profile\"`) carries `default_value`, so \
                 STELLAR_AGENT_PROFILE can never be read for this command; declare it as \
                 `#[arg(long = \"profile\", value_name = \"NAME\")] pub profile: Option<String>` \
                 and resolve it with `resolve_profile_name(args.profile.as_deref())`"
            )
        })
        .collect();
    assert!(
        violations.is_empty(),
        "profile-flag discipline violated:\n{}",
        violations.join("\n")
    );

    // …and every allow-list entry must still be needed. A stale entry is a
    // standing exemption for a field that no longer exists, which would silently
    // cover a future regression in the same file.
    let stale: Vec<&str> = ALLOW_SET
        .iter()
        .filter(|a| !defaulted.iter().any(|(file, _)| file == a.file))
        .map(|a| a.file)
        .collect();
    assert!(
        stale.is_empty(),
        "allow-set entries no longer describe a defaulted `profile` field and must be \
         removed: {stale:?}"
    );
}

/// One clap-attributed field declaration admitted by a scan.
struct ClapField {
    /// 1-based line number of the field declaration.
    line: usize,
    /// The attribute block attached to it, joined (cleaned source: string
    /// interiors are blanked, so this matches identifiers such as
    /// `default_value`, never literals).
    attrs: String,
}

/// Collects every field carrying an `#[arg(...)]` / `#[clap(...)]` attribute
/// that `admit` accepts.
///
/// The clap attribute requirement is what keeps struct-literal initialisers
/// (`profile: Some("x".to_owned()),`) and function parameters out of the scan:
/// only a field declaration can be preceded by `#[arg(...)]`.
///
/// `admit` receives the trimmed field line and the attribute block taken from
/// `raw_lines`, the UNCLEANED source indexed identically. A rule that reads a
/// string literal, such as `long = "profile"`, needs the raw text because the
/// cleaning pass blanks literals.
fn clap_fields(
    production: &str,
    raw_lines: &[&str],
    admit: impl Fn(&str, &str) -> bool,
) -> Vec<ClapField> {
    let mut out = Vec::new();
    let mut attrs = String::new();
    let mut attr_start: Option<usize> = None;
    let mut attr_depth = 0i32;

    for (idx, line) in production.lines().enumerate() {
        let trimmed = line.trim();

        if attr_depth > 0 {
            attrs.push(' ');
            attrs.push_str(trimmed);
            attr_depth += bracket_delta(trimmed);
            continue;
        }

        if trimmed.starts_with("#[") {
            if attrs.is_empty() {
                attr_start = Some(idx);
            }
            attrs.push(' ');
            attrs.push_str(trimmed);
            attr_depth = bracket_delta(trimmed);
            continue;
        }

        // Blank lines, and the comments blanked to them, sit inside an
        // attribute block without ending it.
        if trimmed.is_empty() {
            continue;
        }

        let is_clap_field = attrs.contains("#[arg(") || attrs.contains("#[clap(");
        if is_clap_field {
            let raw_attrs = attr_start
                .map(|start| raw_lines[start..=idx].join(" "))
                .unwrap_or_default();
            if admit(trimmed, &raw_attrs) {
                out.push(ClapField {
                    line: idx + 1,
                    attrs: std::mem::take(&mut attrs),
                });
            }
        }
        attrs.clear();
        attr_start = None;
    }

    out
}

/// A clap profile selector: a field NAMED `profile`, or one whose attributes
/// declare `long = "profile"`.
fn is_profile_selector(field: &str, raw_attrs: &str) -> bool {
    is_field_declaration(field, "profile") || declares_profile_flag(raw_attrs)
}

/// An endpoint URL flag: a field named `rpc_url` or `secondary_rpc_url`.
fn is_endpoint_url_flag(field: &str, _raw_attrs: &str) -> bool {
    is_field_declaration(field, "rpc_url") || is_field_declaration(field, "secondary_rpc_url")
}

/// True when a clap attribute block declares the long flag `--profile`,
/// whatever the field is named.
fn declares_profile_flag(raw_attrs: &str) -> bool {
    let dense: String = raw_attrs.chars().filter(|c| !c.is_whitespace()).collect();
    dense.contains(r#"long="profile""#)
}

/// True for a struct-field declaration whose name is exactly `name`.
fn is_field_declaration(trimmed: &str, name: &str) -> bool {
    let rest = trimmed
        .strip_prefix("pub ")
        .or_else(|| {
            trimmed
                .strip_prefix("pub(")?
                .split_once(") ")
                .map(|(_, rest)| rest)
        })
        .unwrap_or(trimmed);
    let Some(after_name) = rest.strip_prefix(name).and_then(|r| r.strip_prefix(':')) else {
        return false;
    };
    // A declaration names a type and ends the field; requiring the trailing
    // comma keeps the shape unambiguous.
    trimmed.ends_with(',') && !after_name.trim().is_empty()
}

#[test]
fn field_declarations_match_under_every_visibility() {
    assert!(is_field_declaration("profile: Option<String>,", "profile"));
    assert!(is_field_declaration(
        "pub profile: Option<String>,",
        "profile"
    ));
    assert!(is_field_declaration(
        "pub(crate) profile: Option<String>,",
        "profile"
    ));
    assert!(is_field_declaration(
        "pub(super) profile: Option<String>,",
        "profile"
    ));
    assert!(is_field_declaration(
        "pub(in crate::commands) profile: Option<String>,",
        "profile"
    ));
    assert!(!is_field_declaration(
        "pub(in crate::commands) profile_name: Option<String>,",
        "profile"
    ));
    assert!(!is_field_declaration(
        "pub(in crate::commands) profile: Option<String>",
        "profile"
    ));
}

/// Net `[` minus `]` on a line, so a multi-line attribute is tracked to its end.
fn bracket_delta(line: &str) -> i32 {
    line.chars().fold(0i32, |acc, c| match c {
        '[' => acc + 1,
        ']' => acc - 1,
        _ => acc,
    })
}

#[test]
fn from_flag_is_confined_to_explicit_argument_boundaries() {
    let allowed = [
        ("commands/profile/policy_authoring.rs", "recheck_profile"),
        ("commands/profile/policy_authoring.rs", "start"),
        ("commands/profile/apply_fragment.rs", "run"),
        ("commands/profile/bind_signer.rs", "run_with_dependencies"),
        ("commands/profile/enable_protections.rs", "run_with_keyring"),
        (
            "commands/profile/rotate_nonce_key.rs",
            "run_with_dependencies",
        ),
        (
            "commands/profile/rotate_attestation_key.rs",
            "run_with_dependencies",
        ),
        ("commands/profile/rotate_audit_key.rs", "rotate"),
        (
            "commands/profile/rotate_counterparty_key.rs",
            "run_with_dependencies",
        ),
        (
            "commands/profile/rotate_policy_state_key.rs",
            "run_with_dependencies",
        ),
        (
            "commands/profile/reset_window_state.rs",
            "run_with_dependencies",
        ),
        ("commands/profile/reset_mpp_state.rs", "run"),
        ("commands/profile/halt.rs", "run_halt"),
        ("commands/profile/halt.rs", "run_resume"),
        ("commands/mpp.rs", "prune"),
        ("commands/audit/mod.rs", "load_profile"),
        ("commands/audit/bind_carriers.rs", "run"),
        ("commands/approve/credential.rs", "run_enroll"),
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&root, &mut files);
    let mut seen = std::collections::BTreeMap::new();
    let mut violations = Vec::new();
    for path in files {
        let source = std::fs::read_to_string(&path).expect("source reads");
        let production = strip_test_modules(&clean_source(&source));
        let relative = relative_path(&path, &root);
        let mut function = "";
        for (index, line) in production.lines().enumerate() {
            if let Some((_, rest)) = line.split_once("fn ") {
                function = rest.split(['(', '<', ' ']).next().expect("function name");
            }
            if let Some((_, rest)) = line.split_once("macro_rules! ") {
                function = rest.split([' ', '{']).next().expect("macro name");
            }
            let calls = line.matches("::from_flag(").count();
            if calls == 0 {
                continue;
            }
            let key = (relative.clone(), function.to_owned());
            *seen.entry(key).or_insert(0usize) += calls;
            if !allowed.contains(&(relative.as_str(), function)) {
                violations.push(format!(
                    "{relative}:{}: from_flag outside an explicit argument boundary",
                    index + 1
                ));
            }
        }
    }
    assert!(violations.is_empty(), "{}", violations.join("\n"));
    for (file, function) in allowed {
        assert_eq!(
            seen.get(&(file.to_owned(), function.to_owned())),
            Some(&1),
            "exactly one from_flag call at {file}::{function}"
        );
    }
    assert_eq!(seen.len(), allowed.len());
}

#[test]
fn every_endpoint_flag_uses_the_credential_free_parser() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&root, &mut files);
    let mut count = 0;
    for path in files {
        let source = std::fs::read_to_string(&path).expect("source");
        let raw: Vec<_> = source.lines().collect();
        let production = strip_test_modules(&clean_source(&source));
        for field in clap_fields(&production, &raw, is_endpoint_url_flag) {
            count += 1;
            let dense: String = field.attrs.chars().filter(|c| !c.is_whitespace()).collect();
            assert!(
                dense.contains("value_parser=EndpointUrlFlag"),
                "{}:{}: endpoint flag lacks EndpointUrlFlag",
                relative_path(&path, &root),
                field.line
            );
        }
    }
    assert_eq!(count, 58, "exact endpoint flag inventory");
}

fn identifier_call(line: &str, needle: &str) -> bool {
    line.match_indices(needle)
        .any(|(i, _)| is_ident_boundary(line.as_bytes(), i))
}

/// Exact call census, not a control-flow proof. Private tokens and the
/// per-resolver boundary tests prove ordering; enrollment exemptions are
/// limited to their named functions.
#[test]
fn every_seed_and_ledger_resolver_checks_enrollment() {
    use std::collections::BTreeMap;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&root, &mut files);
    let mut actual = BTreeMap::<(String, String), [usize; 5]>::new();
    for path in files {
        let relative = relative_path(&path, &root);
        let source = std::fs::read_to_string(&path).expect("source");
        let production = strip_test_modules(&clean_source(&source));
        let mut function = "";
        for line in production.lines() {
            if let Some((_, rest)) = line.split_once("fn ") {
                function = rest.split(['(', '<', ' ']).next().expect("function name");
                continue;
            }
            for (index, calls) in [
                &[
                    "resolve_software_signer_from_env(",
                    "resolve_software_signer_from_snapshot(",
                    "signer_from_ledger(",
                    "HardwareSigningKey::native(",
                    "ledger_signer(",
                ][..],
                &[
                    "software_signer_after_preflight(",
                    "hardware_signer_after_preflight(",
                    "ledger_signer_after_preflight(",
                ],
                &["runtime_signer_preflight("],
                &["runtime_env_signer_preflight("],
                &["require_enrolled_signer("],
            ]
            .iter()
            .enumerate()
            {
                for call in *calls {
                    if identifier_call(line, call) {
                        actual
                            .entry((relative.clone(), function.to_owned()))
                            .or_default()[index] += 1;
                    }
                }
            }
        }
    }
    let expected = [
        (
            "commands/profile/enroll_signer.rs",
            "check_signer_secret",
            [1, 0, 0, 0, 0],
        ),
        (
            "commands/profile/enroll_owner_key.rs",
            "run_with_dependencies",
            [1, 0, 0, 0, 0],
        ),
        (
            "common/signer_ceremony.rs",
            "resolve_software_signer_from_env",
            [1, 0, 0, 0, 0],
        ),
        (
            "common/signer_ceremony.rs",
            "software_signer_after_preflight",
            [1, 0, 0, 0, 0],
        ),
        (
            "common/signer_ceremony.rs",
            "hardware_signer_after_preflight",
            [1, 0, 0, 0, 0],
        ),
        (
            "common/signer_ceremony.rs",
            "ledger_signer_after_preflight",
            [1, 0, 0, 0, 0],
        ),
        (
            "common/signer_ceremony.rs",
            "ledger_signer",
            [1, 0, 0, 0, 0],
        ),
        ("common/signer_ceremony.rs", "open", [1, 0, 0, 0, 0]),
        (
            "common/signer_ceremony.rs",
            "resolve_deployer_keypair",
            [0, 2, 1, 1, 1],
        ),
        ("commands/pay.rs", "payment_signer", [0, 2, 1, 1, 1]),
        (
            "commands/smart_account/common.rs",
            "resolve_signer_for_role",
            [0, 2, 1, 1, 1],
        ),
        (
            "commands/smart_account/execute.rs",
            "resolve_rule_signer",
            [0, 1, 0, 1, 1],
        ),
    ]
    .into_iter()
    .map(|(file, function, counts)| ((file.to_owned(), function.to_owned()), counts))
    .collect();
    assert_eq!(
        actual, expected,
        "every resolver and enrollment exception has an exact file/function census"
    );
    let ceremony =
        std::fs::read_to_string(root.join("common/signer_ceremony.rs")).expect("ceremony source");
    for entry in [
        "pub(crate) fn runtime_env_signer_preflight(",
        "pub(crate) fn from_flags(",
    ] {
        stellar_agent_test_support::source_order::assert_calls_in_order(
            "common/signer_ceremony.rs",
            &ceremony,
            entry,
            &["check_runtime_signer_source("],
        );
    }
    let file = "commands/smart_account/execute.rs";
    let source = std::fs::read_to_string(root.join(file)).expect("execute source");
    stellar_agent_test_support::source_order::assert_calls_in_order(
        file,
        &source,
        "pub(super) async fn run(",
        &[
            "write_entry(",
            "validate_execute_inputs(",
            "open_audit_writer(",
            "resolve_rule_signer(",
            "resolve_signer_for_role(",
            "EnrolledRole::FeePayer",
        ],
    );
}

#[test]
fn eager_keyring_signers_use_the_enrollment_helper() {
    use std::collections::BTreeMap;
    let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates");
    let mut eager = BTreeMap::new();
    let mut lazy = BTreeMap::new();
    for name in ["stellar-agent-cli", "stellar-agent-mcp"] {
        let root = workspace.join(name).join("src");
        let mut files = Vec::new();
        collect_rs_files(&root, &mut files);
        for path in files {
            let source = std::fs::read_to_string(&path).expect("source");
            let production = strip_test_modules(&clean_source(&source));
            for line in production.lines() {
                let key = format!("{name}/{}", relative_path(&path, &root));
                if identifier_call(line, "signer_from_keyring(") {
                    *eager.entry(key.clone()).or_insert(0) += 1;
                }
                if identifier_call(line, "lazy_signer_from_keyring(") {
                    *lazy.entry(key).or_insert(0) += 1;
                }
            }
        }
    }
    assert_eq!(
        eager,
        BTreeMap::from([(
            "stellar-agent-cli/commands/profile/enroll_signer.rs".to_owned(),
            1
        )])
    );
    let expected_lazy: BTreeMap<String, usize> = LAZY_KEYRING_SIGNER_SITES
        .iter()
        .map(|(key, count, reason)| {
            assert!(!reason.is_empty(), "{key}: a lazy site states its reason");
            ((*key).to_owned(), *count)
        })
        .collect();
    assert_eq!(lazy, expected_lazy);
}

/// Every production site that builds a lazy keyring signer, with its count
/// and the reason it reads the seed lazily instead of through the enrollment
/// helper.
const LAZY_KEYRING_SIGNER_SITES: &[(&str, usize, &str)] = &[
    (
        "stellar-agent-cli/commands/mpp.rs",
        1,
        "the MPP charge defers the seed read to its credential signature after the \
         approval check",
    ),
    (
        "stellar-agent-cli/common/signer_ceremony.rs",
        1,
        "the mainnet keyring signer reads the seed inside signing after the authorization claim",
    ),
    (
        "stellar-agent-mcp/tools/mpp.rs",
        1,
        "the MPP charge commit defers the seed read to its credential signature after \
         the approval check",
    ),
    (
        "stellar-agent-mcp/tools/submission_record.rs",
        1,
        "the mainnet classic commit reads the seed only inside authorized signing; the \
         testnet branch keeps the enrollment helper",
    ),
    (
        "stellar-agent-mcp/tools/x402_create_payment.rs",
        2,
        "mainnet and approved testnet payments read the seed only inside signing, after \
         the preparation gates; an approved testnet payment verifies enrollment after the \
         preparation callback, and an unapproved testnet call keeps the enrollment helper",
    ),
];
