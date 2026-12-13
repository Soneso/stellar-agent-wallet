//! Source-scan discipline for the non-strict Friendbot library entries.
//!
//! Every `.rs` file under `crates/stellar-agent-cli/src` and
//! `crates/stellar-agent-mcp/src` is parsed with `syn` and read whole. An
//! item whose own attributes carry `#[cfg(test)]` or `#[cfg(all(test, ...))]`
//! is skipped, and so is a file whose inner attributes carry one of them.
//! Every other item counts as production, whatever other `cfg` it carries.
//!
//! A reference is a path segment, a `use` tree segment or leaf, or an
//! identifier inside a macro's tokens. Comments, doc text and string literals
//! are never references.
//!
//! - `fund_with_friendbot_unchecked_development` is referenced only in
//!   `stellar-agent-cli/src/commands/friendbot.rs`.
//! - `fund_with_friendbot_allowing_loopback` is referenced only in
//!   `stellar-agent-cli/src/commands/accounts/create.rs`.
//!
//! A `use ... as` rename of either entry anywhere in the scanned files fails
//! the scan with a message that names the file, the line and the words
//! "renamed Friendbot entry". An expected file uses its entry only where,
//! after removing any parentheses, a call expression's callee, or an argument
//! of a call or method call, is a path whose last segment is the entry's own
//! name. The scan matches names and does not resolve paths.
//!
//! A test-only file declared by a `#[cfg(test)] mod` item in another file
//! counts as production, so a reference there fails the scan.

#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "test-only source scan asserts invariants via panic"
)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use syn::buffer::{Cursor, TokenBuffer};
use syn::punctuated::Punctuated;
use syn::visit::Visit;
use syn::{Attribute, ImplItem, Item, Meta, Token, TraitItem};

const UNCHECKED_ENTRY: &str = "fund_with_friendbot_unchecked_development";
const LOOPBACK_ENTRY: &str = "fund_with_friendbot_allowing_loopback";
const ENTRIES: [&str; 2] = [UNCHECKED_ENTRY, LOOPBACK_ENTRY];

/// Each entry with the only file allowed to reference and use it, relative to
/// the `crates` directory.
const EXPECTED: [(&str, &str); 2] = [
    (
        UNCHECKED_ENTRY,
        "stellar-agent-cli/src/commands/friendbot.rs",
    ),
    (
        LOOPBACK_ENTRY,
        "stellar-agent-cli/src/commands/accounts/create.rs",
    ),
];

/// Where a reference to an entry appears.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefKind {
    /// A path segment outside any `use` declaration.
    Path,
    /// A `use` tree segment or leaf.
    Use,
    /// An identifier inside a macro's tokens.
    Macro,
}

#[derive(Debug, PartialEq, Eq)]
struct EntryRef {
    entry: &'static str,
    kind: RefKind,
}

/// True when `attrs` hold `#[cfg(test)]` or `#[cfg(all(test, ...))]`.
fn is_test_only(attrs: &[Attribute]) -> bool {
    let is_test = |meta: &Meta| matches!(meta, Meta::Path(path) if path.is_ident("test"));
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr.parse_args::<Meta>().is_ok_and(|meta| match &meta {
                Meta::List(list) if list.path.is_ident("all") => list
                    .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    .is_ok_and(|nested| nested.iter().any(is_test)),
                other => is_test(other),
            })
    })
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

fn impl_item_attrs(item: &ImplItem) -> &[Attribute] {
    match item {
        ImplItem::Const(i) => &i.attrs,
        ImplItem::Fn(i) => &i.attrs,
        ImplItem::Type(i) => &i.attrs,
        ImplItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn trait_item_attrs(item: &TraitItem) -> &[Attribute] {
    match item {
        TraitItem::Const(i) => &i.attrs,
        TraitItem::Fn(i) => &i.attrs,
        TraitItem::Type(i) => &i.attrs,
        TraitItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn matching_entry(ident: &syn::Ident) -> Option<&'static str> {
    ENTRIES.into_iter().find(|entry| ident == entry)
}

#[derive(Default)]
struct EntryRefCollector {
    refs: Vec<EntryRef>,
    /// Every `use ... as` rename of an entry, as `(entry, alias)`.
    renames: Vec<(&'static str, String)>,
    /// The entries used as a callee or a call or method-call argument.
    used: BTreeSet<&'static str>,
}

impl EntryRefCollector {
    fn record(&mut self, ident: &syn::Ident, kind: RefKind) {
        if let Some(entry) = matching_entry(ident) {
            self.refs.push(EntryRef { entry, kind });
        }
    }

    /// Records a use when `expr`, without its parentheses, is a path whose
    /// last segment is an entry's own name.
    fn record_call_position(&mut self, mut expr: &syn::Expr) {
        while let syn::Expr::Paren(paren) = expr {
            expr = &paren.expr;
        }
        if let syn::Expr::Path(expr_path) = expr
            && let Some(entry) = expr_path
                .path
                .segments
                .last()
                .and_then(|last| matching_entry(&last.ident))
        {
            self.used.insert(entry);
        }
    }

    /// Records identifiers in a token stream, descending into groups.
    /// Literals, and with them the `#[doc = "..."]` form of doc comments,
    /// never match.
    fn record_tokens(&mut self, mut cursor: Cursor<'_>) {
        while !cursor.eof() {
            if let Some((ident, next)) = cursor.ident() {
                self.record(&ident, RefKind::Macro);
                cursor = next;
            } else if let Some((inside, _, _, next)) = cursor.any_group() {
                self.record_tokens(inside);
                cursor = next;
            } else if let Some((_, next)) = cursor.token_tree() {
                cursor = next;
            } else {
                break;
            }
        }
    }
}

impl<'ast> Visit<'ast> for EntryRefCollector {
    fn visit_item(&mut self, item: &'ast Item) {
        if !is_test_only(item_attrs(item)) {
            syn::visit::visit_item(self, item);
        }
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        if !is_test_only(impl_item_attrs(item)) {
            syn::visit::visit_impl_item(self, item);
        }
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        if !is_test_only(trait_item_attrs(item)) {
            syn::visit::visit_trait_item(self, item);
        }
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        for segment in &path.segments {
            self.record(&segment.ident, RefKind::Path);
        }
        syn::visit::visit_path(self, path);
    }

    fn visit_use_path(&mut self, path: &'ast syn::UsePath) {
        self.record(&path.ident, RefKind::Use);
        syn::visit::visit_use_path(self, path);
    }

    fn visit_use_name(&mut self, name: &'ast syn::UseName) {
        self.record(&name.ident, RefKind::Use);
    }

    fn visit_use_rename(&mut self, rename: &'ast syn::UseRename) {
        self.record(&rename.ident, RefKind::Use);
        if let Some(entry) = matching_entry(&rename.ident) {
            self.renames.push((entry, rename.rename.to_string()));
        }
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        self.record_call_position(&call.func);
        for arg in &call.args {
            self.record_call_position(arg);
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        for arg in &call.args {
            self.record_call_position(arg);
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let buffer = TokenBuffer::new2(mac.tokens.clone());
        self.record_tokens(buffer.begin());
        syn::visit::visit_macro(self, mac);
    }
}

/// The production references to the entries in one source file.
struct EntryScan {
    /// Every reference, in source order.
    refs: Vec<EntryRef>,
    /// Every `use ... as` rename of an entry, as `(entry, line)`; `None` when
    /// the source text does not show the rename as `<entry> as <alias>`.
    renames: Vec<(&'static str, Option<usize>)>,
    /// The entries used as a callee or a call or method-call argument.
    used: BTreeSet<&'static str>,
}

/// The 1-based line of the first `<entry> as <alias>` in `source`. The
/// line comes from the text because `syn` spans carry no line in this build
/// (proc-macro2 `span-locations` is off).
fn rename_line(source: &str, entry: &str, alias: &str) -> Option<usize> {
    let is_ident_char = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    source.match_indices(entry).find_map(|(at, _)| {
        let starts_ident = source[..at]
            .chars()
            .next_back()
            .is_none_or(|ch| !is_ident_char(ch));
        let after_as = source[at + entry.len()..].trim_start().strip_prefix("as")?;
        if !after_as.starts_with(char::is_whitespace) {
            return None;
        }
        let after_alias = after_as.trim_start().strip_prefix(alias)?;
        let ends_ident = after_alias
            .chars()
            .next()
            .is_none_or(|ch| !is_ident_char(ch));
        (starts_ident && ends_ident).then(|| source[..at].matches('\n').count() + 1)
    })
}

fn scan_entries(source: &str) -> syn::Result<EntryScan> {
    let file = syn::parse_file(source)?;
    let mut collector = EntryRefCollector::default();
    if !is_test_only(&file.attrs) {
        collector.visit_file(&file);
    }
    let renames = collector
        .renames
        .iter()
        .map(|(entry, alias)| (*entry, rename_line(source, entry, alias)))
        .collect();
    Ok(EntryScan {
        refs: collector.refs,
        renames,
        used: collector.used,
    })
}

/// Every production reference to an entry in `source`, in source order.
fn entry_refs(source: &str) -> syn::Result<Vec<EntryRef>> {
    scan_entries(source).map(|scan| scan.refs)
}

/// The scan's violations over `(path relative to crates, source)` pairs.
fn scan_violations(sources: &[(String, String)]) -> Vec<String> {
    let mut violations = Vec::new();
    let mut referenced: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut used: BTreeSet<(&str, &str)> = BTreeSet::new();
    for (rel, source) in sources {
        let scan = match scan_entries(source) {
            Ok(scan) => scan,
            Err(err) => {
                violations.push(format!("{rel}: cannot parse: {err}"));
                continue;
            }
        };
        for (entry, line) in scan.renames {
            let line = line.map_or_else(|| "?".to_owned(), |line| line.to_string());
            violations.push(format!(
                "{rel}:{line}: renamed Friendbot entry `{entry}`; call it by its own name"
            ));
        }
        for found in scan.refs {
            referenced.insert((found.entry, rel.as_str()));
        }
        for entry in scan.used {
            used.insert((entry, rel.as_str()));
        }
    }

    for (entry, expected) in EXPECTED {
        let files: Vec<&str> = referenced
            .iter()
            .filter(|(found, _)| *found == entry)
            .map(|(_, file)| *file)
            .collect();
        if files != [expected] {
            violations.push(format!(
                "{entry} must be referenced only in {expected}; referenced in {files:?}"
            ));
        }
        if !used.contains(&(entry, expected)) {
            violations.push(format!(
                "{expected} must call {entry}, or pass it to a call, by its own name"
            ));
        }
    }
    violations
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("read directory {}: {err}", dir.display()));
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn relative_from_crates(path: &Path, crates_dir: &Path) -> String {
    path.strip_prefix(crates_dir)
        .expect("path under crates directory")
        .to_string_lossy()
        .replace('\\', "/")
}

#[test]
fn non_strict_friendbot_entries_stay_confined_to_their_single_call_sites() {
    let cli_manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let crates_dir = cli_manifest.parent().expect("crates parent directory");

    let mut files = Vec::new();
    for src in [
        cli_manifest.join("src"),
        crates_dir.join("stellar-agent-mcp").join("src"),
    ] {
        let before = files.len();
        collect_rs_files(&src, &mut files);
        assert!(
            files.len() > before,
            "expected Rust sources under {}",
            src.display()
        );
    }
    files.sort();

    let sources: Vec<(String, String)> = files
        .iter()
        .map(|path| {
            let source = std::fs::read_to_string(path)
                .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
            (relative_from_crates(path, crates_dir), source)
        })
        .collect();
    let violations = scan_violations(&sources);
    assert!(violations.is_empty(), "{}", violations.join("\n"));
}

// ── Scanner cases ────────────────────────────────────────────────────────────

const FRIENDBOT_RS: &str = "stellar-agent-cli/src/commands/friendbot.rs";
const CREATE_RS: &str = "stellar-agent-cli/src/commands/accounts/create.rs";
/// The development entry called by its own name.
const FRIENDBOT_CALLS: &str = "fn run() { fund_with_friendbot_unchecked_development(a); }\n";
/// The loopback entry passed by its own name to a call.
const CREATE_PASSES: &str = "fn run() { run_with(c, fund_with_friendbot_allowing_loopback); }\n";

/// The violations of a tree holding the two expected files and `extra`.
fn violations_of(friendbot_rs: &str, create_rs: &str, extra: &[(&str, &str)]) -> Vec<String> {
    let mut sources = vec![
        (FRIENDBOT_RS.to_owned(), friendbot_rs.to_owned()),
        (CREATE_RS.to_owned(), create_rs.to_owned()),
    ];
    sources.extend(
        extra
            .iter()
            .map(|(rel, source)| ((*rel).to_owned(), (*source).to_owned())),
    );
    scan_violations(&sources)
}

fn must_call(file: &str, entry: &str) -> String {
    format!("{file} must call {entry}, or pass it to a call, by its own name")
}

#[test]
fn calls_and_callbacks_by_own_name_pass_the_scan() {
    assert_eq!(
        violations_of(FRIENDBOT_CALLS, CREATE_PASSES, &[]),
        Vec::<String>::new()
    );
}

#[test]
fn a_renamed_import_of_either_entry_is_refused() {
    let violations = violations_of(
        "use stellar_agent_network::fund_with_friendbot_unchecked_development as fund;\n\
         fn run() { fund_with_friendbot_unchecked_development(a); }\n",
        "fn run() { run_with(c, fund_with_friendbot_allowing_loopback); }\n\
         use stellar_agent_network::friendbot::{\n\
         \x20   fund_with_friendbot_allowing_loopback as loopback,\n\
         };\n",
        &[],
    );
    assert_eq!(
        violations,
        vec![
            format!(
                "{FRIENDBOT_RS}:1: renamed Friendbot entry `{UNCHECKED_ENTRY}`; \
                 call it by its own name"
            ),
            format!(
                "{CREATE_RS}:3: renamed Friendbot entry `{LOOPBACK_ENTRY}`; \
                 call it by its own name"
            ),
        ]
    );
}

#[test]
fn a_rename_the_text_does_not_show_reports_an_unknown_line() {
    let violations = violations_of(
        "use x::fund_with_friendbot_unchecked_development /* note */ as fund;\n\
         fn run() { fund_with_friendbot_unchecked_development(a); }\n",
        CREATE_PASSES,
        &[],
    );
    assert_eq!(
        violations,
        vec![format!(
            "{FRIENDBOT_RS}:?: renamed Friendbot entry `{UNCHECKED_ENTRY}`; \
             call it by its own name"
        )]
    );
}

#[test]
fn rename_line_skips_text_that_is_not_the_rename() {
    let source = "// my_fund_with_friendbot_unchecked_development as fund\n\
                  // fund_with_friendbot_unchecked_development as fundx\n\
                  // fund_with_friendbot_unchecked_development asfund\n\
                  // fund_with_friendbot_unchecked_development is fund\n\
                  use x::fund_with_friendbot_unchecked_development as fund;\n";
    assert_eq!(rename_line(source, UNCHECKED_ENTRY, "fund"), Some(5));
}

#[test]
fn a_renamed_value_kept_beside_an_unrelated_call_fails_the_scan() {
    let violations = violations_of(
        "use stellar_agent_network::fund_with_friendbot_unchecked_development as fund;\n\
         fn run() {\n\
         \x20   let _retained = fund;\n\
         \x20   replacement::fund(a);\n\
         }\n",
        CREATE_PASSES,
        &[],
    );
    assert_eq!(
        violations,
        vec![
            format!(
                "{FRIENDBOT_RS}:1: renamed Friendbot entry `{UNCHECKED_ENTRY}`; \
                 call it by its own name"
            ),
            must_call(FRIENDBOT_RS, UNCHECKED_ENTRY),
        ]
    );
}

#[test]
fn a_parenthesized_callee_or_callback_is_a_real_call() {
    let callee = "fn run() { ((fund_with_friendbot_unchecked_development))(a); }\n";
    assert_eq!(
        violations_of(callee, CREATE_PASSES, &[]),
        Vec::<String>::new(),
        "parenthesized callee"
    );

    let call_argument = "fn run() {\n\
                         \x20   run_with(c, (stellar_agent_network::friendbot::fund_with_friendbot_allowing_loopback));\n\
                         }\n";
    assert_eq!(
        violations_of(FRIENDBOT_CALLS, call_argument, &[]),
        Vec::<String>::new(),
        "parenthesized call argument"
    );

    let method_argument =
        "fn run() { server.friendbot_with(args, (fund_with_friendbot_allowing_loopback)); }\n";
    assert_eq!(
        violations_of(FRIENDBOT_CALLS, method_argument, &[]),
        Vec::<String>::new(),
        "parenthesized method-call argument"
    );
}

#[test]
fn a_bare_path_or_a_bound_value_without_a_call_is_not_a_real_call() {
    let violations = violations_of(
        "fn run() {\n\
         \x20   let f = fund_with_friendbot_unchecked_development;\n\
         \x20   fund_with_friendbot_unchecked_development::helper(f);\n\
         }\n",
        "fn pick() -> Funding {\n\
         \x20   stellar_agent_network::friendbot::fund_with_friendbot_allowing_loopback\n\
         }\n",
        &[],
    );
    assert_eq!(
        violations,
        vec![
            must_call(FRIENDBOT_RS, UNCHECKED_ENTRY),
            must_call(CREATE_RS, LOOPBACK_ENTRY),
        ]
    );
}

#[test]
fn a_reference_outside_the_expected_file_fails_the_scan() {
    let mcp = "stellar-agent-mcp/src/tools/friendbot.rs";
    let violations = violations_of(
        FRIENDBOT_CALLS,
        CREATE_PASSES,
        &[(
            mcp,
            "fn run() { helper(fund_with_friendbot_unchecked_development); }\n",
        )],
    );
    assert_eq!(
        violations,
        vec![format!(
            "{UNCHECKED_ENTRY} must be referenced only in {FRIENDBOT_RS}; \
             referenced in [\"{FRIENDBOT_RS}\", \"{mcp}\"]"
        )]
    );
}

#[test]
fn an_unparsable_file_fails_the_scan_with_its_path() {
    let broken = "stellar-agent-cli/src/broken.rs";
    let violations = violations_of(FRIENDBOT_CALLS, CREATE_PASSES, &[(broken, "fn (")]);
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(
        violations[0].starts_with(&format!("{broken}: cannot parse: ")),
        "{violations:?}"
    );
}

#[test]
fn an_early_test_only_item_does_not_hide_a_later_call() {
    let refs = entry_refs(
        "#[cfg(test)]\n\
         mod fixtures;\n\
         \n\
         fn run() {\n\
         \x20   stellar_agent_network::fund_with_friendbot_unchecked_development();\n\
         }\n",
    )
    .expect("source parses");
    assert_eq!(
        refs,
        vec![EntryRef {
            entry: UNCHECKED_ENTRY,
            kind: RefKind::Path
        }]
    );
}

#[test]
fn doc_comment_and_string_text_naming_an_entry_is_not_a_reference() {
    let refs = entry_refs(
        "//! Mentions fund_with_friendbot_allowing_loopback.\n\
         \n\
         /// Calls [`fund_with_friendbot_allowing_loopback`].\n\
         // fund_with_friendbot_allowing_loopback\n\
         fn run() {\n\
         \x20   tracing::warn!(\"fund_with_friendbot_allowing_loopback\");\n\
         }\n",
    )
    .expect("source parses");
    assert_eq!(refs, Vec::new());
}

#[test]
fn only_test_cfg_items_are_skipped_and_macro_tokens_count() {
    let refs = entry_refs(
        "#[cfg(all(test, feature = \"x\"))]\n\
         fn skipped_all() { fund_with_friendbot_allowing_loopback(); }\n\
         #[cfg(test)]\n\
         mod tests { fn skipped() { fund_with_friendbot_allowing_loopback(); } }\n\
         #[cfg(any(test, feature = \"test-loopback\"))]\n\
         fn counted() { fund_with_friendbot_allowing_loopback(); }\n\
         fn counted_macro() { probe!(fund_with_friendbot_allowing_loopback); }\n",
    )
    .expect("source parses");
    assert_eq!(
        refs,
        vec![
            EntryRef {
                entry: LOOPBACK_ENTRY,
                kind: RefKind::Path
            },
            EntryRef {
                entry: LOOPBACK_ENTRY,
                kind: RefKind::Macro
            },
        ]
    );
}
