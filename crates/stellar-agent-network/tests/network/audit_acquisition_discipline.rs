//! Workspace AST scan enforcing single-owner audit-writer acquisition and
//! thin surface delegates across every crate.
//!
//! After raw-prefix normalization and with parentheses removed, a path whose
//! last segment is a tracked acquisition function appears in expressions only
//! as the callee of a call or as the method of a method call; any other
//! expression position fails the scan as an "acquisition function used as a
//! value". A plain, unrenamed `use` import of a tracked name is allowed, while
//! a `use` that renames a tracked identifier or a tracked module and a glob
//! import of a tracked module are refused.

#![allow(clippy::expect_used, clippy::panic, reason = "source-scan assertions")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use proc_macro2::{Ident, TokenStream, TokenTree};
use syn::ext::IdentExt as _;
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, File, Item, ItemFn, ItemMod, Lit, Meta, Stmt, UseTree};

/// The name of `ident` with any `r#` prefix removed, the form every
/// identifier comparison of this scan uses: `r#keyed_audit_access` names the
/// same item as `keyed_audit_access`.
fn unraw(ident: &Ident) -> String {
    ident.unraw().to_string()
}

/// Whether `path` is the single identifier `name`, compared unraw.
fn path_is(path: &syn::Path, name: &str) -> bool {
    path.get_ident().is_some_and(|ident| unraw(ident) == name)
}

/// The acquisition identifiers whose production call sites the scan pins.
const TRACKED_IDENTS: [&str; 4] = [
    "get_or_open_keyed",
    "get_or_open_unkeyed",
    "keyed_tip_facts",
    "keyed_audit_access",
];

const NETWORK_SRC: &str = "crates/stellar-agent-network/src/";
const RULE_CREATE: &str = "crates/stellar-agent-mcp/src/tools/rule_create.rs";

fn workspace_root() -> PathBuf {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    loop {
        if std::fs::read_to_string(path.join("Cargo.toml"))
            .is_ok_and(|text| text.lines().any(|line| line.trim() == "[workspace]"))
        {
            return path;
        }
        assert!(path.pop(), "workspace Cargo.toml must exist");
    }
}

fn rust_files(path: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(path).expect("source directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            rust_files(&path, files);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn to_relative(root: &Path, path: &Path) -> String {
    normalize_lexical(path)
        .strip_prefix(normalize_lexical(root))
        .expect("workspace source")
        .to_string_lossy()
        .replace('\\', "/")
}

fn test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let Meta::List(list) = &attr.meta else {
            return false;
        };
        let tokens = list.tokens.to_string();
        path_is(&list.path, "cfg") && (tokens == "test" || tokens.starts_with("all (test ,"))
    })
}

fn path_attr(attrs: &[Attribute]) -> Option<String> {
    attrs.iter().find_map(|attr| {
        let Meta::NameValue(nv) = &attr.meta else {
            return None;
        };
        if !path_is(&nv.path, "path") {
            return None;
        }
        let Expr::Lit(lit) = &nv.value else {
            return None;
        };
        let Lit::Str(value) = &lit.lit else {
            return None;
        };
        Some(value.value())
    })
}

fn is_mod_rs_file(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if matches!(file_name, "lib.rs" | "main.rs" | "mod.rs") {
        return true;
    }
    path.parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        == Some("bin")
}

fn include_macro_path(mac: &syn::Macro) -> Option<String> {
    if !path_is(&mac.path, "include") {
        return None;
    }
    let lit: syn::LitStr = mac.parse_body().ok()?;
    Some(lit.value())
}

fn collect_out_of_line_test_exclusions(
    root: &Path,
    file_path: &Path,
    items: &[Item],
    inline_mods: &mut Vec<String>,
    ancestor_test_only: bool,
    excluded_files: &mut BTreeSet<String>,
    excluded_dirs: &mut BTreeSet<String>,
) {
    let parent = file_path.parent().expect("source file parent");
    let mod_rs = is_mod_rs_file(file_path);
    let stem = file_path
        .file_stem()
        .and_then(|s| s.to_str())
        .expect("source file stem");

    for item in items {
        if let Item::Macro(item_macro) = item {
            if (ancestor_test_only || test_only(&item_macro.attrs))
                && let Some(included) = include_macro_path(&item_macro.mac)
            {
                let target = normalize_lexical(&parent.join(&included));
                if target.exists() {
                    excluded_files.insert(to_relative(root, &target));
                }
            }
            continue;
        }
        let Item::Mod(item_mod) = item else {
            continue;
        };
        let is_test = ancestor_test_only || test_only(&item_mod.attrs);
        if let Some((_, body)) = &item_mod.content {
            inline_mods.push(unraw(&item_mod.ident));
            collect_out_of_line_test_exclusions(
                root,
                file_path,
                body,
                inline_mods,
                is_test,
                excluded_files,
                excluded_dirs,
            );
            inline_mods.pop();
            continue;
        }
        if !is_test {
            continue;
        }
        if let Some(explicit) = path_attr(&item_mod.attrs) {
            let mut base = parent.to_path_buf();
            if !inline_mods.is_empty() {
                if !mod_rs {
                    base.push(stem);
                }
                for segment in inline_mods.iter() {
                    base.push(segment);
                }
            }
            let target = normalize_lexical(&base.join(&explicit));
            if target.exists() {
                let rel = to_relative(root, &target);
                excluded_files.insert(rel);
                if target.file_name().and_then(|n| n.to_str()) == Some("mod.rs")
                    && let Some(dir) = target.parent()
                {
                    excluded_dirs.insert(to_relative(root, dir));
                }
            }
            continue;
        }

        let mut base = parent.to_path_buf();
        if !mod_rs {
            base.push(stem);
        }
        for segment in inline_mods.iter() {
            base.push(segment);
        }
        let ident = unraw(&item_mod.ident);
        let sibling_rs = normalize_lexical(&base.join(format!("{ident}.rs")));
        if sibling_rs.exists() {
            excluded_files.insert(to_relative(root, &sibling_rs));
        }
        let nested_dir = normalize_lexical(&base.join(&ident));
        let nested_mod = nested_dir.join("mod.rs");
        if nested_mod.exists() {
            excluded_files.insert(to_relative(root, &nested_mod));
        }
        if nested_dir.is_dir() {
            excluded_dirs.insert(to_relative(root, &nested_dir));
        }
    }
}

fn is_excluded_file(
    relative: &str,
    excluded_files: &BTreeSet<String>,
    excluded_dirs: &BTreeSet<String>,
) -> bool {
    if excluded_files.contains(relative) {
        return true;
    }
    excluded_dirs
        .iter()
        .any(|dir| relative.starts_with(&format!("{dir}/")))
}

/// Whether `ident`, imported under `prefix`, is a module on the path of a
/// tracked call: the owner module, or the network keyring module that defines
/// `keyed_audit_access`.
fn is_tracked_module(file: &str, prefix: &[String], ident: &str) -> bool {
    if ident == "audit_acquisition" {
        return true;
    }
    ident == "keyring"
        && match prefix {
            [.., parent] if parent == "stellar_agent_network" => true,
            [only] if only == "crate" => file.starts_with(NETWORK_SRC),
            _ => false,
        }
}

/// A `use`, macro or value form that hides a tracked name from the call scan.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Violation {
    file: String,
    line: usize,
    what: String,
}

impl std::fmt::Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}: {}", self.file, self.line, self.what)
    }
}

/// Records the names a `use` imports from `audit_acquisition`, and a
/// violation for every rename of a tracked identifier or module and every glob
/// import of a tracked module.
fn scan_use_tree(
    file: &str,
    tree: &UseTree,
    prefix: &mut Vec<String>,
    imports: &mut BTreeSet<String>,
    violations: &mut Vec<Violation>,
) {
    match tree {
        UseTree::Path(path) => {
            prefix.push(unraw(&path.ident));
            scan_use_tree(file, &path.tree, prefix, imports, violations);
            prefix.pop();
        }
        UseTree::Name(name) => {
            if prefix.last().is_some_and(|seg| seg == "audit_acquisition") {
                imports.insert(unraw(&name.ident));
            }
        }
        UseTree::Rename(rename) => {
            let ident = unraw(&rename.ident);
            let tracked = if ident == "self" {
                prefix
                    .split_last()
                    .is_some_and(|(module, parent)| is_tracked_module(file, parent, module))
            } else {
                TRACKED_IDENTS.contains(&ident.as_str()) || is_tracked_module(file, prefix, &ident)
            };
            if tracked {
                violations.push(Violation {
                    file: file.to_owned(),
                    line: rename.span().start().line,
                    what: format!("`use` renames `{ident}` to `{}`", rename.rename),
                });
            }
        }
        UseTree::Glob(glob) => {
            if prefix
                .split_last()
                .is_some_and(|(module, parent)| is_tracked_module(file, parent, module))
            {
                violations.push(Violation {
                    file: file.to_owned(),
                    line: glob.span().start().line,
                    what: format!("glob import of `{}`", prefix.join("::")),
                });
            }
        }
        UseTree::Group(group) => {
            for item in &group.items {
                scan_use_tree(file, item, prefix, imports, violations);
            }
        }
    }
}

/// Pushes every tracked identifier inside `tokens`, nested groups included and
/// raw spellings compared unraw, with its line.
fn tracked_idents_in_tokens(tokens: TokenStream, out: &mut Vec<(String, usize)>) {
    for tree in tokens {
        match tree {
            TokenTree::Ident(ident) => {
                let name = unraw(&ident);
                if TRACKED_IDENTS.contains(&name.as_str()) {
                    out.push((name, ident.span().start().line));
                }
            }
            TokenTree::Group(group) => tracked_idents_in_tokens(group.stream(), out),
            TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CallSite {
    file: String,
    enclosing_fn: String,
    line: usize,
    path: Vec<String>,
}

struct ProductionCallVisitor {
    file: String,
    enclosing_fn: Option<String>,
    imported_from_audit_acquisition: BTreeSet<String>,
    calls: Vec<CallSite>,
    violations: Vec<Violation>,
}

impl ProductionCallVisitor {
    /// Scans the production items of one parsed file.
    fn scan(file: &str, syntax: &File) -> Self {
        let mut visitor = Self {
            file: file.to_owned(),
            enclosing_fn: None,
            imported_from_audit_acquisition: BTreeSet::new(),
            calls: Vec::new(),
            violations: Vec::new(),
        };
        visitor.visit_file(syntax);
        visitor
    }
}

fn expr_attrs(expr: &Expr) -> &[Attribute] {
    match expr {
        Expr::Array(e) => &e.attrs,
        Expr::Assign(e) => &e.attrs,
        Expr::Async(e) => &e.attrs,
        Expr::Await(e) => &e.attrs,
        Expr::Binary(e) => &e.attrs,
        Expr::Block(e) => &e.attrs,
        Expr::Break(e) => &e.attrs,
        Expr::Call(e) => &e.attrs,
        Expr::Cast(e) => &e.attrs,
        Expr::Closure(e) => &e.attrs,
        Expr::Const(e) => &e.attrs,
        Expr::Continue(e) => &e.attrs,
        Expr::Field(e) => &e.attrs,
        Expr::ForLoop(e) => &e.attrs,
        Expr::Group(e) => &e.attrs,
        Expr::If(e) => &e.attrs,
        Expr::Index(e) => &e.attrs,
        Expr::Let(e) => &e.attrs,
        Expr::Lit(e) => &e.attrs,
        Expr::Loop(e) => &e.attrs,
        Expr::Macro(e) => &e.attrs,
        Expr::Match(e) => &e.attrs,
        Expr::MethodCall(e) => &e.attrs,
        Expr::Paren(e) => &e.attrs,
        Expr::Path(e) => &e.attrs,
        Expr::Range(e) => &e.attrs,
        Expr::RawAddr(e) => &e.attrs,
        Expr::Reference(e) => &e.attrs,
        Expr::Repeat(e) => &e.attrs,
        Expr::Return(e) => &e.attrs,
        Expr::Struct(e) => &e.attrs,
        Expr::Try(e) => &e.attrs,
        Expr::TryBlock(e) => &e.attrs,
        Expr::Tuple(e) => &e.attrs,
        Expr::Unary(e) => &e.attrs,
        Expr::Unsafe(e) => &e.attrs,
        Expr::While(e) => &e.attrs,
        Expr::Yield(e) => &e.attrs,
        _ => &[],
    }
}

impl<'ast> Visit<'ast> for ProductionCallVisitor {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if !test_only(&node.attrs) {
            visit::visit_item_mod(self, node);
        }
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if !test_only(&node.attrs) {
            let mut prefix = Vec::new();
            scan_use_tree(
                &self.file,
                &node.tree,
                &mut prefix,
                &mut self.imported_from_audit_acquisition,
                &mut self.violations,
            );
        }
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if !test_only(&node.attrs) {
            visit::visit_item_macro(self, node);
        }
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        if !test_only(&node.attrs) {
            visit::visit_stmt_macro(self, node);
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let mut hits = Vec::new();
        tracked_idents_in_tokens(node.tokens.clone(), &mut hits);
        for (ident, line) in hits {
            self.violations.push(Violation {
                file: self.file.clone(),
                line,
                what: format!("`{ident}` inside a macro invocation"),
            });
        }
        visit::visit_macro(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if !test_only(&node.attrs) {
            visit::visit_item_impl(self, node);
        }
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if test_only(&node.attrs) {
            return;
        }
        let prev = self.enclosing_fn.replace(unraw(&node.sig.ident));
        visit::visit_item_fn(self, node);
        self.enclosing_fn = prev;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if test_only(&node.attrs) {
            return;
        }
        let prev = self.enclosing_fn.replace(unraw(&node.sig.ident));
        visit::visit_impl_item_fn(self, node);
        self.enclosing_fn = prev;
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if test_only(&node.attrs) {
            return;
        }
        let prev = self.enclosing_fn.replace(unraw(&node.sig.ident));
        visit::visit_trait_item_fn(self, node);
        self.enclosing_fn = prev;
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        if !test_only(&node.attrs) {
            visit::visit_local(self, node);
        }
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        if !test_only(expr_attrs(node)) {
            visit::visit_expr(self, node);
        }
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        let Expr::Path(expr_path) = strip_parens(&node.func) else {
            visit::visit_expr_call(self, node);
            return;
        };
        let segments: Vec<String> = expr_path
            .path
            .segments
            .iter()
            .map(|seg| unraw(&seg.ident))
            .collect();
        self.calls.push(CallSite {
            file: self.file.clone(),
            enclosing_fn: self
                .enclosing_fn
                .clone()
                .unwrap_or_else(|| "<top-level>".to_owned()),
            line: node.span().start().line,
            path: segments,
        });
        // A callee path, like a method name, is a permitted position of a
        // tracked name, so the path itself does not enter `visit_expr_path`.
        // Expressions inside its `qself` type, its segments' generic
        // arguments, and the call arguments are still visited.
        if let Some(qself) = &expr_path.qself {
            self.visit_type(&qself.ty);
        }
        for segment in &expr_path.path.segments {
            self.visit_path_arguments(&segment.arguments);
        }
        for arg in &node.args {
            self.visit_expr(arg);
        }
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if let Some(last) = node.path.segments.last() {
            let name = unraw(&last.ident);
            if TRACKED_IDENTS.contains(&name.as_str()) {
                self.violations.push(Violation {
                    file: self.file.clone(),
                    line: node.span().start().line,
                    what: format!("`{name}`: acquisition function used as a value"),
                });
            }
        }
        visit::visit_expr_path(self, node);
    }
}

/// `expr` with every enclosing pair of parentheses removed.
fn strip_parens(mut expr: &Expr) -> &Expr {
    while let Expr::Paren(paren) = expr {
        expr = &paren.expr;
    }
    expr
}

fn path_ends_with(segments: &[String], tail: &[&str]) -> bool {
    segments.len() >= tail.len()
        && segments[segments.len() - tail.len()..]
            .iter()
            .zip(tail.iter())
            .all(|(seg, expected)| seg == expected)
}

fn is_audit_acquisition_call(
    site: &CallSite,
    imports: &BTreeMap<String, BTreeSet<String>>,
    target: &str,
) -> bool {
    if path_ends_with(&site.path, &["audit_acquisition", target]) {
        return true;
    }
    site.path.len() == 1
        && site.path[0] == target
        && imports
            .get(&site.file)
            .is_some_and(|set| set.contains(target))
}

/// Collects the `get_or_open_keyed` calls inside test-only items of one file.
struct TestOnlyKeyedOpenFinder {
    file: String,
    test_depth: usize,
    enclosing_fn: Option<String>,
    calls: Vec<CallSite>,
}

impl TestOnlyKeyedOpenFinder {
    fn find(file: &str, syntax: &File) -> Vec<CallSite> {
        let mut finder = Self {
            file: file.to_owned(),
            test_depth: 0,
            enclosing_fn: None,
            calls: Vec::new(),
        };
        finder.visit_file(syntax);
        finder.calls
    }
}

impl<'ast> Visit<'ast> for TestOnlyKeyedOpenFinder {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        let test = test_only(&node.attrs);
        self.test_depth += usize::from(test);
        visit::visit_item_mod(self, node);
        self.test_depth -= usize::from(test);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        let test = test_only(&node.attrs);
        self.test_depth += usize::from(test);
        let prev = self.enclosing_fn.replace(unraw(&node.sig.ident));
        visit::visit_item_fn(self, node);
        self.enclosing_fn = prev;
        self.test_depth -= usize::from(test);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if self.test_depth > 0
            && let Expr::Path(expr_path) = node.func.as_ref()
        {
            let path: Vec<String> = expr_path
                .path
                .segments
                .iter()
                .map(|seg| unraw(&seg.ident))
                .collect();
            if path.last().is_some_and(|seg| seg == "get_or_open_keyed") {
                self.calls.push(CallSite {
                    file: self.file.clone(),
                    enclosing_fn: self.enclosing_fn.clone().unwrap_or_default(),
                    line: node.span().start().line,
                    path,
                });
            }
        }
        visit::visit_expr_call(self, node);
    }
}

/// A tracked acquisition function in any expression position but a callee or a
/// method name fails the scan with file, line and "acquisition function used
/// as a value"; a parenthesized callee stays a recorded call, while a plain,
/// unrenamed `use` import is allowed and renames or tracked-module globs are
/// refused by the `use` scan.
#[test]
fn the_scan_refuses_an_acquisition_function_used_as_a_value() {
    const FILE: &str = "crates/stellar-agent-mpp/src/store.rs";
    let values: &[(&str, &str)] = &[
        (
            "let binding",
            "fn bypass(path: &Path) { let open = stellar_agent_core::audit_log::\
             AuditWriterRegistry::get_or_open_unkeyed; let _ = open(\"fold-bypass\", path); }",
        ),
        (
            "raw let binding",
            "fn bypass(path: &Path) { let open = AuditWriterRegistry::r#get_or_open_unkeyed; \
             let _ = open(\"fold-bypass\", path); }",
        ),
        (
            "argument of a method call",
            "fn f(names: &[(&str, &Path)]) { let _ = names.iter().map(AuditWriterRegistry::get_or_open_unkeyed); }",
        ),
        (
            "argument of a path call",
            "fn f() { wrap(AuditWriterRegistry::get_or_open_keyed); }",
        ),
        (
            "argument of a non-path callee",
            "fn f() { (factory())(keyed_audit_access); }",
        ),
        (
            "struct field",
            "fn f() -> S { S { open: AuditWriterRegistry::get_or_open_unkeyed } }",
        ),
        (
            "return value",
            "fn f() -> F { return AuditWriterRegistry::keyed_tip_facts; }",
        ),
        ("cast", "fn f() { let _ = keyed_audit_access as fn(); }"),
        (
            "reference",
            "fn f() { let _ = &AuditWriterRegistry::get_or_open_keyed; }",
        ),
        (
            "callee generic argument",
            "fn f() { probe::<{ let _ = AuditWriterRegistry::get_or_open_unkeyed; 0 }>(); }",
        ),
        (
            "callee qself type",
            "fn f() { <[(); { let _ = keyed_audit_access; 0 }] as T>::f(); }",
        ),
    ];
    let mut failures = Vec::new();
    for &(label, source) in values {
        let syntax = syn::parse_file(source).expect("parse value source");
        let violations = ProductionCallVisitor::scan(FILE, &syntax).violations;
        if !violations.iter().any(|violation| {
            violation.file == FILE
                && violation.line == 1
                && violation
                    .what
                    .contains("acquisition function used as a value")
        }) {
            failures.push(format!(
                "{label}: the scan must refuse `{source}` at {FILE}:1 as an acquisition \
                 function used as a value, got {violations:?}"
            ));
        }
    }

    for (label, source) in [
        (
            "parenthesized callee",
            "fn f(p: &Path) { let _ = (AuditWriterRegistry::get_or_open_unkeyed)(\"x\", p); }",
        ),
        (
            "doubly parenthesized callee",
            "fn f(p: &Path) { let _ = ((AuditWriterRegistry::get_or_open_unkeyed))(\"x\", p); }",
        ),
    ] {
        let syntax = syn::parse_file(source).expect("parse callee source");
        let scanned = ProductionCallVisitor::scan(FILE, &syntax);
        let calls: Vec<String> = scanned
            .calls
            .iter()
            .map(|site| format!("{}::{}", site.enclosing_fn, site.path.join("::")))
            .collect();
        if !scanned.violations.is_empty()
            || calls != ["f::AuditWriterRegistry::get_or_open_unkeyed"]
        {
            failures.push(format!(
                "{label}: `{source}` must be one recorded call and no violation, got calls \
                 {calls:?} and violations {:?}",
                scanned.violations
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Every form that hides a tracked name from the call scan is a violation, in
/// any production file; the same forms inside a test-only module are not.
#[test]
fn the_scan_refuses_names_hidden_from_the_call_scan() {
    let hidden: &[(&str, &str, &str)] = &[
        (
            "call inside a macro",
            "crates/stellar-agent-mpp/src/store.rs",
            "fn f() { tracing::debug!(ok = AuditWriterRegistry::get_or_open_keyed(a, b, c).is_ok()); }",
        ),
        (
            "call inside a nested macro group",
            "crates/stellar-agent-mpp/src/store.rs",
            "fn f() { let _ = vec![{ keyed_audit_access(p, n, b) }]; }",
        ),
        (
            "renamed tracked identifier",
            "crates/stellar-agent-mpp/src/store.rs",
            "use stellar_agent_network::keyring::keyed_audit_access as load_access;",
        ),
        (
            "renamed tracked identifier in a group",
            "crates/stellar-agent-mpp/src/store.rs",
            "use stellar_agent_network::keyring::{load_hmac_key_32, keyed_audit_access as load};",
        ),
        (
            "owner module alias",
            "crates/stellar-agent-mcp/src/tools/rules.rs",
            "use stellar_agent_network::audit_acquisition as acq;",
        ),
        (
            "owner module alias through self",
            "crates/stellar-agent-mcp/src/tools/rules.rs",
            "use stellar_agent_network::audit_acquisition::{self as acq};",
        ),
        (
            "keyring module alias",
            "crates/stellar-agent-cli/src/main.rs",
            "use stellar_agent_network::keyring as kr;",
        ),
        (
            "crate keyring module alias in the network crate",
            "crates/stellar-agent-network/src/policy_state/approvals.rs",
            "use crate::keyring as kr;",
        ),
        (
            "owner module glob",
            "crates/stellar-agent-cli/src/main.rs",
            "use stellar_agent_network::audit_acquisition::*;",
        ),
        (
            "keyring module glob",
            "crates/stellar-agent-cli/src/main.rs",
            "pub use stellar_agent_network::keyring::*;",
        ),
        (
            "raw tracked identifier inside a macro",
            "crates/stellar-agent-mpp/src/store.rs",
            "fn f(profile: &Profile) { let _ = vec![stellar_agent_core::audit_log::\
             AuditWriterRegistry::r#get_or_open_unkeyed(\"fold-bypass\", &profile.audit_log_path)]; }",
        ),
        (
            "raw tracked identifier renamed",
            "crates/stellar-agent-mpp/src/store.rs",
            "use stellar_agent_network::keyring::r#keyed_audit_access as load_access;",
        ),
        (
            "raw owner module alias",
            "crates/stellar-agent-mcp/src/tools/rules.rs",
            "use stellar_agent_network::r#audit_acquisition as acq;",
        ),
        (
            "raw owner module glob",
            "crates/stellar-agent-cli/src/main.rs",
            "use stellar_agent_network::r#audit_acquisition::*;",
        ),
    ];
    let mut failures = Vec::new();
    for &(label, file, source) in hidden {
        let syntax = syn::parse_file(source).expect("parse self-test source");
        let violations = ProductionCallVisitor::scan(file, &syntax).violations;
        if !violations
            .iter()
            .any(|violation| violation.file == file && violation.line == 1)
        {
            failures.push(format!(
                "{label}: the scan must refuse `{source}` at {file}:1, got {violations:?}"
            ));
        }
    }

    let allowed: &[(&str, &str, &str)] = &[
        (
            "plain call",
            "crates/stellar-agent-mpp/src/store.rs",
            "fn f() { let _ = keyed_audit_access(p, n, b); }",
        ),
        (
            "rename of an untracked item under the keyring module",
            "crates/stellar-agent-cli/src/main.rs",
            "use stellar_agent_network::keyring::KeyringTipAnchorStore as Anchors;",
        ),
        (
            "macro without a tracked identifier",
            "crates/stellar-agent-mpp/src/store.rs",
            "fn f() { tracing::debug!(\"keyed_audit_access\"); }",
        ),
        (
            "crate keyring alias outside the network crate",
            "crates/stellar-agent-cli/src/main.rs",
            "use crate::keyring as kr;",
        ),
        (
            "test-only module behind a raw cfg attribute",
            "crates/stellar-agent-mpp/src/store.rs",
            "#[r#cfg(test)] mod tests { use stellar_agent_network::audit_acquisition as acq; }",
        ),
        (
            "test-only item macro",
            "crates/stellar-agent-mpp/src/store.rs",
            "#[cfg(test)] probe_macro!(keyed_audit_access);",
        ),
        (
            "test-only statement macro",
            "crates/stellar-agent-mpp/src/store.rs",
            "fn f() { #[cfg(test)] tracing::debug!(ok = keyed_audit_access(a).is_ok()); }",
        ),
        (
            "hidden forms inside a test-only module",
            "crates/stellar-agent-mpp/src/store.rs",
            "#[cfg(test)] mod tests { use stellar_agent_network::audit_acquisition as acq; \
             fn f() { tracing::debug!(ok = keyed_audit_access(a, b, c).is_ok()); } }",
        ),
    ];
    for &(label, file, source) in allowed {
        let syntax = syn::parse_file(source).expect("parse self-test source");
        let violations = ProductionCallVisitor::scan(file, &syntax).violations;
        if !violations.is_empty() {
            failures.push(format!(
                "{label}: the scan must accept `{source}`, got {violations:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // A raw call path is recorded unraw, so the call sets of the workspace
    // test count it with its plain spelling.
    let syntax = syn::parse_file(
        "use stellar_agent_network::audit_acquisition::r#for_origin; \
         fn r#probe() { let _ = r#AuditWriterRegistry::r#get_or_open_keyed(a, b, c); } \
         impl S { fn r#in_impl() { AuditWriterRegistry::r#keyed_tip_facts(a); } } \
         trait T { fn r#in_trait() { r#keyed_audit_access(a); } }",
    )
    .expect("parse raw call source");
    let scanned = ProductionCallVisitor::scan("crates/stellar-agent-mpp/src/store.rs", &syntax);
    assert_eq!(
        scanned
            .calls
            .iter()
            .map(|site| format!("{}::{}", site.enclosing_fn, site.path.join("::")))
            .collect::<Vec<_>>(),
        vec![
            "probe::AuditWriterRegistry::get_or_open_keyed".to_owned(),
            "in_impl::AuditWriterRegistry::keyed_tip_facts".to_owned(),
            "in_trait::keyed_audit_access".to_owned(),
        ],
        "a raw call path and its enclosing function are recorded with unraw names"
    );
    assert!(
        scanned
            .imported_from_audit_acquisition
            .contains("for_origin"),
        "a raw name imported from the owner is recorded unraw: {:?}",
        scanned.imported_from_audit_acquisition
    );

    let test_only = syn::parse_file(
        "#[cfg(test)] mod tests { fn r#t() { r#AuditWriterRegistry::r#get_or_open_keyed(a); } }",
    )
    .expect("parse raw test-only source");
    let found = TestOnlyKeyedOpenFinder::find(RULE_CREATE, &test_only);
    assert_eq!(
        found
            .iter()
            .map(|site| format!("{}::{}", site.enclosing_fn, site.path.join("::")))
            .collect::<Vec<_>>(),
        vec!["t::AuditWriterRegistry::get_or_open_keyed".to_owned()],
        "the test-only finder records raw names unraw"
    );
}

#[test]
fn workspace_audit_acquisition_discipline_holds() {
    let root = workspace_root();
    let mut files = Vec::new();
    for entry in std::fs::read_dir(root.join("crates")).expect("workspace crates") {
        let src = entry.expect("crate entry").path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut files);
        }
    }
    files.sort();

    let mut parsed: Vec<(PathBuf, String, File)> = Vec::new();
    for path in files {
        let source = std::fs::read_to_string(&path).expect("Rust source");
        let syntax =
            syn::parse_file(&source).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let relative = to_relative(&root, &path);
        parsed.push((path, relative, syntax));
    }

    let mut excluded_files = BTreeSet::new();
    let mut excluded_dirs = BTreeSet::new();
    for (_, relative, syntax) in &parsed {
        if test_only(&syntax.attrs) {
            excluded_files.insert(relative.clone());
        }
    }
    loop {
        let before = (excluded_files.len(), excluded_dirs.len());
        for (path, relative, syntax) in &parsed {
            let ancestor_test_only = is_excluded_file(relative, &excluded_files, &excluded_dirs);
            let mut inline_mods = Vec::new();
            collect_out_of_line_test_exclusions(
                &root,
                path,
                &syntax.items,
                &mut inline_mods,
                ancestor_test_only,
                &mut excluded_files,
                &mut excluded_dirs,
            );
        }
        if (excluded_files.len(), excluded_dirs.len()) == before {
            break;
        }
    }

    let mut visited_files = BTreeSet::new();
    let mut all_calls = Vec::new();
    let mut file_imports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut violations = Vec::new();
    let mut rule_create_test_calls = Vec::new();

    for (_, relative, syntax) in &parsed {
        if relative == RULE_CREATE {
            rule_create_test_calls = TestOnlyKeyedOpenFinder::find(relative, syntax);
        }
        if is_excluded_file(relative, &excluded_files, &excluded_dirs) {
            continue;
        }
        visited_files.insert(relative.clone());
        let visitor = ProductionCallVisitor::scan(relative, syntax);
        file_imports.insert(relative.clone(), visitor.imported_from_audit_acquisition);
        all_calls.extend(visitor.calls);
        violations.extend(visitor.violations);
    }

    violations.sort();
    assert!(
        violations.is_empty(),
        "production source hides a tracked acquisition name from the call scan:\n{}",
        violations
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    );

    // Self-check: rule_create.rs was visited, its test-only keyed open is
    // found by syntax, and it stays out of the production result below.
    assert!(
        visited_files.contains(RULE_CREATE),
        "scanner must visit rule_create.rs"
    );
    assert!(
        rule_create_test_calls.iter().any(|site| {
            site.enclosing_fn
                == "commit_logs_a_consent_row_queued_after_its_pre_flight_before_the_signer_loads"
                && path_ends_with(&site.path, &["AuditWriterRegistry", "get_or_open_keyed"])
        }),
        "expected the test-only AuditWriterRegistry::get_or_open_keyed call in \
         rule_create.rs tests, found: {rule_create_test_calls:?}"
    );

    let mut keyed_opens: Vec<String> = all_calls
        .iter()
        .filter(|site| {
            site.path
                .last()
                .is_some_and(|seg| seg == "get_or_open_keyed")
        })
        .map(|site| format!("{}::{}", site.file, site.enclosing_fn))
        .collect();
    keyed_opens.sort();
    assert!(
        !keyed_opens
            .iter()
            .any(|site| site.starts_with("crates/stellar-agent-mcp/src/tools/rule_create.rs")),
        "test-only call in rule_create.rs must not enter production sites"
    );
    assert_eq!(
        keyed_opens,
        vec!["crates/stellar-agent-network/src/audit_acquisition.rs::open_keyed".to_owned()],
        "AuditWriterRegistry::get_or_open_keyed must have exactly one production call"
    );

    let mut unkeyed_opens: Vec<String> = all_calls
        .iter()
        .filter(|site| {
            site.path
                .last()
                .is_some_and(|seg| seg == "get_or_open_unkeyed")
        })
        .map(|site| {
            if site.file == "crates/stellar-agent-mcp/src/tools/rules.rs" {
                site.file.clone()
            } else {
                format!("{}::{}", site.file, site.enclosing_fn)
            }
        })
        .collect();
    unkeyed_opens.sort();
    assert_eq!(
        unkeyed_opens,
        vec![
            "crates/stellar-agent-mcp/src/tools/rules.rs".to_owned(),
            "crates/stellar-agent-network/src/audit_acquisition.rs::best_effort".to_owned(),
        ],
        "AuditWriterRegistry::get_or_open_unkeyed production sites"
    );

    let mut tip_facts: Vec<String> = all_calls
        .iter()
        .filter(|site| site.path.last().is_some_and(|seg| seg == "keyed_tip_facts"))
        .map(|site| format!("{}::{}", site.file, site.enclosing_fn))
        .collect();
    tip_facts.sort();
    assert_eq!(
        tip_facts,
        vec![
            "crates/stellar-agent-network/src/mainnet/audit_readiness.rs::audit_readiness"
                .to_owned(),
        ],
        "AuditWriterRegistry::keyed_tip_facts production sites"
    );

    let mut keyed_access_sites: Vec<String> = all_calls
        .iter()
        .filter(|site| {
            site.path
                .last()
                .is_some_and(|seg| seg == "keyed_audit_access")
        })
        .map(|site| format!("{}::{}", site.file, site.enclosing_fn))
        .collect();
    keyed_access_sites.sort();
    assert_eq!(
        keyed_access_sites,
        vec![
            "crates/stellar-agent-cli/src/commands/audit/bind_carriers.rs::bind_profile".to_owned(),
            "crates/stellar-agent-mcp/src/tools/business_entry.rs::consent_outbox".to_owned(),
            "crates/stellar-agent-network/src/audit_acquisition.rs::keyed_access".to_owned(),
            "crates/stellar-agent-network/src/mainnet/audit_readiness.rs::audit_readiness"
                .to_owned(),
            "crates/stellar-agent-network/src/policy_state/approvals.rs::consent_evidence_outbox"
                .to_owned(),
        ],
        "keyed_audit_access production sites"
    );

    for target in ["for_origin", "best_effort", "open_unregistered"] {
        let mut files_calling: Vec<String> = all_calls
            .iter()
            .filter(|site| is_audit_acquisition_call(site, &file_imports, target))
            .map(|site| site.file.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        files_calling.sort();
        assert_eq!(
            files_calling,
            vec!["crates/stellar-agent-cli/src/commands/value_audit.rs".to_owned()],
            "audit_acquisition::{target} may only be called from CLI commands/value_audit.rs"
        );
    }

    let mut for_origin_files: Vec<String> = all_calls
        .iter()
        .filter(|site| {
            site.path
                .last()
                .is_some_and(|seg| seg == "require_value_audit_writer_for_origin")
        })
        .map(|site| site.file.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    for_origin_files.sort();
    assert_eq!(
        for_origin_files,
        vec![
            "crates/stellar-agent-cli/src/commands/accounts/create.rs".to_owned(),
            "crates/stellar-agent-cli/src/commands/claim.rs".to_owned(),
            "crates/stellar-agent-cli/src/commands/pay.rs".to_owned(),
            "crates/stellar-agent-cli/src/commands/submission_record.rs".to_owned(),
            "crates/stellar-agent-cli/src/commands/tx/receipt.rs".to_owned(),
        ],
        "value_audit::require_value_audit_writer_for_origin production sites"
    );

    let mut best_effort_files: Vec<String> = all_calls
        .iter()
        .filter(|site| {
            site.path
                .last()
                .is_some_and(|seg| seg == "acquire_best_effort_audit_writer")
        })
        .map(|site| site.file.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    best_effort_files.sort();
    assert_eq!(
        best_effort_files,
        vec!["crates/stellar-agent-cli/src/commands/smart_account/common.rs".to_owned()],
        "value_audit::acquire_best_effort_audit_writer production sites"
    );

    let mut open_best_effort_files: Vec<String> = all_calls
        .iter()
        .filter(|site| {
            site.path
                .last()
                .is_some_and(|seg| seg == "open_best_effort_audit_writer")
        })
        .map(|site| site.file.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    open_best_effort_files.sort();
    assert_eq!(
        open_best_effort_files,
        vec!["crates/stellar-agent-cli/src/main.rs".to_owned()],
        "value_audit::open_best_effort_audit_writer production sites"
    );
}

#[derive(Default)]
struct ForbiddenDelegateSyntax {
    violations: Vec<&'static str>,
}

impl<'ast> Visit<'ast> for ForbiddenDelegateSyntax {
    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.violations.push("match");
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.violations.push("if");
        visit::visit_expr_if(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        self.violations.push("macro");
        visit::visit_expr_macro(self, node);
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        self.violations.push("macro");
        visit::visit_stmt_macro(self, node);
    }
}

fn is_owner_call(expr: &Expr) -> bool {
    let Expr::Call(call) = expr else {
        return false;
    };
    let Expr::Path(expr_path) = call.func.as_ref() else {
        return false;
    };
    let segments: Vec<String> = expr_path
        .path
        .segments
        .iter()
        .map(|seg| unraw(&seg.ident))
        .collect();
    segments.len() >= 2 && segments[segments.len() - 2] == "audit_acquisition"
}

fn check_delegate_body(file: &str, item_fn: &ItemFn) {
    let name = unraw(&item_fn.sig.ident);
    let mut forbidden = ForbiddenDelegateSyntax::default();
    forbidden.visit_block(&item_fn.block);
    assert!(
        forbidden.violations.is_empty(),
        "{file}::{name}: delegate must not contain match, if, or log macros: {:?}",
        forbidden.violations
    );
    assert_eq!(
        item_fn.block.stmts.len(),
        1,
        "{file}::{name}: delegate body must be a single expression"
    );
    let Stmt::Expr(expr, None) = &item_fn.block.stmts[0] else {
        panic!("{file}::{name}: delegate body must be a single tail expression");
    };
    if is_owner_call(expr) {
        return;
    }
    if let Expr::MethodCall(method_call) = expr
        && matches!(unraw(&method_call.method).as_str(), "map" | "map_err")
        && is_owner_call(&method_call.receiver)
    {
        return;
    }
    panic!(
        "{file}::{name}: delegate body must be one call into audit_acquisition with at most \
         .map(...) or .map_err(...) after it"
    );
}

fn use_tree_under_audit_acquisition(tree: &UseTree, saw_owner: bool) -> bool {
    match tree {
        UseTree::Path(path) => {
            let next = saw_owner || unraw(&path.ident) == "audit_acquisition";
            use_tree_under_audit_acquisition(&path.tree, next)
        }
        UseTree::Name(_) | UseTree::Rename(_) | UseTree::Glob(_) => saw_owner,
        UseTree::Group(group) => group
            .items
            .iter()
            .all(|item| use_tree_under_audit_acquisition(item, saw_owner)),
    }
}

/// The delegate-shape checks compare the owner path, the method and the
/// re-export source unraw.
#[test]
fn the_delegate_checks_compare_names_unraw() {
    let delegate: ItemFn = syn::parse_str(
        "pub(crate) fn d(p: &Profile) -> R { r#audit_acquisition::r#require_keyed(p).r#map_err(f) }",
    )
    .expect("parse raw delegate");
    check_delegate_body("self-test/value_audit.rs", &delegate);

    let reexport: syn::ItemUse = syn::parse_str(
        "pub(crate) use stellar_agent_network::r#audit_acquisition::{KeyedAcquireError};",
    )
    .expect("parse raw re-export");
    assert!(
        use_tree_under_audit_acquisition(&reexport.tree, false),
        "a re-export through r#audit_acquisition comes from the owner"
    );
}

#[test]
fn surface_value_audit_files_are_thin_delegates() {
    let root = workspace_root();
    let targets: &[(&str, &str, usize)] = &[
        (
            "crates/stellar-agent-cli/src/commands/value_audit.rs",
            "write_row_logged",
            9,
        ),
        (
            "crates/stellar-agent-mcp/src/tools/value_audit.rs",
            "emit_value_audit_row_with_writer",
            3,
        ),
    ];

    for &(relative, exempt_fn, expected_delegates) in targets {
        let source = std::fs::read_to_string(root.join(relative)).expect("read value_audit.rs");
        let syntax = syn::parse_file(&source).expect("parse value_audit.rs");
        let mut checked = 0;
        let mut saw_exempt = false;
        for item in &syntax.items {
            match item {
                Item::Fn(item_fn) if !test_only(&item_fn.attrs) => {
                    if unraw(&item_fn.sig.ident) == exempt_fn {
                        saw_exempt = true;
                        continue;
                    }
                    check_delegate_body(relative, item_fn);
                    checked += 1;
                }
                Item::Use(item_use) if !test_only(&item_use.attrs) => {
                    if matches!(item_use.vis, syn::Visibility::Restricted(_)) {
                        assert!(
                            use_tree_under_audit_acquisition(&item_use.tree, false),
                            "{relative}: pub(crate) re-export must come from audit_acquisition"
                        );
                    }
                }
                _ => {}
            }
        }
        assert!(
            saw_exempt,
            "{relative}: expected exempt post-act helper {exempt_fn}"
        );
        assert_eq!(
            checked, expected_delegates,
            "{relative}: unexpected number of production delegate functions"
        );
    }
}
