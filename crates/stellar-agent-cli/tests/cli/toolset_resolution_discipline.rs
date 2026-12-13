//! Source-scan pin: the toolset surfaces share one root resolver and one
//! read-only pin-key reader, `toolsets run` stays a check and report, and
//! every MCP grant parameter literal takes its protection requirements from
//! the server's security profile.
//!
//! The scan parses the production items of the CLI toolset `list`, `run`,
//! and module files, the MCP toolset tools, and the toolsets runtime. Items
//! and statements whose cfg predicate requires `test` never count: `test`
//! itself, an `all(...)` with at least one member that requires `test`, or an
//! `any(...)` whose members all require `test`. `not(...)` and every other
//! predicate count as production. Statements under a feature such as
//! `test-helpers` count, so both arms of a feature-gated literal are checked.

#![allow(clippy::panic, clippy::unwrap_used, reason = "source scan assertions")]

use std::collections::BTreeMap;

use syn::visit::Visit;

const CLI_LIST: &str = include_str!("../../src/commands/toolsets/list.rs");
const CLI_RUN: &str = include_str!("../../src/commands/toolsets/run.rs");
const CLI_MOD: &str = include_str!("../../src/commands/toolsets/mod.rs");
const MCP_TOOLSETS: &str = include_str!("../../../stellar-agent-mcp/src/tools/toolsets.rs");
const RUNTIME: &str = include_str!("../../../stellar-agent-toolsets-runtime/src/lib.rs");

/// The direct default-root lookup and the direct pin-coordinate read, which
/// only the shared owners perform.
const DIRECT_LOOKUPS: &[&str] = &[
    "default_toolsets_dir",
    "read_secret_32",
    "KeyringEntryRef::toolset_pin_key",
    "load_or_mint_secret_32",
];

/// Fragments of a call name that execute, sign, record, or lease.
const EXECUTION_FRAGMENTS: &[&str] = &[
    "gated",
    "lease",
    "grant",
    "recheck",
    "submit",
    "sign",
    "commit",
    "invoke",
    "handler",
    "WalletServer",
];

/// Whether `attrs` hold a `cfg` whose predicate requires `test`.
fn test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let syn::Meta::List(list) = &attr.meta else {
            return false;
        };
        if !list.path.is_ident("cfg") {
            return false;
        }
        let mut predicates = Vec::new();
        attr.parse_nested_meta(|predicate| {
            predicates.push(requires_test(&predicate)?);
            Ok(())
        })
        .unwrap_or_else(|e| panic!("unparsable cfg predicate: {e}"));
        assert_eq!(predicates.len(), 1, "a cfg holds one predicate");
        predicates == [true]
    })
}

/// Whether the cfg `predicate` requires `test`: `test` itself, an `all(...)`
/// with at least one member that requires `test`, or an `any(...)` whose
/// members all require `test`. `not(...)` and every other predicate do not.
fn requires_test(predicate: &syn::meta::ParseNestedMeta<'_>) -> syn::Result<bool> {
    if predicate.input.peek(syn::Token![=]) {
        predicate.value()?.parse::<syn::Lit>()?;
        return Ok(false);
    }
    if !predicate.input.peek(syn::token::Paren) {
        return Ok(predicate.path.is_ident("test"));
    }
    let mut members = Vec::new();
    predicate.parse_nested_meta(|member| {
        members.push(requires_test(&member)?);
        Ok(())
    })?;
    Ok(if predicate.path.is_ident("all") {
        members.contains(&true)
    } else if predicate.path.is_ident("any") {
        !members.contains(&false)
    } else {
        false
    })
}

fn path_name(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

/// Whether `expr` is exactly `self.security_profile().protection_requirements()`.
fn is_security_profile_requirements(expr: &syn::Expr) -> bool {
    let syn::Expr::MethodCall(outer) = expr else {
        return false;
    };
    let syn::Expr::MethodCall(inner) = &*outer.receiver else {
        return false;
    };
    outer.method == "protection_requirements"
        && outer.args.is_empty()
        && inner.method == "security_profile"
        && inner.args.is_empty()
        && matches!(&*inner.receiver, syn::Expr::Path(path) if path.path.is_ident("self"))
}

/// One grant parameter literal: its function, type, and whether its
/// `requirements` field is the security profile's.
#[derive(Debug)]
struct Literal {
    function: String,
    type_name: String,
    from_security_profile: bool,
}

/// The production calls of each function, as path names for function calls
/// and `.name` for method calls, and every struct literal.
#[derive(Default)]
struct Scan {
    function: String,
    calls: BTreeMap<String, Vec<String>>,
    literals: Vec<Literal>,
    structs: BTreeMap<String, Vec<String>>,
}

impl Scan {
    fn of(source: &str) -> Self {
        let mut scan = Self {
            function: "<file>".to_owned(),
            ..Self::default()
        };
        scan.visit_file(&syn::parse_file(source).unwrap());
        scan
    }

    fn enter(&mut self, name: String, visit: impl FnOnce(&mut Self)) {
        let outer = std::mem::replace(&mut self.function, name);
        self.calls.entry(self.function.clone()).or_default();
        visit(self);
        self.function = outer;
    }

    fn calls_of(&self, function: &str) -> &[String] {
        self.calls
            .get(function)
            .unwrap_or_else(|| panic!("{function} is not a production function"))
    }

    fn all_calls(&self) -> impl Iterator<Item = (&String, &String)> {
        self.calls
            .iter()
            .flat_map(|(function, calls)| calls.iter().map(move |call| (function, call)))
    }
}

fn stmt_attrs(stmt: &syn::Stmt) -> &[syn::Attribute] {
    match stmt {
        syn::Stmt::Local(local) => &local.attrs,
        syn::Stmt::Macro(mac) => &mac.attrs,
        syn::Stmt::Expr(syn::Expr::If(expr), _) => &expr.attrs,
        syn::Stmt::Expr(syn::Expr::Block(expr), _) => &expr.attrs,
        syn::Stmt::Expr(syn::Expr::Call(expr), _) => &expr.attrs,
        syn::Stmt::Expr(syn::Expr::MethodCall(expr), _) => &expr.attrs,
        syn::Stmt::Expr(syn::Expr::Match(expr), _) => &expr.attrs,
        syn::Stmt::Expr(syn::Expr::Return(expr), _) => &expr.attrs,
        _ => &[],
    }
}

impl<'ast> Visit<'ast> for Scan {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if !test_only(&node.attrs) {
            syn::visit::visit_item_mod(self, node);
        }
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if !test_only(&node.attrs) {
            syn::visit::visit_item_impl(self, node);
        }
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        if !test_only(&node.attrs) {
            syn::visit::visit_item_struct(self, node);
        }
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if !test_only(&node.attrs) {
            self.enter(node.sig.ident.to_string(), |scan| {
                syn::visit::visit_item_fn(scan, node);
            });
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if !test_only(&node.attrs) {
            self.enter(node.sig.ident.to_string(), |scan| {
                syn::visit::visit_impl_item_fn(scan, node);
            });
        }
    }

    fn visit_stmt(&mut self, node: &'ast syn::Stmt) {
        if !test_only(stmt_attrs(node)) {
            syn::visit::visit_stmt(self, node);
        }
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*node.func {
            let name = path_name(&path.path);
            self.calls
                .entry(self.function.clone())
                .or_default()
                .push(name);
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.calls
            .entry(self.function.clone())
            .or_default()
            .push(format!(".{}", node.method));
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        let type_name = node.path.segments.last().unwrap().ident.to_string();
        self.structs
            .entry(self.function.clone())
            .or_default()
            .push(type_name.clone());
        if type_name == "GatedInvokeParams" || type_name == "GrantRecheckParams" {
            let from_security_profile = node.fields.iter().any(|field| {
                matches!(&field.member, syn::Member::Named(name) if name == "requirements")
                    && is_security_profile_requirements(&field.expr)
            });
            self.literals.push(Literal {
                function: self.function.clone(),
                type_name,
                from_security_profile,
            });
        }
        syn::visit::visit_expr_struct(self, node);
    }
}

fn assert_calls(scan: &Scan, function: &str, call: &str) {
    let calls = scan.calls_of(function);
    assert!(
        calls
            .iter()
            .any(|c| c == call || c.ends_with(&format!("::{call}"))),
        "{function} must call {call}: {calls:?}"
    );
}

fn assert_no_direct_lookup(label: &str, scan: &Scan) {
    for (function, call) in scan.all_calls() {
        for lookup in DIRECT_LOOKUPS {
            assert!(
                call != lookup && !call.ends_with(&format!("::{lookup}")),
                "{label}::{function} calls {call} directly"
            );
        }
    }
}

#[test]
fn cli_toolset_commands_use_the_shared_root_and_key_owners() {
    let list = Scan::of(CLI_LIST);
    let run = Scan::of(CLI_RUN);
    let module = Scan::of(CLI_MOD);
    for scan in [&list, &run] {
        assert_calls(scan, "run", "resolve_toolsets_root");
        assert_calls(scan, "run", "read_pin_key");
    }
    assert_calls(&module, "read_pin_key", "init_platform_keyring_store");
    assert_calls(&module, "read_pin_key", "read_toolset_pin_key");
    for (label, scan) in [("list", &list), ("run", &run), ("mod", &module)] {
        assert_no_direct_lookup(label, scan);
    }
    for (function, call) in list.all_calls().chain(run.all_calls()) {
        assert!(
            call != "read_toolset_pin_key" && !call.ends_with("::read_toolset_pin_key"),
            "{function} reads the key outside the module helper"
        );
    }
    assert_calls(&run, "run", "resolve_toolset_and_check");
    assert_calls(&run, "run", "Envelope::ok");
    assert!(
        run.structs
            .get("run")
            .is_some_and(|types| types.iter().any(|t| t == "RunResult")),
        "run must render its RunResult"
    );
    assert!(
        RunNote::of(CLI_RUN).contains("CLI execution not wired"),
        "the success note must say the routed tool is not run"
    );
    for (function, call) in run.all_calls() {
        for fragment in EXECUTION_FRAGMENTS {
            assert!(
                !call.contains(fragment),
                "toolsets run::{function} calls {call}, which executes or leases"
            );
        }
    }
}

#[test]
fn test_only_follows_the_cfg_predicate() {
    let cases = [
        ("#[cfg(test)]", true),
        ("#[cfg(all(feature = \"test-helpers\", test))]", true),
        ("#[cfg(all(test, feature = \"test-helpers\"))]", true),
        ("#[cfg(any(test, all(test, unix)))]", true),
        ("#[cfg(any(test, feature = \"mainnet-write\"))]", false),
        ("#[cfg(not(test))]", false),
        ("#[cfg(feature = \"test-helpers\")]", false),
        ("#[allow(dead_code)]", false),
    ];
    for (attribute, expected) in cases {
        let item: syn::ItemFn = syn::parse_str(&format!("{attribute} fn f() {{}}")).unwrap();
        assert_eq!(test_only(&item.attrs), expected, "{attribute}");
    }
}

/// The string literal of the `note` field of `RunResult`.
struct RunNote;

impl RunNote {
    fn of(source: &str) -> String {
        #[derive(Default)]
        struct Note(Vec<String>);
        impl<'ast> Visit<'ast> for Note {
            fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
                if node.path.is_ident("RunResult") {
                    for field in &node.fields {
                        if matches!(&field.member, syn::Member::Named(name) if name == "note")
                            && let syn::Expr::Lit(syn::ExprLit {
                                lit: syn::Lit::Str(text),
                                ..
                            }) = &field.expr
                        {
                            self.0.push(text.value());
                        }
                    }
                }
                syn::visit::visit_expr_struct(self, node);
            }
        }
        let mut note = Note::default();
        note.visit_file(&syn::parse_file(source).unwrap());
        assert_eq!(note.0.len(), 1, "one RunResult literal");
        note.0.remove(0)
    }
}

#[test]
fn mcp_toolset_tools_use_the_shared_root_and_key_owners() {
    let mcp = Scan::of(MCP_TOOLSETS);
    assert_calls(&mcp, "toolsets_root", "resolve_toolsets_root");
    assert_calls(&mcp, "stellar_toolset_list", ".toolsets_root");
    assert_calls(&mcp, "stellar_toolset_list", ".toolset_pin_key");
    assert_calls(&mcp, "toolset_pin_key", "read_toolset_pin_key");
    assert_no_direct_lookup("mcp", &mcp);
}

#[test]
fn every_mcp_grant_literal_takes_the_security_profile_requirements() {
    let mcp = Scan::of(MCP_TOOLSETS);
    let mut found: Vec<(&str, &str)> = mcp
        .literals
        .iter()
        .map(|literal| (literal.function.as_str(), literal.type_name.as_str()))
        .collect();
    found.sort_unstable();
    assert_eq!(
        found,
        [
            ("lease_toolset_grant", "GrantRecheckParams"),
            ("route_to_gated_resolver", "GatedInvokeParams"),
            ("route_to_gated_resolver", "GatedInvokeParams"),
            ("route_to_gated_resolver_rule_create", "GatedInvokeParams"),
            ("route_to_gated_resolver_rule_create", "GatedInvokeParams"),
        ],
        "every production grant literal, both cfg arms"
    );
    for literal in &mcp.literals {
        assert!(
            literal.from_security_profile,
            "{literal:?} must set requirements to \
             self.security_profile().protection_requirements()"
        );
    }
}

#[test]
fn production_never_derives_requirements_for_a_grant() {
    for (label, source) in [("mcp toolsets", MCP_TOOLSETS), ("runtime", RUNTIME)] {
        let scan = Scan::of(source);
        assert!(
            scan.calls.len() > 5,
            "{label}: production functions scanned"
        );
        for (function, call) in scan.all_calls() {
            assert!(
                !call.ends_with("ProtectionRequirements::derive"),
                "{label}::{function} derives requirements: {call}"
            );
        }
    }
    let runtime = Scan::of(RUNTIME);
    assert_calls(&runtime, "resolve_toolsets_root", "default_toolsets_dir");
    assert_calls(
        &runtime,
        "resolve_toolset_sign_payment_gated",
        "check_invocation_binding",
    );
    assert_calls(
        &runtime,
        "acquire_lease_with_clock",
        "check_invocation_binding",
    );
}
