//! `init_platform_keyring_store` headless-backend dispatch.
//!
//! These integration tests use test-only `std::env::set_var` calls.
//! The integration target permits local `unsafe_code` allowances; the library
//! crate carries `#![forbid(unsafe_code)]`, which cannot be locally overridden.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test-only; panics acceptable in unit tests"
)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serial_test::serial;
use stellar_agent_core::error::ErrorCategory;
use stellar_agent_core::profile::schema::KeyringEntryRef;
use stellar_agent_network::init_platform_keyring_store;

/// RAII env-var guard; `#[serial]` on every test using it prevents
/// concurrent env access.
struct EnvGuard {
    vars: Vec<String>,
}
impl EnvGuard {
    #[allow(
        unsafe_code,
        reason = "test-only env mutation; #[serial] prevents concurrent access"
    )]
    fn set(pairs: &[(&str, &str)]) -> Self {
        let vars = pairs.iter().map(|(k, _)| (*k).to_owned()).collect();
        for (k, v) in pairs {
            // SAFETY: serialised by #[serial]; no concurrent env access.
            unsafe {
                std::env::set_var(k, v);
            }
        }
        Self { vars }
    }
}
impl Drop for EnvGuard {
    #[allow(unsafe_code, reason = "test-only env cleanup")]
    fn drop(&mut self) {
        for v in &self.vars {
            // SAFETY: same as set(); serialised by #[serial].
            unsafe {
                std::env::remove_var(v);
            }
        }
    }
}

/// `init_platform_keyring_store` dispatches to the headless store — not the
/// platform store — when `STELLAR_AGENT_KEYRING_BACKEND` is set, proven by a
/// real write+read round trip against the SAME `KeyringEntryRef` coordinate
/// every existing enroll/rotate/sign call site uses (`keyring_core::Entry::new`
/// unchanged).
#[test]
#[serial]
fn init_platform_keyring_store_dispatches_to_headless_env_backend() {
    let _store = stellar_agent_test_support::keyring_mock::DefaultStoreGuard::cleared();
    let dir = tempfile::tempdir().expect("tmp dir");
    stellar_agent_test_support::sandbox::mark_sandbox(dir.path()).unwrap();
    let key = URL_SAFE_NO_PAD.encode([0x33u8; 32]);
    let _guard = EnvGuard::set(&[
        (
            stellar_agent_headless_keyring::BACKEND_ENV_VAR,
            "headless-env",
        ),
        (stellar_agent_headless_keyring::ENV_KEY_VAR, key.as_str()),
        (
            "STELLAR_AGENT_HOME",
            dir.path().to_str().expect("utf8 path"),
        ),
    ]);

    init_platform_keyring_store().expect("headless dispatch must succeed");

    let entry_ref = KeyringEntryRef::new("stellar-agent-headless-dispatch-test", "default");
    let entry = keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
        .expect("entry construction");
    entry.set_password("dispatch-test-value").expect("set");
    assert_eq!(entry.get_password().expect("get"), "dispatch-test-value");

    // The write landed in the headless store's file, not any platform
    // credential store — proof the dispatch actually happened rather than
    // the platform store coincidentally being registered already.
    let on_disk =
        std::fs::read_to_string(dir.path().join("headless-keyring").join("store.keyring"))
            .expect("headless keyring file must exist on disk");
    assert!(on_disk.contains("headless-env"));
}

/// The active backend follows `STELLAR_AGENT_KEYRING_BACKEND` when no headless
/// store is registered; `require_platform_keyring` refuses every value but the
/// platform keyring with `network.mainnet_keyring_backend_unsupported` for
/// protected profiles and accepts standard profiles.
#[test]
#[serial]
fn the_requested_backend_is_the_active_backend_and_only_the_platform_serves_protected_profiles() {
    use stellar_agent_core::profile::{ProtectionSetting, schema::Profile};
    use stellar_agent_network::keyring::{KeyringBackend, active_keyring_backend};
    use stellar_agent_network::mainnet::audit_readiness::require_platform_keyring;

    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

    let mainnet = Profile::builder_mainnet_named(
        "backend-mainnet",
        "https://rpc.example.invalid",
        "s",
        "a",
        "n",
        "a",
    )
    .build()
    .protection_requirements();
    let protected_testnet =
        Profile::builder_testnet_named("backend-protected-testnet", "s", "a", "n", "a")
            .protections(ProtectionSetting::MainnetEquivalent)
            .build()
            .protection_requirements();
    let standard_testnet =
        Profile::builder_testnet_named("backend-standard-testnet", "s", "a", "n", "a")
            .build()
            .protection_requirements();
    assert!(mainnet.is_protected());
    assert!(protected_testnet.is_protected());
    assert!(!standard_testnet.is_protected());

    stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
    assert_eq!(active_keyring_backend(), KeyringBackend::Platform);
    require_platform_keyring(mainnet).expect("the platform keyring serves mainnet");
    require_platform_keyring(protected_testnet)
        .expect("the platform keyring serves protected testnet");
    require_platform_keyring(standard_testnet)
        .expect("the platform keyring serves standard testnet");

    for (requested, expected) in [
        ("headless-env", KeyringBackend::HeadlessEnv),
        ("headless-dpapi", KeyringBackend::HeadlessDpapi),
        ("not-a-real-backend", KeyringBackend::Unrecognized),
    ] {
        let _guard = EnvGuard::set(&[(stellar_agent_headless_keyring::BACKEND_ENV_VAR, requested)]);
        assert_eq!(active_keyring_backend(), expected, "{requested}");
        for (label, requirements) in [
            ("mainnet", mainnet),
            ("protected-testnet", protected_testnet),
        ] {
            let err = require_platform_keyring(requirements).unwrap_err();
            assert_eq!(
                err.code(),
                "network.mainnet_keyring_backend_unsupported",
                "{requested} ({label})"
            );
            assert!(
                err.message().contains(expected.label()),
                "{requested} ({label}): {err}"
            );
        }
        require_platform_keyring(standard_testnet)
            .expect("a headless backend serves standard testnet");
    }
    assert_eq!(active_keyring_backend(), KeyringBackend::Platform);
}

/// A registered headless store is the active backend even after
/// `STELLAR_AGENT_KEYRING_BACKEND` is gone from the environment.
#[test]
#[serial]
fn a_registered_headless_store_stays_the_active_backend() {
    let _store = stellar_agent_test_support::keyring_mock::DefaultStoreGuard::cleared();
    use stellar_agent_network::keyring::{KeyringBackend, active_keyring_backend};

    let dir = tempfile::tempdir().expect("tmp dir");
    stellar_agent_test_support::sandbox::mark_sandbox(dir.path()).unwrap();
    let key = URL_SAFE_NO_PAD.encode([0x34u8; 32]);
    {
        let _guard = EnvGuard::set(&[
            (
                stellar_agent_headless_keyring::BACKEND_ENV_VAR,
                "headless-env",
            ),
            (stellar_agent_headless_keyring::ENV_KEY_VAR, key.as_str()),
            (
                "STELLAR_AGENT_HOME",
                dir.path().to_str().expect("utf8 path"),
            ),
        ]);
        init_platform_keyring_store().expect("headless dispatch must succeed");
    }
    assert!(
        stellar_agent_headless_keyring::requested_backend().is_none(),
        "the guard removed the variable"
    );
    assert_eq!(active_keyring_backend(), KeyringBackend::HeadlessEnv);
    stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
    assert_eq!(active_keyring_backend(), KeyringBackend::Platform);
}

/// An unrecognized `STELLAR_AGENT_KEYRING_BACKEND` value refuses as a
/// configuration fault naming the variable. It never falls back to the
/// platform keyring.
#[test]
#[serial]
fn init_platform_keyring_store_refuses_unknown_backend_without_fallback() {
    let _store = stellar_agent_test_support::keyring_mock::DefaultStoreGuard::cleared();
    let _guard = EnvGuard::set(&[(
        stellar_agent_headless_keyring::BACKEND_ENV_VAR,
        "not-a-real-backend",
    )]);

    let err = init_platform_keyring_store().unwrap_err();
    assert_eq!(err.category(), ErrorCategory::Auth);
    assert_eq!(err.code(), "auth.keyring_platform_error");
    assert!(
        err.message()
            .contains(stellar_agent_headless_keyring::BACKEND_ENV_VAR),
        "{err}"
    );
}

/// A padded `headless-env` key refuses as a configuration fault that names
/// the padding, and the message never repeats the key.
#[test]
#[serial]
fn init_platform_keyring_store_refuses_a_padded_key_as_a_configuration_fault() {
    let _store = stellar_agent_test_support::keyring_mock::DefaultStoreGuard::cleared();
    let padded = base64::engine::general_purpose::STANDARD.encode([0x33u8; 32]);
    assert!(padded.ends_with('='));
    let _guard = EnvGuard::set(&[
        (
            stellar_agent_headless_keyring::BACKEND_ENV_VAR,
            "headless-env",
        ),
        (stellar_agent_headless_keyring::ENV_KEY_VAR, padded.as_str()),
    ]);

    let err = init_platform_keyring_store().unwrap_err();
    assert_eq!(err.code(), "auth.keyring_config_invalid");
    let message = err.message();
    assert!(
        message.starts_with("headless keyring configuration is invalid: "),
        "{message}"
    );
    assert!(
        message.contains("value has base64 padding; use URL-safe base64 without padding"),
        "{message}"
    );
    assert!(
        message.contains(stellar_agent_headless_keyring::ENV_KEY_VAR),
        "{message}"
    );
    assert!(!message.contains(padded.trim_end_matches('=')), "{message}");
}

mod keyring_policy_discipline {
    use syn::visit::{self, Visit};
    use syn::{Attribute, Expr, ImplItemFn, Item, ItemFn, Meta, Path, Stmt, UnOp};

    const AUDIT_READINESS_SOURCE: &str = include_str!("../../src/mainnet/audit_readiness.rs");
    const ENABLE_MAINNET_SOURCE: &str =
        include_str!("../../../stellar-agent-cli/src/commands/profile/enable_mainnet.rs");

    fn is_test_only_meta(meta: &Meta) -> bool {
        match meta {
            Meta::Path(path) => path.is_ident("test"),
            Meta::List(list) if list.path.is_ident("all") => {
                let mut found = false;
                let _ = list.parse_nested_meta(|nested| {
                    if is_test_only_nested(&nested) {
                        found = true;
                    }
                    Ok(())
                });
                found
            }
            Meta::List(list) if list.path.is_ident("any") => {
                let mut saw_any = false;
                let mut all_test = true;
                let _ = list.parse_nested_meta(|nested| {
                    saw_any = true;
                    if !is_test_only_nested(&nested) {
                        all_test = false;
                    }
                    Ok(())
                });
                saw_any && all_test
            }
            _ => false,
        }
    }

    fn is_test_only_nested(meta: &syn::meta::ParseNestedMeta<'_>) -> bool {
        if meta.path.is_ident("test") {
            return true;
        }
        if meta.path.is_ident("all") {
            let mut found = false;
            let _ = meta.parse_nested_meta(|inner| {
                if is_test_only_nested(&inner) {
                    found = true;
                }
                Ok(())
            });
            return found;
        }
        if meta.path.is_ident("any") {
            let mut saw_any = false;
            let mut all_test = true;
            let _ = meta.parse_nested_meta(|inner| {
                saw_any = true;
                if !is_test_only_nested(&inner) {
                    all_test = false;
                }
                Ok(())
            });
            return saw_any && all_test;
        }
        if meta.input.peek(syn::token::Paren) {
            let _ = meta.parse_nested_meta(|_| Ok(()));
        } else if meta.input.peek(syn::Token![=]) {
            let _ = meta.value().and_then(|v| v.parse::<syn::Expr>());
        }
        false
    }

    fn is_cfg_test(attrs: &[Attribute]) -> bool {
        attrs.iter().any(|attr| {
            attr.path().is_ident("cfg")
                && attr
                    .parse_args::<Meta>()
                    .is_ok_and(|meta| is_test_only_meta(&meta))
        })
    }

    fn path_last_ident(path: &Path) -> Option<String> {
        path.segments.last().map(|seg| seg.ident.to_string())
    }

    fn path_ends_with(path: &Path, tail: &[&str]) -> bool {
        let len = path.segments.len();
        len >= tail.len()
            && path
                .segments
                .iter()
                .skip(len - tail.len())
                .zip(tail)
                .all(|(seg, expected)| seg.ident == expected)
    }

    struct FnBodyFacts {
        calls_require_platform_keyring: bool,
        decides_keyring_backend: bool,
    }

    struct BodyScanner {
        facts: FnBodyFacts,
    }

    impl<'ast> Visit<'ast> for BodyScanner {
        fn visit_item(&mut self, _item: &'ast Item) {
            // Nested item definitions are visited independently by the module collector.
        }

        fn visit_stmt(&mut self, stmt: &'ast Stmt) {
            let attrs = match stmt {
                Stmt::Local(local) => &local.attrs[..],
                Stmt::Expr(_, _) => &[],
                Stmt::Macro(stmt_macro) => &stmt_macro.attrs[..],
                Stmt::Item(_) => return,
            };
            if is_cfg_test(attrs) {
                return;
            }
            visit::visit_stmt(self, stmt);
        }

        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let Expr::Path(expr_path) = node.func.as_ref()
                && let Some(ident) = path_last_ident(&expr_path.path)
            {
                if ident == "require_platform_keyring" {
                    self.facts.calls_require_platform_keyring = true;
                }
                if matches!(
                    ident.as_str(),
                    "active_keyring_backend" | "requested_backend"
                ) {
                    self.facts.decides_keyring_backend = true;
                }
            }
            visit::visit_expr_call(self, node);
        }

        fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
            if path_last_ident(&node.path).as_deref() == Some("MainnetKeyringBackendUnsupported") {
                self.facts.decides_keyring_backend = true;
            }
            visit::visit_expr_path(self, node);
        }
    }

    struct ProdFnRecord {
        name: String,
        facts: FnBodyFacts,
    }

    struct ProdCollector {
        fns: Vec<ProdFnRecord>,
    }

    impl ProdCollector {
        fn record_body(&mut self, name: String, block: &syn::Block) {
            let mut body = BodyScanner {
                facts: FnBodyFacts {
                    calls_require_platform_keyring: false,
                    decides_keyring_backend: false,
                },
            };
            body.visit_block(block);
            self.fns.push(ProdFnRecord {
                name,
                facts: body.facts,
            });
            // Also inspect any nested production items inside inner blocks/expressions.
            visit::visit_block(self, block);
        }
    }

    impl<'ast> Visit<'ast> for ProdCollector {
        fn visit_stmt(&mut self, stmt: &'ast Stmt) {
            let attrs = match stmt {
                Stmt::Local(local) => &local.attrs[..],
                Stmt::Expr(_, _) | Stmt::Item(_) => &[],
                Stmt::Macro(stmt_macro) => &stmt_macro.attrs[..],
            };
            if is_cfg_test(attrs) {
                return;
            }
            visit::visit_stmt(self, stmt);
        }

        fn visit_item(&mut self, item: &'ast Item) {
            let attrs = match item {
                Item::Fn(item_fn) => &item_fn.attrs[..],
                Item::Impl(item_impl) => &item_impl.attrs[..],
                Item::Mod(item_mod) => &item_mod.attrs[..],
                _ => return,
            };
            if is_cfg_test(attrs) {
                return;
            }
            visit::visit_item(self, item);
        }

        fn visit_item_fn(&mut self, node: &'ast ItemFn) {
            if is_cfg_test(&node.attrs) {
                return;
            }
            self.record_body(node.sig.ident.to_string(), &node.block);
        }

        fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
            if is_cfg_test(&node.attrs) {
                return;
            }
            self.record_body(node.sig.ident.to_string(), &node.block);
        }
    }

    fn collect_prod_fns(source: &str, label: &str) -> Result<Vec<ProdFnRecord>, String> {
        let parsed = syn::parse_file(source).map_err(|e| format!("{label}: syn parse: {e}"))?;
        let mut collector = ProdCollector { fns: Vec::new() };
        collector.visit_file(&parsed);
        Ok(collector.fns)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ReadinessEvent {
        StandardRefusal,
        RequirePlatformKeyring,
        BackendOrAuditAccess,
    }

    fn unwrap_expr(mut expr: &Expr) -> &Expr {
        loop {
            match expr {
                Expr::Paren(paren) => expr = &paren.expr,
                Expr::Group(group) => expr = &group.expr,
                _ => return expr,
            }
        }
    }

    fn is_negated_is_protected(cond: &Expr) -> bool {
        let Expr::Unary(unary) = unwrap_expr(cond) else {
            return false;
        };
        if !matches!(unary.op, UnOp::Not(_)) {
            return false;
        }
        matches!(
            unwrap_expr(&unary.expr),
            Expr::MethodCall(call) if call.method == "is_protected"
        )
    }

    fn block_returns_err(block: &syn::Block) -> bool {
        struct ReturnErrFinder {
            found: bool,
        }
        impl<'ast> Visit<'ast> for ReturnErrFinder {
            fn visit_item(&mut self, _item: &'ast Item) {}
            fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
                if let Some(expr) = &node.expr
                    && let Expr::Call(call) = unwrap_expr(expr)
                    && let Expr::Path(path) = unwrap_expr(&call.func)
                    && path_last_ident(&path.path).as_deref() == Some("Err")
                {
                    self.found = true;
                }
            }
        }
        let mut finder = ReturnErrFinder { found: false };
        finder.visit_block(block);
        finder.found
    }

    struct ReadinessOrderScanner {
        events: Vec<ReadinessEvent>,
    }

    impl<'ast> Visit<'ast> for ReadinessOrderScanner {
        fn visit_item(&mut self, _item: &'ast Item) {}

        fn visit_stmt(&mut self, stmt: &'ast Stmt) {
            let attrs = match stmt {
                Stmt::Local(local) => &local.attrs[..],
                Stmt::Expr(_, _) => &[],
                Stmt::Macro(stmt_macro) => &stmt_macro.attrs[..],
                Stmt::Item(_) => return,
            };
            if is_cfg_test(attrs) {
                return;
            }
            visit::visit_stmt(self, stmt);
        }

        fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
            // Visit condition first so any backend read inside the condition precedes the refusal.
            self.visit_expr(&node.cond);
            let is_refusal =
                is_negated_is_protected(&node.cond) && block_returns_err(&node.then_branch);
            // Visit the refusal branch before recording StandardRefusal so a backend read
            // inside the refusal branch is caught as preceding completion of the refusal.
            self.visit_block(&node.then_branch);
            if is_refusal {
                self.events.push(ReadinessEvent::StandardRefusal);
            }
            if let Some((_, else_branch)) = &node.else_branch {
                self.visit_expr(else_branch);
            }
        }

        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            // Arguments evaluate before the call itself.
            visit::visit_expr_call(self, node);
            if let Expr::Path(expr_path) = unwrap_expr(&node.func) {
                let ident = path_last_ident(&expr_path.path);
                if ident.as_deref() == Some("require_platform_keyring") {
                    self.events.push(ReadinessEvent::RequirePlatformKeyring);
                } else if matches!(
                    ident.as_deref(),
                    Some(
                        "keyed_audit_access"
                            | "keyed_tip_facts"
                            | "active_keyring_backend"
                            | "requested_backend"
                    )
                ) || path_ends_with(&expr_path.path, &["Entry", "new"])
                {
                    self.events.push(ReadinessEvent::BackendOrAuditAccess);
                }
            }
        }
    }

    fn find_prod_fn<'a>(file: &'a syn::File, name: &str) -> Vec<&'a ItemFn> {
        struct Finder<'a, 'b> {
            target: &'b str,
            found: Vec<&'a ItemFn>,
        }
        impl<'a> Visit<'a> for Finder<'a, '_> {
            fn visit_item(&mut self, item: &'a Item) {
                let attrs = match item {
                    Item::Fn(item_fn) => &item_fn.attrs[..],
                    Item::Mod(item_mod) => &item_mod.attrs[..],
                    _ => return,
                };
                if is_cfg_test(attrs) {
                    return;
                }
                visit::visit_item(self, item);
            }
            fn visit_item_fn(&mut self, node: &'a ItemFn) {
                if !is_cfg_test(&node.attrs) && node.sig.ident == self.target {
                    self.found.push(node);
                }
            }
        }
        let mut finder = Finder {
            target: name,
            found: Vec::new(),
        };
        finder.visit_file(file);
        finder.found
    }

    fn verify_keyring_policy_discipline(
        audit_readiness_source: &str,
        enable_mainnet_source: &str,
    ) -> Result<(), String> {
        let audit_fns = collect_prod_fns(audit_readiness_source, "audit_readiness")?;
        let enable_fns = collect_prod_fns(enable_mainnet_source, "enable_mainnet")?;

        let audit_owner_defs = audit_fns
            .iter()
            .filter(|f| f.name == "require_platform_keyring")
            .count();
        if audit_owner_defs != 1 {
            return Err(format!(
                "audit_readiness must define require_platform_keyring once, found {audit_owner_defs}"
            ));
        }

        let enable_owner_defs = enable_fns
            .iter()
            .filter(|f| f.name == "require_platform_keyring")
            .count();
        if enable_owner_defs != 0 {
            return Err(format!(
                "enable_mainnet must not define require_platform_keyring, found {enable_owner_defs}"
            ));
        }

        let audit_backend_deciders: Vec<&str> = audit_fns
            .iter()
            .filter(|f| f.facts.decides_keyring_backend)
            .map(|f| f.name.as_str())
            .collect();
        if audit_backend_deciders != ["require_platform_keyring"] {
            return Err(format!(
                "only require_platform_keyring may decide platform-keyring policy in audit_readiness; found {audit_backend_deciders:?}"
            ));
        }

        let enable_backend_deciders: Vec<&str> = enable_fns
            .iter()
            .filter(|f| f.facts.decides_keyring_backend)
            .map(|f| f.name.as_str())
            .collect();
        if !enable_backend_deciders.is_empty() {
            return Err(format!(
                "enable_mainnet must delegate keyring policy instead of deciding directly in {enable_backend_deciders:?}"
            ));
        }

        if !enable_fns
            .iter()
            .any(|f| f.facts.calls_require_platform_keyring)
        {
            return Err(
                "enable_mainnet must call require_platform_keyring in a production function"
                    .to_owned(),
            );
        }

        let parsed = syn::parse_file(audit_readiness_source)
            .map_err(|e| format!("audit_readiness: syn parse: {e}"))?;
        let readiness_fns = find_prod_fn(&parsed, "audit_readiness");
        if readiness_fns.len() != 1 {
            return Err(format!(
                "audit_readiness must be defined once, found {}",
                readiness_fns.len()
            ));
        }
        let mut scanner = ReadinessOrderScanner { events: Vec::new() };
        scanner.visit_block(&readiness_fns[0].block);

        let refusal = scanner
            .events
            .iter()
            .position(|e| *e == ReadinessEvent::StandardRefusal)
            .ok_or_else(|| {
                "audit_readiness must refuse !requirements.is_protected() before backend access"
                    .to_owned()
            })?;
        let require_keyring = scanner
            .events
            .iter()
            .position(|e| *e == ReadinessEvent::RequirePlatformKeyring)
            .ok_or_else(|| "audit_readiness must call require_platform_keyring".to_owned())?;
        let first_access = scanner
            .events
            .iter()
            .position(|e| *e == ReadinessEvent::BackendOrAuditAccess)
            .ok_or_else(|| "audit_readiness must access keyed audit state".to_owned())?;

        if refusal >= require_keyring {
            return Err(format!(
                "standard-protections refusal ({refusal}) must precede require_platform_keyring ({require_keyring})"
            ));
        }
        if refusal >= first_access {
            return Err(format!(
                "standard-protections refusal ({refusal}) must precede backend/audit access ({first_access})"
            ));
        }
        if require_keyring >= first_access {
            return Err(format!(
                "require_platform_keyring ({require_keyring}) must precede keyed audit access ({first_access})"
            ));
        }
        Ok(())
    }

    #[test]
    fn keyring_policy_owner_and_audit_readiness_order_hold_in_production_sources() {
        verify_keyring_policy_discipline(AUDIT_READINESS_SOURCE, ENABLE_MAINNET_SOURCE)
            .expect("production sources must obey keyring-policy ownership and refusal ordering");
    }

    #[test]
    fn keyring_policy_scanner_rejects_second_owner_reordered_access_and_ignores_non_code() {
        let valid_audit = r#"
            pub fn require_platform_keyring(requirements: ProtectionRequirements) -> Result<(), WalletError> {
                match active_keyring_backend() {
                    KeyringBackend::Platform => Ok(()),
                    backend => Err(WalletError::Network(NetworkError::MainnetKeyringBackendUnsupported { backend })),
                }
            }
            pub fn audit_readiness(profile: &Profile) -> Result<(), WalletError> {
                // require_platform_keyring(requirements)?; keyed_audit_access(profile);
                let _doc = "active_keyring_backend() keyed_audit_access()";
                let requirements = profile.protection_requirements();
                if !requirements.is_protected() {
                    return Err(WalletError::Internal);
                }
                require_platform_keyring(requirements)?;
                let _access = crate::keyring::keyed_audit_access(profile)?;
                Ok(())
            }
            #[cfg(test)]
            mod tests {
                fn fixture_calls_backend() {
                    let _ = active_keyring_backend();
                }
            }
        "#;
        let valid_enable = r#"
            fn check_mainnet_and_keyring_backend(profile: &Profile) -> Result<(), Failure> {
                stellar_agent_network::mainnet::audit_readiness::require_platform_keyring(
                    profile.protection_requirements(),
                )?;
                Ok(())
            }
            #[cfg(test)]
            mod tests {
                fn fake_owner() {
                    let _ = active_keyring_backend();
                }
            }
        "#;
        assert!(verify_keyring_policy_discipline(valid_audit, valid_enable).is_ok());

        let second_owner_def = format!(
            "{valid_enable}\nfn require_platform_keyring() -> Result<(), Failure> {{ Ok(()) }}"
        );
        assert!(verify_keyring_policy_discipline(valid_audit, &second_owner_def).is_err());

        let second_owner_direct_read = r#"
            fn check_mainnet_and_keyring_backend(profile: &Profile) -> Result<(), Failure> {
                let _ = active_keyring_backend();
                require_platform_keyring(profile.protection_requirements())?;
                Ok(())
            }
        "#;
        assert!(verify_keyring_policy_discipline(valid_audit, second_owner_direct_read).is_err());

        let comment_and_string_only_enable = r#"
            fn check_mainnet_and_keyring_backend(_profile: &Profile) -> Result<(), Failure> {
                // require_platform_keyring(profile.protection_requirements())?;
                let _s = "require_platform_keyring(profile.protection_requirements())";
                Ok(())
            }
            #[cfg(test)]
            mod tests {
                fn test_only() {
                    let _ = require_platform_keyring(());
                }
            }
        "#;
        assert!(
            verify_keyring_policy_discipline(valid_audit, comment_and_string_only_enable).is_err()
        );

        let keyring_before_refusal = r#"
            pub fn require_platform_keyring(requirements: ProtectionRequirements) -> Result<(), WalletError> {
                match active_keyring_backend() {
                    KeyringBackend::Platform => Ok(()),
                    backend => Err(WalletError::Network(NetworkError::MainnetKeyringBackendUnsupported { backend })),
                }
            }
            pub fn audit_readiness(profile: &Profile) -> Result<(), WalletError> {
                let requirements = profile.protection_requirements();
                require_platform_keyring(requirements)?;
                if !requirements.is_protected() {
                    return Err(WalletError::Internal);
                }
                let _access = crate::keyring::keyed_audit_access(profile)?;
                Ok(())
            }
        "#;
        assert!(verify_keyring_policy_discipline(keyring_before_refusal, valid_enable).is_err());

        let audit_access_before_refusal = r#"
            pub fn require_platform_keyring(requirements: ProtectionRequirements) -> Result<(), WalletError> {
                match active_keyring_backend() {
                    KeyringBackend::Platform => Ok(()),
                    backend => Err(WalletError::Network(NetworkError::MainnetKeyringBackendUnsupported { backend })),
                }
            }
            pub fn audit_readiness(profile: &Profile) -> Result<(), WalletError> {
                let requirements = profile.protection_requirements();
                let _access = crate::keyring::keyed_audit_access(profile)?;
                if !requirements.is_protected() {
                    return Err(WalletError::Internal);
                }
                require_platform_keyring(requirements)?;
                Ok(())
            }
        "#;
        assert!(
            verify_keyring_policy_discipline(audit_access_before_refusal, valid_enable).is_err()
        );

        let audit_access_before_keyring = r#"
            pub fn require_platform_keyring(requirements: ProtectionRequirements) -> Result<(), WalletError> {
                match active_keyring_backend() {
                    KeyringBackend::Platform => Ok(()),
                    backend => Err(WalletError::Network(NetworkError::MainnetKeyringBackendUnsupported { backend })),
                }
            }
            pub fn audit_readiness(profile: &Profile) -> Result<(), WalletError> {
                let requirements = profile.protection_requirements();
                if !requirements.is_protected() {
                    return Err(WalletError::Internal);
                }
                let _access = crate::keyring::keyed_audit_access(profile)?;
                require_platform_keyring(requirements)?;
                Ok(())
            }
        "#;
        assert!(
            verify_keyring_policy_discipline(audit_access_before_keyring, valid_enable).is_err()
        );
    }
}
