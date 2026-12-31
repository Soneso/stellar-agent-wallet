//! Deletion tests use sandbox files and isolated keyring stores.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use super::*;
use crate::common::{
    test_support::{EnvGuard, tree},
    tty::tests::test_tty,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use stellar_agent_core::profile::loader;
#[cfg(unix)]
use stellar_agent_core::profile::ownership::generated_tls_paths;
use stellar_agent_core::profile::ownership::{outbox_generation_entry, outbox_owner_entry};
use stellar_agent_core::profile::{ProtectionSetting, caip2::Caip2};
use stellar_agent_test_support::{StellarAgentHomeGuard, keyring_mock, sandbox::StateSandbox};

fn document_root(root: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let path = root.to_str().unwrap();
        if let Some(tail) = path.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{tail}"));
        }
        if let Some(tail) = path.strip_prefix(r"\\?\") {
            return PathBuf::from(tail);
        }
    }
    root.to_owned()
}

struct Fixture {
    home: StateSandbox,
    _guard: StellarAgentHomeGuard,
    profile: Profile,
}
impl Fixture {
    fn new(name: &str, chain: Caip2, protected: bool) -> Self {
        let home = StateSandbox::new().unwrap();
        let guard = StellarAgentHomeGuard::new(home.path());
        keyring_mock::install().unwrap();
        let signer = KeyringEntryRef::default_signer(name);
        let nonce = KeyringEntryRef::default_nonce(name);
        let mut profile = if chain == Caip2::Mainnet {
            Profile::builder_mainnet_named(
                name,
                "https://rpc.example",
                &signer.service,
                &signer.account,
                &nonce.service,
                &nonce.account,
            )
            .with_noop_engine()
            .build()
        } else {
            Profile::builder_testnet_named(
                name,
                &signer.service,
                &signer.account,
                &nonce.service,
                &nonce.account,
            )
            .protections(if protected {
                ProtectionSetting::MainnetEquivalent
            } else {
                ProtectionSetting::Standard
            })
            .with_noop_engine()
            .build()
        };
        profile.audit_log_path = profile_state_path(home.path(), "audit", name, "jsonl");
        loader::save_to_dir(name, &profile, &home.path().join("profiles")).unwrap();
        seed(&profile.mcp_signer_default, "fixture signer");
        Self {
            home,
            _guard: guard,
            profile,
        }
    }
    /// Names an enrolled signer in the stored profile without seeding its key.
    fn enroll(&mut self, name: &str) -> String {
        self.profile.mcp_signer_default.account =
            "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5".to_owned();
        loader::save_to_dir(name, &self.profile, &self.home.path().join("profiles")).unwrap();
        coordinate_label(&self.profile.mcp_signer_default)
    }
    fn headless_store(&self) -> keyring_mock::DefaultStoreGuard {
        keyring_mock::DefaultStoreGuard::install(Arc::new(
            stellar_agent_headless_keyring::store::HeadlessStore::new(
                self.home
                    .path()
                    .join(HEADLESS_STORAGE_DIRECTORY)
                    .join(HEADLESS_STORAGE_FILES[0]),
                stellar_agent_headless_keyring::crypto::ProtectionMode::EnvKey(Arc::new(
                    zeroize::Zeroizing::new([0x42; 32]),
                )),
            ),
        ))
    }

    #[cfg(unix)]
    fn replace_with_link(&self, path: &Path) {
        let target = self.home.path().join("unowned");
        std::fs::rename(path, &target).unwrap();
        std::os::unix::fs::symlink(target, path).unwrap();
    }

    async fn refuse_link(root: &Path, name: &str, detail: &str) {
        let _tty = test_tty(true, true);
        let before = tree(root);
        let signer = KeyringEntryRef::default_signer(name);
        let before_signer =
            keyring_core::get_default_store().map(|_| read_for_deletion(&signer).unwrap());
        let mutations = (before_signer.is_some() && deletion_storage_directory().is_none())
            .then(|| keyring_mock::record_mutations().unwrap());
        let result = refuse_before_prompt(name, false).await;
        assert_eq!(code(&result), "profile.ownership_undetermined");
        assert_eq!(
            result.error.unwrap().message,
            format!("profile ownership is undetermined: {detail}")
        );
        assert_eq!(tree(root), before);
        if let Some(mutations) = mutations {
            assert!(mutations.mutations().is_empty());
        }
        if let Some(before_signer) = before_signer {
            assert_eq!(read_for_deletion(&signer).unwrap(), before_signer);
        } else {
            assert!(keyring_core::get_default_store().is_none());
        }
    }

    fn sibling(&self) -> Profile {
        let sibling = Profile::builder_testnet_named(
            "sibling",
            "sibling-signer",
            "default",
            "sibling-nonce",
            "default",
        )
        .with_noop_engine()
        .build();
        loader::save_to_dir("sibling", &sibling, &self.home.path().join("profiles")).unwrap();
        sibling
    }

    fn inventory(&self, name: &str, profile: &Profile) -> ProfileInventory {
        let root = self.home.path();
        let mut inventory = ProfileInventory::default();
        inventory.entries = vec![
            profile.mcp_signer_default.clone(),
            signer_identity_entry_ref(&profile.mcp_signer_default),
            profile.mcp_nonce_key_alias.clone(),
            profile.audit_log_hash_chain_key_id.clone(),
            profile.policy_owner_key_id.clone(),
            KeyringEntryRef::default_owner_key(name),
            profile.attestation_key_id.clone(),
            rule_approval_spent_entry_ref(&profile.attestation_key_id),
            profile.counterparty_cache_key_id.clone(),
            profile
                .pool_master_key_id
                .clone()
                .unwrap_or_else(|| KeyringEntryRef::default_pool_master_key(name)),
        ];
        let window = default_policy_window_state_path_for(name);
        for key in [
            &profile.policy_window_state_key_id,
            &KeyringEntryRef::default_policy_window_state_key(name),
        ] {
            inventory.entries.extend([
                key.clone(),
                KeyringEntryRef::new(&key.service, format!("{}-generation", key.account)),
                policy_pin_entry_ref(key),
                protections_enablement_entry_ref(key),
            ]);
            inventory
                .locks
                .push(stellar_agent_core::policy::state_lock::window_lock_path(
                    &window, key,
                ));
        }
        let mpp = KeyringEntryRef::default_mpp_state_key(name);
        inventory.entries.extend([
            mpp.clone(),
            KeyringEntryRef::new(&mpp.service, "default-generation"),
            KeyringEntryRef::new(&mpp.service, "default-generation-intent"),
        ]);
        expected_audit(
            &mut inventory,
            &profile.audit_log_hash_chain_key_id,
            &log_path_sha256(&profile.audit_log_path),
            0,
        );
        inventory
            .entries
            .push(KeyringEntryRef::default_audit_binding(name));
        inventory.files.extend([
            root.join("profiles").join(format!("{name}.toml")),
            root.join("profiles").join(format!("{name}.halt")),
            root.join("policies").join(format!("{name}.toml")),
            root.join("passkeys").join(format!("{name}.toml")),
            window.clone(),
            sidecar_path(&window, ".tmp"),
            root.join("remote-approval-tls")
                .join(format!("{name}-cert.pem")),
            root.join("remote-approval-tls")
                .join(format!("{name}-key.pem")),
        ]);
        inventory.locks.extend([
            root.join("profiles").join(format!("{name}.pool-init.lock")),
            loader::profile_lock_path(&root.join("profiles"), name),
            root.join("policies")
                .join(format!("{name}.toml.authoring.lock")),
            root.join("approvals").join(format!("{name}.producer.lock")),
        ]);
        for path in [
            root.join("approvals").join(format!("{name}.toml")),
            root.join("approvals")
                .join(format!("{name}.toolset_grants.toml")),
            root.join("operator-approval-credentials")
                .join(format!("{name}.toml")),
            root.join("receipts").join(format!("{name}.json")),
            root.join("mpp").join(format!(
                "{}.state",
                hex::encode(<sha2::Sha256 as sha2::Digest>::digest(name.as_bytes()))
            )),
        ] {
            inventory.locks.push(sidecar_path(&path, ".lock"));
            inventory.files.push(path);
        }
        let cache = root.join("counterparty").join(name);
        inventory.files.extend([
            cache.join("example_org.toml.cache"),
            cache.join(".tmp-crashed"),
        ]);
        inventory.locks.push(cache.join(".lock"));
        inventory.directories.push(cache);
        for suffix in [
            "",
            ".root_hmac",
            ".pruned",
            ".tmp",
            ".root_hmac.tmp",
            ".pruned.tmp",
            ".outbox",
            ".outbox.next",
            ".outbox.evidence.0",
            ".outbox.evidence.1",
            ".outbox.g4",
            ".outbox.retired-g2",
            ".outbox.retired-g2.1",
            ".20261201T120000",
            ".20261201T120000.root_hmac",
            ".20261201T120000.root_hmac.tmp",
        ] {
            let path = sidecar_path(&profile.audit_log_path, suffix);
            inventory.files.push(path.clone());
            inventory.audit_files.push(path);
        }
        for suffix in [".lock", ".drain.lock", ".outbox.lock"] {
            let path = sidecar_path(&profile.audit_log_path, suffix);
            inventory.locks.push(path.clone());
            inventory.audit_files.push(path);
        }
        inventory
    }
    fn populate(&self, name: &str) -> ProfileInventory {
        let inventory = self.inventory(name, &self.profile);
        seed_entries(name, &inventory.entries);
        for path in inventory.files.iter().chain(&inventory.locks) {
            if path.extension().is_some_and(|e| e == "toml")
                && path.parent().unwrap().ends_with("profiles")
            {
                continue;
            }
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"owned fixture").unwrap();
        }
        inventory
    }

    fn populate_with_prior_audit(&self, name: &str) -> (ProfileInventory, [AuditBinding; 2]) {
        let mut inventory = self.populate(name);
        let current = AuditBinding::for_profile(&self.profile);
        let mut prior = current.clone();
        prior.audit_key = KeyringEntryRef::new("old-audit", "root");
        prior.log_path_sha256 = log_path_sha256(&profile_state_path(
            self.home.path(),
            "audit",
            "old-audit",
            "jsonl",
        ));
        seed_binding(name, &prior);
        let start = inventory.entries.len();
        for binding in [&current, &prior] {
            seed_audit_log(&mut inventory, binding);
        }
        seed_entries(name, &inventory.entries[start..]);
        (inventory, [current, prior])
    }
}

// Exercise several retired generations and the staged successor.
const AUDIT_GENERATION: u64 = 3;

fn seed_binding(name: &str, binding: &AuditBinding) {
    seed(
        &KeyringEntryRef::default_audit_binding(name),
        &binding.to_keyring_value(),
    );
}

fn seed_audit_log(inventory: &mut ProfileInventory, binding: &AuditBinding) {
    expected_audit(
        inventory,
        &binding.audit_key,
        &binding.log_path_sha256,
        AUDIT_GENERATION,
    );
    let carrier = CarrierRecord {
        boot: None,
        generation: AUDIT_GENERATION,
        writer: stellar_agent_core::file_lock::FileIdentity::Unix { dev: 1, ino: 1 },
        drain: stellar_agent_core::file_lock::FileIdentity::Unix { dev: 1, ino: 2 },
        outbox_lock: stellar_agent_core::file_lock::FileIdentity::Unix { dev: 1, ino: 3 },
        retired: None,
    };
    seed(
        &AuditKeyringEntries::for_path_digest(&binding.audit_key, &binding.log_path_sha256)
            .carrier_record,
        &carrier.to_keyring_value().unwrap(),
    );
}

fn seed_entries(name: &str, entries: &[KeyringEntryRef]) {
    for entry in entries {
        if entry.account.ends_with("-carriers")
            || *entry == KeyringEntryRef::default_audit_binding(name)
        {
            continue;
        }
        seed(entry, "owned fixture");
    }
}

fn assert_entries_removed(entries: &[KeyringEntryRef]) {
    for entry in entries {
        assert!(
            matches!(raw(entry).get_secret(), Err(keyring_core::Error::NoEntry)),
            "{}",
            coordinate_label(entry)
        );
    }
}

fn expected_audit(
    inventory: &mut ProfileInventory,
    key: &KeyringEntryRef,
    digest: &[u8; 32],
    generation: u64,
) {
    let companions = AuditKeyringEntries::for_path_digest(key, digest);
    inventory.entries.extend([
        key.clone(),
        companions.tip_anchor,
        companions.reanchor_counter,
        companions.carrier_record,
    ]);
    let base = companions.outbox_state;
    for n in 0..=generation + 1 {
        let account = if n == 0 {
            base.account.clone()
        } else {
            format!("{}-g{n}", base.account)
        };
        inventory
            .entries
            .push(KeyringEntryRef::new(&base.service, &account));
        inventory.entries.push(KeyringEntryRef::new(
            &base.service,
            format!("{account}-owner"),
        ));
    }
    inventory.entries.push(KeyringEntryRef::new(
        &base.service,
        format!("{}-g0-owner", base.account),
    ));
}

fn seed(entry: &KeyringEntryRef, value: &str) {
    raw(entry).set_password(value).unwrap();
}
fn raw(entry: &KeyringEntryRef) -> keyring_core::Entry {
    keyring_core::Entry::new(&entry.service, &entry.account).unwrap()
}
fn code(envelope: &Envelope<DeleteData>) -> &str {
    &envelope.error.as_ref().unwrap().code
}
async fn accept(name: &str, protected: bool) -> Envelope<DeleteData> {
    accept_with_preview(name, protected).await.0
}
async fn accept_with_preview(name: &str, protected: bool) -> (Envelope<DeleteData>, String) {
    let mut stderr = Vec::new();
    let mut prompted = false;
    let result = execute(
        name,
        protected,
        &mut stderr,
        || {
            prompted = true;
            async { Ok(Some(format!("{name}\n"))) }
        },
        std::future::pending(),
        |_| Ok(()),
    )
    .await;
    assert!(prompted, "{:?}", result.error);
    (result, String::from_utf8(stderr).unwrap())
}

async fn refuse_before_prompt(name: &str, protected: bool) -> Envelope<DeleteData> {
    let mut stderr = Vec::new();
    let result = execute(
        name,
        protected,
        &mut stderr,
        || async { panic!("a pre-prompt refusal must not read confirmation") },
        std::future::pending(),
        |_| Ok(()),
    )
    .await;
    assert!(stderr.is_empty());
    result
}

#[tokio::test]
#[serial_test::serial]
async fn cancellation_and_terminal_rules_leave_tree_and_keyring_unchanged() {
    for (stdin, stderr) in [(false, false), (true, false), (false, true), (true, true)] {
        for answer in 0..if stdin && stderr { 4 } else { 1 } {
            let fixture = Fixture::new("cancel", Caip2::Testnet, false);
            fixture.populate("cancel");
            let before = tree(fixture.home.path());
            let _tty = test_tty(stdin, stderr);
            let mutations = keyring_mock::record_mutations().unwrap();
            let envelope = if stdin && stderr {
                let mut display = Vec::new();
                execute(
                    "cancel",
                    false,
                    &mut display,
                    || async move {
                        match answer {
                            0 => Ok(Some("other\n".to_owned())),
                            1 => Ok(None),
                            2 => Err(io::Error::other("fixture")),
                            _ => std::future::pending().await,
                        }
                    },
                    async move {
                        if answer == 3 {
                            Ok(())
                        } else {
                            std::future::pending().await
                        }
                    },
                    |_| Ok(()),
                )
                .await
            } else {
                refuse_before_prompt("cancel", false).await
            };
            assert_eq!(
                code(&envelope),
                if stdin && stderr {
                    "profile.delete_canceled"
                } else {
                    "profile.delete_interactive_required"
                }
            );
            assert_eq!(tree(fixture.home.path()), before);
            assert!(mutations.mutations().is_empty());
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn protection_flags_and_preview_follow_stored_identity_without_readiness() {
    for (chain, protected, seeded) in [
        (Caip2::Testnet, false, true),
        (Caip2::Testnet, true, false),
        (Caip2::Mainnet, true, true),
    ] {
        let fixture = Fixture::new("identity", chain, protected);
        if !seeded {
            raw(&fixture.profile.mcp_signer_default)
                .delete_credential()
                .unwrap();
        }
        let _tty = test_tty(true, true);
        let before = tree(fixture.home.path());
        let mutations = keyring_mock::record_mutations().unwrap();
        let refused = refuse_before_prompt("identity", !protected).await;
        assert_eq!(
            code(&refused),
            if protected {
                "profile.delete_requires_protected"
            } else {
                "profile.delete_unused_protected"
            }
        );
        assert_eq!(
            refused.error.as_ref().unwrap().message,
            if protected {
                "this profile is protected; pass --protected to delete it"
            } else {
                "--protected is unused for this standard profile"
            }
        );
        assert_eq!(tree(fixture.home.path()), before);
        assert!(mutations.mutations().is_empty());
        let cache = fixture.home.path().join("counterparty").join("identity");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("item"), "cached fixture").unwrap();
        let path = fixture.home.path().join("profiles").join("identity.toml");
        if chain == Caip2::Mainnet {
            let body = std::fs::read_to_string(&path)
                .unwrap()
                .lines()
                .filter(|l| !l.starts_with("rpc_url ="))
                .collect::<Vec<_>>()
                .join("\n");
            std::fs::write(&path, body).unwrap();
        }
        let _overlay = EnvGuard::set("STELLAR_AGENT_PROFILE".into(), "another");
        let _audit_overlay = EnvGuard::set("STELLAR_AGENT_AUDIT_LOG_PATH".into(), "/ignored");
        let (envelope, display) = accept_with_preview("identity", protected).await;
        assert!(envelope.ok, "{}", serde_json::to_string(&envelope).unwrap());
        assert!(
            display.contains("identity")
                && display.contains("Signer: unenrolled")
                && display.contains("Halt state: running")
        );
        assert!(display.contains(&format!("Network: {chain}")));
        assert!(display.contains(&format!(
            "Protections: {}",
            fixture.profile.protection_requirements().setting()
        )));
        for item in [
            path.clone(),
            fixture.home.path().join("counterparty").join("identity"),
        ] {
            assert!(
                display
                    .lines()
                    .any(|line| line == format!("Delete: {}", item.display())),
                "{display}"
            );
        }
        let signer = coordinate_label(&fixture.profile.mcp_signer_default);
        assert_eq!(display.contains(&format!("Delete: {signer}")), seeded);
        let temporary = format!(
            "temporary files that name no profile, in {}: profiles, policies, passkeys, approvals, \
             operator-approval-credentials, receipts, mpp, remote-approval-tls, audit",
            fixture.home.path().display()
        );
        assert_eq!(
            envelope.data.as_ref().unwrap().unlocatable,
            std::slice::from_ref(&temporary)
        );
        assert_eq!(
            display
                .lines()
                .filter(|line| line.starts_with("Not removed: "))
                .collect::<Vec<_>>(),
            [format!("Not removed: {temporary}")]
        );
        assert!(!display.contains("Cannot locate:"));
        assert!(display.contains("Stop every MCP server"));
        assert!(!display.contains("signer seed") && !display.contains("does not hold"));
        assert!(!display.contains("replaced earlier"), "{display}");
        let data = envelope.data.unwrap();
        assert_eq!(data.removed.contains(&signer), seeded);
        assert!(data.not_found.is_empty());
        assert!(!path.exists());
    }
}

#[tokio::test]
#[serial_test::serial]
async fn unknown_documents_and_missing_or_unsafe_names_refuse_without_mutations() {
    for change in [
        "version",
        "name",
        "sibling",
        "carrier",
        "binding",
        "missing",
        "traversal",
    ] {
        let fixture = Fixture::new("refuse", Caip2::Testnet, false);
        let _tty = test_tty(true, true);
        let dir = fixture.home.path().join("profiles");
        let path = dir.join("refuse.toml");
        match change {
            "version" => {
                let text = std::fs::read_to_string(&path)
                    .unwrap()
                    .replace("version = 2", "version = 1");
                std::fs::write(&path, text).unwrap();
            }
            "name" => {
                let text = std::fs::read_to_string(&path)
                    .unwrap()
                    .replace("stellar-agent-owner-refuse", "stellar-agent-owner-other");
                std::fs::write(&path, text).unwrap();
            }
            "sibling" => std::fs::write(dir.join("other.toml"), "not toml").unwrap(),
            "carrier" => seed(
                &AuditKeyringEntries::for_path_digest(
                    &fixture.profile.audit_log_hash_chain_key_id,
                    &log_path_sha256(&fixture.profile.audit_log_path),
                )
                .carrier_record,
                "corrupt",
            ),
            "binding" => seed(&KeyringEntryRef::default_audit_binding("refuse"), "corrupt"),
            _ => {}
        }
        let before = tree(fixture.home.path());
        let mutations = keyring_mock::record_mutations().unwrap();
        let name = match change {
            "missing" => "absent",
            "traversal" => "../bad",
            _ => "refuse",
        };
        let envelope = refuse_before_prompt(name, false).await;
        assert!(!envelope.ok, "{change}");
        assert_eq!(tree(fixture.home.path()), before);
        assert!(mutations.mutations().is_empty());
    }
}

/// The answer of a profile with few files lists what the preview announced,
/// and none of the other locations the inventory covers.
#[tokio::test]
#[serial_test::serial]
async fn removed_lists_only_what_was_there() {
    let fixture = Fixture::new("few", Caip2::Testnet, false);
    let halt = fixture.home.path().join("profiles").join("few.halt");
    std::fs::write(&halt, b"owned fixture").unwrap();
    let _tty = test_tty(true, true);
    let (envelope, preview) = accept_with_preview("few", false).await;
    let mut removed = envelope.data.unwrap().removed;
    let mut announced: Vec<_> = preview
        .lines()
        .filter_map(|line| line.strip_prefix("Delete: "))
        .collect();
    removed.sort();
    announced.sort_unstable();
    assert_eq!(removed, announced, "{preview}");
    assert!(removed.contains(&halt.display().to_string()), "{removed:?}");
}

#[tokio::test]
#[serial_test::serial]
async fn every_owned_resource_is_removed_including_staged_and_prior_generations() {
    let mut fixture = Fixture::new("owned", Caip2::Testnet, false);
    fixture.profile.policy_window_state_key_id = KeyringEntryRef::new("override-window", "window");
    fixture.profile.audit_log_hash_chain_key_id =
        KeyringEntryRef::new("stellar-agent-auditbinding-custom", "zz-root");
    loader::save_to_dir(
        "owned",
        &fixture.profile,
        &fixture.home.path().join("profiles"),
    )
    .unwrap();
    let provider = KeyringEntryRef::new("unshared-provider", "token");
    let path = fixture.home.path().join("profiles").join("owned.toml");
    let mut table: toml::Table = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    table.insert(
        "providers".into(),
        toml::Value::try_from(serde_json::json!({"primary":{"credential":provider}})).unwrap(),
    );
    std::fs::write(&path, toml::to_string(&table).unwrap()).unwrap();
    seed(&provider, "unshared");
    let (inventory, [current, prior]) = fixture.populate_with_prior_audit("owned");
    let _tty = test_tty(true, true);
    let mutations = keyring_mock::record_mutations().unwrap();
    let envelope = accept("owned", false).await;
    assert!(envelope.ok, "{}", serde_json::to_string(&envelope).unwrap());
    assert_entries_removed(&inventory.entries);
    for path in inventory
        .files
        .iter()
        .chain(&inventory.locks)
        .chain(&inventory.directories)
    {
        assert!(!path.exists(), "{}", path.display());
    }
    let deleted = mutations.mutations();
    let index = |entry: &KeyringEntryRef| {
        deleted
            .iter()
            .position(|m| {
                m.service == entry.service && m.account == entry.account && m.operation == "delete"
            })
            .unwrap()
    };
    assert!(
        index(&signer_identity_entry_ref(
            &fixture.profile.mcp_signer_default
        )) < index(&fixture.profile.mcp_signer_default)
    );
    for binding in [&current, &prior] {
        let key = &binding.audit_key;
        let companions = AuditKeyringEntries::for_path_digest(key, &binding.log_path_sha256);
        for generation in 0..=AUDIT_GENERATION + 1 {
            for entry in [
                outbox_generation_entry(&companions.outbox_state, generation),
                outbox_owner_entry(&companions.outbox_state, generation),
            ] {
                assert!(index(&entry) < index(&companions.carrier_record));
            }
        }
        assert!(index(&companions.carrier_record) < index(key));
        assert!(index(key) < index(&KeyringEntryRef::default_audit_binding("owned")));
    }
    assert!(
        envelope
            .data
            .unwrap()
            .unlocatable
            .iter()
            .any(|s| s.contains(&hex::encode(prior.log_path_sha256)))
    );
    assert!(matches!(
        raw(&provider).get_secret(),
        Err(keyring_core::Error::NoEntry)
    ));
}

#[tokio::test]
#[serial_test::serial]
async fn utf16_passwords_allow_deletion_of_prior_generations_and_keep_sibling_entries() {
    let fixture = Fixture::new("owned", Caip2::Testnet, false);
    let _store = keyring_mock::install_utf16().unwrap();
    let (inventory, _) = fixture.populate_with_prior_audit("owned");
    // One byte cannot form a UTF-16 code unit.
    const DAMAGED_NONCE: &[u8] = &[0xff];
    let nonce = &fixture.profile.mcp_nonce_key_alias;
    raw(nonce).set_secret(DAMAGED_NONCE).unwrap();
    assert_eq!(
        read_for_deletion(nonce)
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(DAMAGED_NONCE)
    );

    let sibling = fixture.sibling();
    let binding = AuditBinding::for_profile(&sibling);
    let mut kept = fixture.inventory("sibling", &sibling);
    seed_audit_log(&mut kept, &binding);
    seed_entries("sibling", &kept.entries);
    seed_binding("sibling", &binding);
    let before: Vec<_> = kept
        .entries
        .iter()
        .map(|entry| raw(entry).get_secret().unwrap())
        .collect();

    let _tty = test_tty(true, true);
    let result = accept("owned", false).await;
    assert!(result.ok, "{:?}", result.error);
    assert!(
        !result
            .data
            .unwrap()
            .kept_as_shared
            .iter()
            .any(|item| item.user.contains("undetermined"))
    );
    assert_entries_removed(&inventory.entries);
    for (entry, value) in kept.entries.iter().zip(before) {
        assert!(
            raw(entry).get_secret().unwrap() == value,
            "{}",
            coordinate_label(entry)
        );
    }
}

#[tokio::test]
#[serial_test::serial]
async fn interrupted_stages_resume_and_pending_record_blocks_load_save_and_synthesis() {
    for name in ["resume", "default"] {
        for stage in ["record", "document", "entry", "file", "lock", "directory"] {
            let mut fixture = Fixture::new(name, Caip2::Testnet, false);
            let signer = fixture.enroll(name);
            let inventory = fixture.populate(name);
            let _tty = test_tty(true, true);
            let interrupted = execute(
                name,
                false,
                &mut Vec::new(),
                || async { Ok(Some(name.into())) },
                std::future::pending(),
                |point| {
                    if point == stage {
                        Err(ValidationError::ProfileDeleteIo.into())
                    } else {
                        Ok(())
                    }
                },
            )
            .await;
            assert!(!interrupted.ok, "{stage}");
            let entries_deleted = ["file", "lock", "directory"].contains(&stage);
            let data = interrupted.data.unwrap();
            assert_eq!(data.removed.contains(&signer), entries_deleted, "{stage}");
            assert!(data.not_found.is_empty(), "{stage}");
            let dir = fixture.home.path().join("profiles");
            assert!(dir.join(format!("{name}.delete.json")).exists());
            assert_eq!(
                dir.join(format!("{name}.toml")).exists(),
                stage == "record",
                "{stage}"
            );
            let selected = stellar_agent_core::profile::resolve_profile_name(Some(name));
            let mcp_error =
                stellar_agent_mcp::transport::load_selected_profile(&selected).unwrap_err();
            assert_eq!(
                mcp_error.to_validation_error().code(),
                "profile.deletion_pending"
            );

            assert_eq!(
                loader::load_from_dir(name, &dir, None)
                    .unwrap_err()
                    .to_validation_error()
                    .code(),
                "profile.deletion_pending"
            );
            assert_eq!(
                loader::read_protections_on_disk(name, &dir)
                    .unwrap_err()
                    .to_validation_error()
                    .code(),
                "profile.deletion_pending"
            );
            assert_eq!(
                loader::read_rpc_endpoints_on_disk(name, &dir)
                    .err()
                    .unwrap()
                    .to_validation_error()
                    .code(),
                "profile.deletion_pending"
            );
            assert_eq!(
                loader::check_provider_credential_for_write_in_dir(
                    name,
                    &dir,
                    &fixture.profile,
                    ProviderRole::Primary,
                    &KeyringEntryRef::default_rpc_credential(name, ProviderRole::Primary),
                    &RpcCredentialPlacement::Header {
                        name: "X-Key".into()
                    },
                )
                .unwrap_err()
                .to_validation_error()
                .code(),
                "profile.deletion_pending"
            );
            assert!(loader::save_to_dir(name, &fixture.profile, &dir).is_err());
            assert!(loader::save_new_to_dir(name, &fixture.profile, &dir).is_err());
            if name == "default" {
                assert_eq!(
                    loader::load_default_or_testnet_fallback_from_dir(&dir)
                        .unwrap_err()
                        .to_validation_error()
                        .code(),
                    "profile.deletion_pending"
                );
                let selected = stellar_agent_core::profile::ResolvedProfileName {
                    name: name.into(),
                    source: stellar_agent_core::profile::ProfileNameSource::Default,
                };
                let error = crate::common::profile_access::load_profile_or_synthesize_testnet_with(
                    &selected,
                    |_| Err(loader::ProfileLoadError::NotFound),
                )
                .unwrap_err();
                let mcp_error =
                    stellar_agent_mcp::transport::load_selected_profile(&selected).unwrap_err();
                assert_eq!(
                    mcp_error.to_validation_error().code(),
                    "profile.deletion_pending"
                );
                assert!(error.requires_refusal());
                assert_eq!(error.code(), "profile.deletion_pending");
            }
            let (envelope, preview) = accept_with_preview(name, false).await;
            assert!(
                envelope.ok,
                "{name} {stage}: {}",
                serde_json::to_string(&envelope).unwrap()
            );
            assert_eq!(
                preview.contains("An earlier interrupted run may have removed it"),
                entries_deleted,
                "{stage}: {preview}"
            );
            assert!(!preview.contains("cancel and"), "{stage}: {preview}");
            let data = envelope.data.unwrap();
            assert_eq!(data.removed.contains(&signer), !entries_deleted, "{stage}");
            assert_eq!(data.not_found.contains(&signer), entries_deleted, "{stage}");
            let document = dir.join(format!("{name}.toml"));
            assert_eq!(
                data.removed.contains(&document.display().to_string()),
                stage == "record",
                "{stage}: only the run that removed the document lists it"
            );
            assert!(!dir.join(format!("{name}.delete.json")).exists());
            assert_entries_removed(&inventory.entries);
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn delete_failure_is_classified_and_resume_removes_reappearing_entries() {
    for persistent in [false, true] {
        let mut fixture = Fixture::new("retry", Caip2::Testnet, false);
        let signer = fixture.enroll("retry");
        let key = fixture.profile.mcp_nonce_key_alias.clone();
        let reads = Arc::new(AtomicUsize::new(0));
        let observed_reads = reads.clone();
        keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
            &key.service,
            &key.account,
            Arc::new(move || {
                observed_reads.fetch_add(1, Ordering::SeqCst);
            }),
        )])
        .unwrap();
        fixture.populate("retry");
        raw(&fixture.profile.mcp_signer_default)
            .delete_credential()
            .unwrap();
        let entry = raw(&key);
        let count = Arc::new(AtomicUsize::new(0));
        let observed = count.clone();
        keyring_mock::after_delete(
            &key.service,
            &key.account,
            Arc::new(move || {
                let n = observed.fetch_add(1, Ordering::SeqCst);
                if n == 0 || (persistent && n == 1) {
                    entry.set_password("reappeared").unwrap();
                }
            }),
        )
        .unwrap();
        keyring_mock::inject_delete_error(
            &key.service,
            &key.account,
            keyring_core::Error::NoStorageAccess(Box::new(io::Error::other("fixture"))),
        )
        .unwrap();
        let mutations = keyring_mock::record_mutations().unwrap();
        let _tty = test_tty(true, true);
        let failed = accept("retry", false).await;
        assert_eq!(code(&failed), "auth.keyring_platform_error");
        assert!(failed.error.as_ref().unwrap().message.contains("delete"));
        // The nonce key precedes the signer, which this run therefore never tried.
        assert!(failed.data.unwrap().not_found.is_empty());
        assert!(
            mutations
                .mutations()
                .iter()
                .any(|m| m.operation == "delete")
        );
        reads.store(0, Ordering::SeqCst);
        let resumed = accept("retry", false).await;
        let data = resumed.data.as_ref().unwrap();
        assert_eq!(data.not_found, std::slice::from_ref(&signer));
        assert!(!data.removed.contains(&signer));
        if persistent {
            assert_eq!(reads.load(Ordering::SeqCst), 3);
            assert_eq!(code(&resumed), "profile.delete_incomplete");
            assert_eq!(data.still_present, [coordinate_label(&key)]);
            assert_eq!(
                data.removed
                    .iter()
                    .filter(|item| **item == coordinate_label(&key))
                    .count(),
                1
            );
            assert!(
                fixture
                    .home
                    .path()
                    .join("profiles")
                    .join("retry.delete.json")
                    .exists()
            );
            let returned = execute(
                "retry",
                false,
                &mut Vec::new(),
                || async { Ok(Some("retry".into())) },
                std::future::pending(),
                |stage| {
                    if stage == "file" {
                        seed(
                            &fixture.profile.mcp_signer_default,
                            "written between passes",
                        );
                    }
                    Ok(())
                },
            )
            .await;
            assert!(returned.ok, "{}", serde_json::to_string(&returned).unwrap());
            let data = returned.data.unwrap();
            assert!(data.removed.contains(&signer) && data.not_found.is_empty());
        } else {
            assert!(resumed.ok, "{}", serde_json::to_string(&resumed).unwrap());
        }
        assert!(matches!(
            raw(&key).get_secret(),
            Err(keyring_core::Error::NoEntry)
        ));
    }
}

#[tokio::test]
#[serial_test::serial]
async fn sharing_retains_provider_cross_fields_defaults_installation_audit_and_colliding_stems() {
    let mut fixture = Fixture::new("a.b", Caip2::Testnet, false);
    fixture.profile.attestation_key_id = KeyringEntryRef::default_attestation_key("default");
    fixture.profile.counterparty_cache_key_id = KeyringEntryRef::default_signer("default");
    fixture.profile.mcp_nonce_key_alias = KeyringEntryRef::new("stellar-agent-nonce", "default");
    fixture.profile.pool_master_key_id = Some(KeyringEntryRef::toolset_pin_key());
    let dir = fixture.home.path().join("profiles");
    let signer = fixture.enroll("a.b");
    let provider = KeyringEntryRef::new("shared-provider", "token");
    let add_provider = |name: &str, role: &str| {
        let path = dir.join(format!("{name}.toml"));
        let mut table: toml::Table =
            toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        table.insert(
            "providers".into(),
            toml::Value::try_from(serde_json::json!({role:{"credential":provider}})).unwrap(),
        );
        std::fs::write(path, toml::to_string(&table).unwrap()).unwrap();
    };
    add_provider("a.b", "primary");
    let mut sibling = Profile::builder_testnet_named(
        "a_b",
        "sibling-signer",
        "default",
        "sibling-nonce",
        "default",
    )
    .with_noop_engine()
    .build();
    sibling.mcp_signer_default = fixture.profile.mcp_signer_default.clone();
    sibling.audit_log_path = fixture.profile.audit_log_path.clone();
    sibling.policy_window_state_key_id = fixture.profile.policy_window_state_key_id.clone();
    loader::save_to_dir("a_b", &sibling, &dir).unwrap();
    add_provider("a_b", "oracle");
    let inventory = fixture.populate("a.b");
    seed(&provider, "shared");
    let installation = fixture.home.path().join("networks.toml");
    std::fs::write(&installation, "installation").unwrap();
    let _tty = test_tty(true, true);
    let (envelope, preview) = accept_with_preview("a.b", false).await;
    assert!(envelope.ok, "{}", serde_json::to_string(&envelope).unwrap());
    assert!(preview.contains(&format!("Keep: {signer} (used by a_b)")));
    assert!(!preview.contains("signer seed") && !preview.contains("does not hold"));
    assert!(preview.contains(REPLACED_KEY_LINE), "{preview}");
    for key in [
        &fixture.profile.mcp_signer_default,
        &provider,
        &fixture.profile.attestation_key_id,
        &fixture.profile.mcp_nonce_key_alias,
        &KeyringEntryRef::toolset_pin_key(),
    ] {
        assert!(raw(key).get_secret().is_ok(), "{}", coordinate_label(key));
    }
    assert_eq!(
        std::fs::read(&fixture.profile.audit_log_path).unwrap(),
        b"owned fixture"
    );
    assert!(default_policy_window_state_path_for("a.b").exists());
    for path in inventory.audit_files {
        assert!(path.exists(), "{}", path.display());
    }
    assert!(installation.exists());
    let data = envelope.data.unwrap();
    assert!(!data.removed.contains(&signer) && data.not_found.is_empty());
    for user in [
        "installation",
        "synthesized CLI default",
        "synthesized MCP default",
        "a_b",
    ] {
        assert!(
            data.kept_as_shared.iter().any(|item| item.user == user),
            "{user}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn explicit_tls_references_preserve_direct_symlinked_parent_leaf_and_hardlinks() {
    for spelling in [
        "direct",
        "parent",
        "leaf",
        "hard",
        "unreadable",
        "dependent",
    ] {
        let fixture = Fixture::new("tls", Caip2::Testnet, false);
        fixture.populate("tls");
        let root = fixture.home.path();
        let dir = root.join("profiles");
        let (mut cert, key) = generated_tls_paths(root, "tls");
        if spelling == "dependent" {
            cert = root.join("approvals").join("tls.toml");
        }
        let reference = match spelling {
            "parent" => {
                std::os::unix::fs::symlink(cert.parent().unwrap(), root.join("tls-alias")).unwrap();
                root.join("tls-alias/tls-cert.pem")
            }
            "leaf" | "unreadable" => {
                let path = root.join("cert-alias");
                std::os::unix::fs::symlink(&cert, &path).unwrap();
                path
            }
            "hard" => {
                let path = root.join("cert-alias");
                std::fs::hard_link(&cert, &path).unwrap();
                path
            }
            _ => cert.clone(),
        };
        let sibling = Profile::builder_testnet_named(
            "sibling",
            "other-signer",
            "default",
            "other-nonce",
            "default",
        )
        .with_noop_engine()
        .build();
        loader::save_to_dir("sibling", &sibling, &dir).unwrap();
        let path = dir.join("sibling.toml");
        let mut table: toml::Table =
            toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        table.insert(
            "remote_approval".into(),
            toml::Value::try_from(serde_json::json!({"cert_path":reference,"key_path":key}))
                .unwrap(),
        );
        std::fs::write(path, toml::to_string(&table).unwrap()).unwrap();
        if spelling == "unreadable" {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert!(file_identity_matches(&cert, &root.join("cert-alias")).unwrap());
        }
        let _tty = test_tty(true, true);
        let envelope = accept("tls", false).await;
        assert!(
            envelope.ok,
            "{spelling}: {}",
            serde_json::to_string(&envelope).unwrap()
        );
        assert!(cert.exists() && key.exists(), "{spelling}");
        if spelling == "unreadable" {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(
                envelope
                    .data
                    .as_ref()
                    .unwrap()
                    .kept_as_shared
                    .iter()
                    .any(|i| i.item == cert.display().to_string() && i.user == "sibling")
            );
        }
        if spelling == "dependent" {
            let lock = sidecar_path(&cert, ".lock");
            assert!(lock.exists());
            assert!(
                envelope
                    .data
                    .as_ref()
                    .unwrap()
                    .kept_as_shared
                    .iter()
                    .any(|kept| kept.item == lock.display().to_string()
                        && kept.user == "shared file")
            );
        }
        assert!(
            envelope
                .data
                .unwrap()
                .kept_as_shared
                .iter()
                .any(|i| i.user == "sibling")
        );
    }
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn external_tls_references_do_not_hide_owned_links() {
    for kind in ["loop", "reference", "exact", "exact-loop"] {
        let fixture = Fixture::new("tls", Caip2::Testnet, false);
        fixture.populate("tls");
        let root = fixture.home.path();
        let owned = root.join("policies").join("tls.toml");
        let external = root.join("external-cert");
        if matches!(kind, "loop" | "exact-loop") {
            std::fs::remove_file(&owned).unwrap();
            std::os::unix::fs::symlink(&owned, &owned).unwrap();
            if kind == "loop" {
                std::fs::write(&external, "external fixture").unwrap();
            }
        } else {
            fixture.replace_with_link(&owned);
            std::os::unix::fs::symlink(&owned, &external).unwrap();
        }
        let document = root.join("profiles").join("tls.toml");
        let mut table: toml::Table =
            toml::from_str(&std::fs::read_to_string(&document).unwrap()).unwrap();
        table.insert(
            "remote_approval".into(),
            toml::Value::try_from(
                serde_json::json!({"cert_path": if matches!(kind, "exact" | "exact-loop") { &owned } else { &external }}),
            )
            .unwrap(),
        );
        std::fs::write(&document, toml::to_string(&table).unwrap()).unwrap();
        Fixture::refuse_link(fixture.home.path(), "tls", "recorded location is a link").await;
    }
}

#[cfg(any(target_os = "macos", windows))]
#[tokio::test]
#[serial_test::serial]
async fn case_differing_in_root_audit_path_deletes() {
    let mut fixture = Fixture::new("case", Caip2::Testnet, false);
    fixture.populate("case");
    let audit = fixture.profile.audit_log_path.clone();
    fixture.profile.audit_log_path =
        Path::new(&fixture.home.path().to_string_lossy().to_uppercase())
            .join("audit")
            .join("CASE.jsonl");
    loader::save_to_dir(
        "case",
        &fixture.profile,
        &fixture.home.path().join("profiles"),
    )
    .unwrap();
    let _tty = test_tty(true, true);
    let result = accept("case", false).await;
    assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
    assert!(!audit.exists());
    assert!(result.data.unwrap().left_external.is_empty());
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn audit_root_refuses_before_scanning() {
    for spelling in ["normal", "canonical", "configured"] {
        let mut fixture = Fixture::new("root", Caip2::Testnet, false);
        let alias = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(alias.path(), alias.path().join("parent")).unwrap();
        std::os::unix::fs::symlink(fixture.home.path(), alias.path().join("wallet-link")).unwrap();
        let root = alias.path().join("parent").join("wallet-link").join("");
        fixture.profile.audit_log_path = if spelling == "configured" {
            root.clone()
        } else {
            fixture.home.path().canonicalize().unwrap()
        };
        loader::save_to_dir(
            "root",
            &fixture.profile,
            &fixture.home.path().join("profiles"),
        )
        .unwrap();
        let _home = EnvGuard::set(
            "STELLAR_AGENT_HOME".into(),
            if spelling == "normal" {
                fixture.home.path()
            } else {
                &root
            }
            .to_str()
            .unwrap(),
        );
        Fixture::refuse_link(
            fixture.home.path(),
            "root",
            "custom audit log path is inside the data root",
        )
        .await;
    }
}

#[tokio::test]
#[serial_test::serial]
async fn resume_refusals_decline_and_held_lock_preserve_the_matching_document() {
    for refusal in [
        "decline",
        "tty",
        "held",
        "held profile",
        "backend",
        "scope",
        "changed",
        "corrupt",
        "metadata",
        "outside",
        "protected",
    ] {
        let fixture = Fixture::new("resume", Caip2::Testnet, refusal == "protected");
        let inventory = fixture.populate("resume");
        let _tty = test_tty(true, true);
        let outcome = execute(
            "resume",
            refusal == "protected",
            &mut Vec::new(),
            || async { Ok(Some("resume".into())) },
            std::future::pending(),
            |stage| {
                if stage == "record" {
                    Err(ValidationError::ProfileDeleteIo.into())
                } else {
                    Ok(())
                }
            },
        )
        .await;
        assert!(!outcome.ok);
        let document = fixture.home.path().join("profiles").join("resume.toml");
        let record = fixture
            .home
            .path()
            .join("profiles")
            .join("resume.delete.json");
        let _backend = (refusal == "backend")
            .then(|| EnvGuard::set("STELLAR_AGENT_KEYRING_BACKEND".into(), "headless-env"));
        let _held =
            (refusal == "held").then(|| try_lock_existing(&inventory.locks[0]).unwrap().unwrap());
        let _held_profile = (refusal == "held profile").then(|| {
            loader::lock_profile_for_deletion("resume", document.parent().unwrap()).unwrap()
        });
        if refusal == "changed" {
            let body = std::fs::read_to_string(&document).unwrap();
            std::fs::write(&document, format!("{body}\n# changed\n")).unwrap();
        }
        if refusal == "corrupt" {
            std::fs::write(&record, "corrupt").unwrap();
        }
        if matches!(refusal, "scope" | "metadata" | "outside") {
            let mut metadata: DeletionRecord =
                serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
            match refusal {
                "scope" => {
                    metadata.storage_scope = Some(fixture.home.path().join("different-scope"))
                }
                "metadata" => metadata.document_sha256 = "invalid".into(),
                _ => metadata
                    .inventory
                    .files
                    .push(fixture.home.path().parent().unwrap().join("outside-file")),
            }
            std::fs::write(&record, serde_json::to_vec(&metadata).unwrap()).unwrap();
        }
        let before = tree(fixture.home.path());
        let mutations = keyring_mock::record_mutations().unwrap();
        let _tty = test_tty(refusal != "tty", true);
        let result = if matches!(refusal, "decline" | "held" | "held profile") {
            let mut stderr = Vec::new();
            execute(
                "resume",
                false,
                &mut stderr,
                || async {
                    Ok(Some(
                        if refusal == "decline" { "no" } else { "resume" }.into(),
                    ))
                },
                std::future::pending(),
                |_| Ok(()),
            )
            .await
        } else {
            refuse_before_prompt("resume", false).await
        };
        let expected = match refusal {
            "decline" => "profile.delete_canceled",
            "tty" => "profile.delete_interactive_required",
            "held" | "held profile" => "profile.delete_locked",
            "backend" | "scope" => "profile.delete_backend_mismatch",
            "changed" => "profile.delete_changed",
            "protected" => "profile.delete_requires_protected",
            _ => "profile.delete_record_invalid",
        };
        assert_eq!(code(&result), expected);
        assert!(document.exists());
        assert_eq!(tree(fixture.home.path()), before);
        assert!(mutations.mutations().is_empty());
    }
}

#[tokio::test]
#[serial_test::serial]
async fn sibling_adoption_while_prompt_waits_or_before_resume_preserves_the_credential() {
    for resume in [false, true] {
        let fixture = Fixture::new("adopt", Caip2::Testnet, false);
        fixture.populate("adopt");
        let key = fixture.profile.attestation_key_id.clone();
        let dir = fixture.home.path().join("profiles");
        let _tty = test_tty(true, true);
        if resume {
            execute(
                "adopt",
                false,
                &mut Vec::new(),
                || async { Ok(Some("adopt".into())) },
                std::future::pending(),
                |stage| {
                    if stage == "document" {
                        Err(ValidationError::ProfileDeleteIo.into())
                    } else {
                        Ok(())
                    }
                },
            )
            .await;
        }
        let adopt = || {
            let mut sibling = Profile::builder_testnet_named(
                "new-user",
                "other-signer",
                "default",
                "other-nonce",
                "default",
            )
            .with_noop_engine()
            .build();
            sibling.attestation_key_id = key.clone();
            loader::save_to_dir("new-user", &sibling, &dir).unwrap();
        };
        if resume {
            adopt();
        }
        let result = execute(
            "adopt",
            false,
            &mut Vec::new(),
            || async {
                if !resume {
                    adopt();
                }
                Ok(Some("adopt".into()))
            },
            std::future::pending(),
            |_| Ok(()),
        )
        .await;
        assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
        assert!(raw(&key).get_secret().is_ok());
    }
}

#[tokio::test]
#[serial_test::serial]
async fn halt_state_is_displayed_without_blocking_deletion_and_external_files_stay() {
    for (malformed, audit_absent, tls_absent, audit_directory) in [
        (false, false, false, false),
        (true, false, false, false),
        (false, true, false, false),
        (false, false, true, false),
        (false, false, false, true),
    ] {
        let mut fixture = Fixture::new("halted", Caip2::Testnet, false);
        let outside = StateSandbox::new().unwrap();
        let outside_root = document_root(outside.path());
        let root = document_root(fixture.home.path());
        let external = if audit_absent {
            outside_root.join("absent-audit").join("external.jsonl")
        } else {
            outside_root.join("external.jsonl")
        };
        if !audit_absent {
            std::fs::write(&external, "external fixture").unwrap();
        }
        fixture.profile.audit_log_path = external.clone();
        loader::save_to_dir(
            "halted",
            &fixture.profile,
            &fixture.home.path().join("profiles"),
        )
        .unwrap();
        let cert = if audit_directory {
            root.join("audit")
        } else if tls_absent {
            outside_root.join("absent").join("nested").join("cert")
        } else {
            root.join("remote-approval-tls").join("operator.pem")
        };
        if audit_directory {
            std::fs::create_dir(&cert).unwrap();
            std::fs::write(cert.join("unowned"), "unowned audit fixture").unwrap();
        } else if !tls_absent {
            std::fs::create_dir_all(cert.parent().unwrap()).unwrap();
            std::fs::write(&cert, "operator TLS fixture").unwrap();
        }
        let audit_before = audit_directory.then(|| tree(&cert));
        let document = fixture.home.path().join("profiles").join("halted.toml");
        let mut table: toml::Table =
            toml::from_str(&std::fs::read_to_string(&document).unwrap()).unwrap();
        table.insert(
            "remote_approval".into(),
            toml::Value::try_from(serde_json::json!({"cert_path":cert, "key_path":cert})).unwrap(),
        );
        std::fs::write(&document, toml::to_string(&table).unwrap()).unwrap();
        let halt = fixture.home.path().join("profiles").join("halted.halt");
        if malformed {
            std::fs::write(&halt, b"invalid halt").unwrap();
        } else {
            let marker = stellar_agent_core::profile::halt::HaltMarker::new(
                "2026-01-01T00:00:00Z".to_owned(),
                Some("fixture".to_owned()),
            )
            .unwrap();
            stellar_agent_core::profile::halt::write_halt(fixture.home.path(), "halted", &marker)
                .unwrap();
        }
        let _tty = test_tty(true, true);
        let mut display = Vec::new();
        let result = execute(
            "halted",
            false,
            &mut display,
            || async { Ok(Some("halted".into())) },
            std::future::pending(),
            |_| Ok(()),
        )
        .await;
        assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
        let display = String::from_utf8(display).unwrap();
        assert!(display.contains(&format!("Leave external: {}", external.display())));
        assert!(display.contains(&format!("Leave external: {}", cert.display())));
        assert_eq!(cert.exists(), !tls_absent);
        if let Some(before) = audit_before {
            assert_eq!(tree(&cert), before);
        }
        assert!(display.contains(if malformed {
            "Halt state: unreadable"
        } else {
            "Halt state: halted"
        }));
        if !audit_absent {
            assert_eq!(std::fs::read(&external).unwrap(), b"external fixture");
        }
        assert_eq!(
            display
                .matches(&format!("Leave external: {}", cert.display()))
                .count(),
            1
        );
        assert_eq!(
            result
                .data
                .as_ref()
                .unwrap()
                .left_external
                .iter()
                .filter(|path| **path == cert.display().to_string())
                .count(),
            1
        );
        assert!(
            result
                .data
                .unwrap()
                .left_external
                .contains(&external.display().to_string())
        );
    }
}

#[test]
fn deletion_defers_startup_advisory_and_never_resolves_a_profile_flag() {
    use clap::Parser as _;
    let cli =
        crate::Cli::try_parse_from(["stellar-agent", "profile", "delete", "default"]).unwrap();
    assert!(crate::defers_startup_advisory(&cli.command));
    assert_eq!(cli.command.profile_flag(), None);
    let result =
        crate::startup_advisory_for(&cli.command, |_, _| panic!("startup advisory must not run"));
    let _ = result;
}

#[test]
fn the_protected_flag_parses_beside_the_positional_name() {
    use clap::Parser as _;
    for (flags, protected) in [(&[][..], false), (&["--protected"][..], true)] {
        let argv = ["stellar-agent", "profile", "delete", "default"];
        let cli = crate::Cli::try_parse_from(argv.iter().chain(flags)).unwrap();
        let crate::Commands::Profile(profile) = cli.command else {
            panic!("the arguments name a profile command");
        };
        let crate::commands::profile::ProfileSubcommand::Delete(args) = profile.subcommand else {
            panic!("the arguments name the deletion");
        };
        assert_eq!((args.name.as_str(), args.protected), ("default", protected));
    }
}

#[tokio::test]
#[serial_test::serial]
async fn carrier_read_errors_and_excessive_generations_refuse_without_mutations() {
    for unreadable in [false, true] {
        let fixture = Fixture::new("carrier", Caip2::Testnet, false);
        let reference = AuditKeyringEntries::for_path_digest(
            &fixture.profile.audit_log_hash_chain_key_id,
            &log_path_sha256(&fixture.profile.audit_log_path),
        )
        .carrier_record;
        let record = CarrierRecord {
            boot: None,
            generation: 65_536,
            writer: stellar_agent_core::file_lock::FileIdentity::Unix { dev: 1, ino: 1 },
            drain: stellar_agent_core::file_lock::FileIdentity::Unix { dev: 1, ino: 2 },
            outbox_lock: stellar_agent_core::file_lock::FileIdentity::Unix { dev: 1, ino: 3 },
            retired: None,
        };
        seed(&reference, &record.to_keyring_value().unwrap());
        if unreadable {
            keyring_mock::inject_error(
                &reference.service,
                &reference.account,
                keyring_core::Error::NoStorageAccess(Box::new(io::Error::other("fixture"))),
            )
            .unwrap();
        }
        let mutations = keyring_mock::record_mutations().unwrap();
        let before = tree(fixture.home.path());
        let _tty = test_tty(true, true);
        let result = refuse_before_prompt("carrier", false).await;
        assert!(!result.ok);
        assert_eq!(tree(fixture.home.path()), before);
        assert!(mutations.mutations().is_empty());
        if unreadable {
            assert!(result.error.unwrap().message.contains("read"));
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn deletion_record_is_private_and_contains_no_document_text() {
    let mut fixture = Fixture::new("metadata", Caip2::Testnet, false);
    fixture.profile.rpc_url = "https://user:CREDMARKER7@rpc.example".to_owned();
    fixture.enroll("metadata");
    let _tty = test_tty(true, true);
    let mut preview = Vec::new();
    let result = execute(
        "metadata",
        false,
        &mut preview,
        || async { Ok(Some("metadata".into())) },
        std::future::pending(),
        |stage| {
            if stage == "record" {
                Err(ValidationError::ProfileDeleteIo.into())
            } else {
                Ok(())
            }
        },
    )
    .await;
    assert!(!result.ok);
    let path = fixture
        .home
        .path()
        .join("profiles")
        .join("metadata.delete.json");
    let bytes = std::fs::read_to_string(&path).unwrap();
    assert!(!bytes.contains("CREDMARKER7") && !bytes.contains("rpc_url"));
    let record: DeletionRecord = serde_json::from_str(&bytes).unwrap();
    assert_eq!(
        record.document_sha256,
        read_profile_ownership("metadata", &fixture.home.path().join("profiles"))
            .unwrap()
            .sha256
    );
    assert_eq!(record.chain, Caip2::Testnet);
    assert!(
        String::from_utf8(preview)
            .unwrap()
            .contains(&fixture.profile.mcp_signer_default.account)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn audit_leaf_links_refuse_when_owned_or_entering_the_root() {
    for (link_outside, dangling, trailing) in [
        (false, false, false),
        (false, true, false),
        (true, false, false),
        (true, true, false),
        (true, true, true),
    ] {
        let mut fixture = Fixture::new("external", Caip2::Testnet, false);
        let outside = StateSandbox::new().unwrap();
        let mut target = outside.path().join("ext.jsonl");
        std::fs::create_dir_all(fixture.profile.audit_log_path.parent().unwrap()).unwrap();
        if link_outside {
            std::mem::swap(&mut target, &mut fixture.profile.audit_log_path);
            target = target.with_file_name("custom.jsonl");
        }
        if !dangling {
            std::fs::write(&target, b"external fixture").unwrap();
        }
        std::os::unix::fs::symlink(&target, &fixture.profile.audit_log_path).unwrap();
        let sidecar = sidecar_path(&fixture.profile.audit_log_path, ".root_hmac");
        let lock = sidecar_path(&fixture.profile.audit_log_path, ".lock");
        std::fs::write(&sidecar, b"fixture tag").unwrap();
        std::fs::write(&lock, b"").unwrap();
        let link = fixture.profile.audit_log_path.clone();
        if trailing {
            fixture.profile.audit_log_path.as_mut_os_string().push("/");
        }
        loader::save_to_dir(
            "external",
            &fixture.profile,
            &fixture.home.path().join("profiles"),
        )
        .unwrap();
        let external_before = tree(outside.path());
        Fixture::refuse_link(
            fixture.home.path(),
            "external",
            if link_outside && dangling {
                "audit log path cannot be resolved"
            } else if link_outside {
                "custom audit log path is inside the data root"
            } else {
                "audit log path is a link"
            },
        )
        .await;
        assert!(sidecar.exists() && lock.exists());
        assert!(link.is_symlink());
        assert_eq!(tree(outside.path()), external_before);
        if dangling {
            assert!(!target.exists());
        } else {
            assert_eq!(std::fs::read(&target).unwrap(), b"external fixture");
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn unreadable_sibling_binding_keeps_undetermined_entries_but_not_prior_files() {
    let fixture = Fixture::new("unknown", Caip2::Testnet, false);
    fixture.populate("unknown");
    let sibling = Profile::builder_testnet_named(
        "sibling",
        "other-signer",
        "default",
        "other-nonce",
        "default",
    )
    .with_noop_engine()
    .build();
    loader::save_to_dir("sibling", &sibling, &fixture.home.path().join("profiles")).unwrap();
    seed(
        &KeyringEntryRef::default_audit_binding("sibling"),
        "unreadable binding",
    );
    let _tty = test_tty(true, true);
    let result = accept("unknown", false).await;
    assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
    assert!(
        raw(&fixture.profile.mcp_signer_default)
            .get_secret()
            .is_ok()
    );
    assert!(!fixture.profile.audit_log_path.exists());
    assert!(
        result
            .data
            .unwrap()
            .kept_as_shared
            .iter()
            .any(|item| item.user.contains("undetermined"))
    );
}

#[tokio::test]
#[serial_test::serial]
async fn provider_reference_keeps_window_coordinate_lock() {
    let fixture = Fixture::new("window-share", Caip2::Testnet, false);
    fixture.populate("window-share");
    let dir = fixture.home.path().join("profiles");
    let mut sibling: toml::Table = toml::from_str(
        &std::fs::read_to_string(dir.join("window-share.toml"))
            .unwrap()
            .replace("window-share", "consumer"),
    )
    .unwrap();
    sibling.insert(
        "providers".into(),
        toml::Value::try_from(serde_json::json!({
            "oracle": {"credential": fixture.profile.policy_window_state_key_id}
        }))
        .unwrap(),
    );
    std::fs::write(
        dir.join("consumer.toml"),
        toml::to_string(&sibling).unwrap(),
    )
    .unwrap();
    let lock = stellar_agent_core::policy::state_lock::window_lock_path(
        &default_policy_window_state_path_for("window-share"),
        &fixture.profile.policy_window_state_key_id,
    );
    let _tty = test_tty(true, true);
    let result = accept("window-share", false).await;
    assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
    assert!(
        raw(&fixture.profile.policy_window_state_key_id)
            .get_secret()
            .is_ok()
    );
    assert!(lock.exists());
    assert!(
        result
            .data
            .unwrap()
            .kept_as_shared
            .iter()
            .any(|kept| kept.item == lock.display().to_string() && kept.user == "consumer")
    );
}

#[tokio::test]
#[serial_test::serial]
async fn filesystem_delete_failures_keep_record_and_resume() {
    for stage in ["file", "lock", "directory"] {
        let fixture = Fixture::new("io-failure", Caip2::Testnet, false);
        let inventory = fixture.populate("io-failure");
        let target = match stage {
            "file" => fixture.home.path().join("receipts").join("io-failure.json"),
            "lock" => inventory.locks.last().unwrap().clone(),
            _ => inventory.directories[0].clone(),
        };
        let trigger = if stage == "file" { "document" } else { "lock" };
        let mut injected = false;
        let _tty = test_tty(true, true);
        let result = execute(
            "io-failure",
            false,
            &mut Vec::new(),
            || async { Ok(Some("io-failure".into())) },
            std::future::pending(),
            |point| {
                if point == trigger
                    && !injected
                    && (stage != "directory" || !target.join(".lock").exists())
                {
                    if stage == "directory" {
                        std::fs::remove_dir(&target).unwrap();
                        std::fs::write(&target, "wrong kind").unwrap();
                    } else {
                        std::fs::remove_file(&target).unwrap();
                        std::fs::create_dir(&target).unwrap();
                    }
                    injected = true;
                }
                Ok(())
            },
        )
        .await;
        assert!(injected, "{stage}");
        assert_eq!(code(&result), "profile.delete_io", "{stage}");
        assert!(!result.data.unwrap().removed.is_empty());
        let record = fixture
            .home
            .path()
            .join("profiles")
            .join("io-failure.delete.json");
        assert!(record.exists());
        if stage == "directory" {
            std::fs::remove_file(&target).unwrap();
            std::fs::create_dir(&target).unwrap();
        } else {
            std::fs::remove_dir(&target).unwrap();
            std::fs::write(&target, "retry").unwrap();
        }
        let resumed = accept("io-failure", false).await;
        assert!(
            resumed.ok,
            "{stage}: {}",
            serde_json::to_string(&resumed).unwrap()
        );
        assert!(!record.exists());
        assert!(!target.exists());
    }
}

#[tokio::test]
#[serial_test::serial]
async fn sibling_binding_keeps_prior_coordinates_without_protecting_prior_files_or_reading_carrier()
{
    let fixture = Fixture::new("binding-share", Caip2::Testnet, false);
    fixture.populate("binding-share");
    let sibling = fixture.sibling();
    let binding = AuditBinding::for_profile(&fixture.profile);
    let digest = binding.log_path_sha256;
    seed_binding("sibling", &binding);
    seed(
        &AuditKeyringEntries::for_path_digest(
            &sibling.audit_log_hash_chain_key_id,
            &log_path_sha256(&sibling.audit_log_path),
        )
        .carrier_record,
        "corrupt sibling carrier",
    );
    let companions =
        AuditKeyringEntries::for_path_digest(&fixture.profile.audit_log_hash_chain_key_id, &digest);
    let _tty = test_tty(true, true);
    let result = accept("binding-share", false).await;
    assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
    for key in [
        &fixture.profile.audit_log_hash_chain_key_id,
        &companions.outbox_state,
        &outbox_owner_entry(&companions.outbox_state, 0),
        &outbox_owner_entry(&companions.outbox_state, 1),
    ] {
        assert!(raw(key).get_secret().is_ok(), "{}", coordinate_label(key));
    }
    assert!(matches!(
        raw(&fixture.profile.mcp_signer_default).get_secret(),
        Err(keyring_core::Error::NoEntry)
    ));
    assert!(!fixture.profile.audit_log_path.exists());
    let data = result.data.unwrap();
    assert!(
        data.kept_as_shared
            .iter()
            .any(|kept| kept.user == "sibling")
    );
    assert!(
        !data
            .kept_as_shared
            .iter()
            .any(|kept| kept.user.contains("undetermined"))
    );
}

#[tokio::test]
#[serial_test::serial]
async fn unattributable_directory_and_audit_names_are_kept_and_reported() {
    for kind in ["file", "directory", "sibling"] {
        let fixture = Fixture::new("unattributed", Caip2::Testnet, false);
        let cache = fixture
            .home
            .path()
            .join("counterparty")
            .join("unattributed");
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::create_dir_all(fixture.profile.audit_log_path.parent().unwrap()).unwrap();
        if kind == "directory" {
            std::fs::create_dir_all(cache.join("unknown")).unwrap();
            std::fs::write(cache.join("unknown").join("item"), "unknown").unwrap();
        } else if kind == "file" {
            std::fs::write(&cache, "not a cache directory").unwrap();
        }
        let unknown = sidecar_path(&fixture.profile.audit_log_path, ".outbox.g1.2");
        std::fs::write(&unknown, "unattributable").unwrap();
        let unrelated = cache.parent().unwrap().join("sibling");
        if kind == "sibling" {
            fixture.sibling();
            std::fs::write(&unrelated, "not a cache directory").unwrap();
            let document =
                read_profile_ownership("sibling", &fixture.home.path().join("profiles")).unwrap();
            let inventory =
                profile_inventory(&document, fixture.home.path(), fixture.home.path(), None)
                    .unwrap();
            assert!(!inventory.locks.contains(&unrelated.join(".lock")));
            let owned = fixture
                .home
                .path()
                .join("profiles")
                .join("unattributed.toml");
            assert!(!path_identity_undetermined(
                &owned,
                &unrelated.join(".lock")
            ));
        }
        let _tty = test_tty(true, true);
        let result = accept("unattributed", false).await;
        assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
        assert!(
            !fixture
                .home
                .path()
                .join("profiles")
                .join("unattributed.toml")
                .exists()
        );
        if kind == "sibling" {
            assert!(unrelated.exists());
        } else {
            assert!(cache.exists());
        }
        assert!(unknown.exists());
        let data = result.data.unwrap();
        assert!(
            !data
                .kept_as_shared
                .iter()
                .any(|kept| kept.item == unrelated.display().to_string())
        );
        if kind == "file" {
            assert!(
                data.kept_as_shared
                    .iter()
                    .any(|kept| kept.user.contains("undetermined")
                        && kept.item == cache.display().to_string())
            );
        } else if kind == "directory" {
            assert!(cache.join("unknown").join("item").exists());
            assert!(
                data.unlocatable
                    .iter()
                    .any(|item| item.contains("unattributable cache item"))
            );
        }
        assert!(
            data.unlocatable
                .iter()
                .any(|item| item.contains(&unknown.display().to_string()))
        );
    }
}

#[tokio::test]
#[serial_test::serial]
async fn shared_profile_document_stays_blocked_until_its_reference_is_removed() {
    let fixture = Fixture::new("document", Caip2::Testnet, false);
    let dir = fixture.home.path().join("profiles");
    let document = dir.join("document.toml");
    let mut sibling = Profile::builder_testnet_named(
        "sibling",
        "sibling-signer",
        "default",
        "sibling-nonce",
        "default",
    )
    .with_noop_engine()
    .build();
    let sibling_audit_path = sibling.audit_log_path.clone();
    sibling.audit_log_path = document.clone();
    loader::save_to_dir("sibling", &sibling, &dir).unwrap();
    let _tty = test_tty(true, true);
    let result = accept("document", false).await;
    assert_eq!(code(&result), "profile.delete_incomplete");
    assert!(document.exists() && dir.join("document.delete.json").exists());
    assert!(
        result
            .data
            .unwrap()
            .kept_as_shared
            .iter()
            .any(|kept| kept.item == document.display().to_string() && kept.user == "sibling")
    );
    assert!(matches!(
        raw(&fixture.profile.mcp_signer_default).get_secret(),
        Err(keyring_core::Error::NoEntry)
    ));
    assert_eq!(
        loader::load_from_dir("document", &dir, None)
            .unwrap_err()
            .to_validation_error()
            .code(),
        "profile.deletion_pending"
    );
    sibling.audit_log_path = sibling_audit_path;
    loader::save_to_dir("sibling", &sibling, &dir).unwrap();
    let resumed = accept("document", false).await;
    assert!(resumed.ok, "{}", serde_json::to_string(&resumed).unwrap());
    assert!(!document.exists() && !dir.join("document.delete.json").exists());
    assert!(
        !resumed
            .data
            .unwrap()
            .kept_as_shared
            .iter()
            .any(|kept| kept.item == document.display().to_string())
    );
}

#[tokio::test]
#[serial_test::serial]
async fn sibling_auth_errors_preserve_fresh_and_resumed_deletions() {
    for sibling in ["sibling", "default"] {
        for resume in [false, true] {
            let fixture = Fixture::new("auth", Caip2::Testnet, false);
            let dir = fixture.home.path().join("profiles");
            if sibling != "default" {
                let other = Profile::builder_testnet_named(
                    sibling,
                    "other-signer",
                    "default",
                    "other-nonce",
                    "default",
                )
                .with_noop_engine()
                .build();
                loader::save_to_dir(sibling, &other, &dir).unwrap();
            }
            let _tty = test_tty(true, true);
            if resume {
                let stopped = execute(
                    "auth",
                    false,
                    &mut Vec::new(),
                    || async { Ok(Some("auth".into())) },
                    std::future::pending(),
                    |stage| {
                        if stage == "document" {
                            Err(ValidationError::ProfileDeleteIo.into())
                        } else {
                            Ok(())
                        }
                    },
                )
                .await;
                assert!(!stopped.ok);
            }
            let binding = KeyringEntryRef::default_audit_binding(sibling);
            keyring_mock::inject_error(
                &binding.service,
                &binding.account,
                keyring_core::Error::NoStorageAccess(Box::new(io::Error::other("unavailable"))),
            )
            .unwrap();
            let before = tree(fixture.home.path());
            let mutations = keyring_mock::record_mutations().unwrap();
            let result = refuse_before_prompt("auth", false).await;
            assert_eq!(code(&result), "auth.keyring_platform_error");
            assert_eq!(tree(fixture.home.path()), before);
            assert!(mutations.mutations().is_empty());
            assert!(
                raw(&fixture.profile.mcp_signer_default)
                    .get_secret()
                    .is_ok()
            );
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn confirmation_rechecks_document_and_leaves_locks_free_until_acceptance() {
    for changed in [false, true] {
        let fixture = Fixture::new("prompt", Caip2::Testnet, false);
        let inventory = fixture.populate("prompt");
        let path = fixture.home.path().join("profiles").join("prompt.toml");
        let mutations = keyring_mock::record_mutations().unwrap();
        let _tty = test_tty(true, true);
        let mut after_prompt = Vec::new();
        let result = execute(
            "prompt",
            false,
            &mut Vec::new(),
            || async {
                for path in &inventory.locks {
                    drop(try_lock_existing(path).unwrap().unwrap());
                }
                if changed {
                    let body = std::fs::read_to_string(&path).unwrap();
                    std::fs::write(&path, format!("{body}\n# changed during confirmation\n"))
                        .unwrap();
                }
                after_prompt = tree(fixture.home.path());
                Ok(Some(if changed { "prompt" } else { "no" }.into()))
            },
            std::future::pending(),
            |_| Ok(()),
        )
        .await;
        assert_eq!(
            code(&result),
            if changed {
                "profile.delete_changed"
            } else {
                "profile.delete_canceled"
            }
        );
        assert_eq!(tree(fixture.home.path()), after_prompt);
        assert!(mutations.mutations().is_empty());
    }
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn relative_audit_paths_resume_under_normal_and_symlinked_roots() {
    if let Some(stage) = std::env::var_os("PROFILE_DELETE_RESUME_TEST") {
        keyring_mock::install().unwrap();
        let _tty = test_tty(true, true);
        let stopping = stage == "stop";
        let configured = if stopping {
            Some(
                read_profile_ownership("paths", &canonical_data_root().unwrap().join("profiles"))
                    .unwrap()
                    .audit_path,
            )
        } else {
            None
        };
        let kept_before = if stopping {
            Vec::new()
        } else {
            let record: DeletionRecord = serde_json::from_slice(
                &std::fs::read(
                    canonical_data_root()
                        .unwrap()
                        .join("profiles")
                        .join("paths.delete.json"),
                )
                .unwrap(),
            )
            .unwrap();
            record
                .kept_as_shared
                .iter()
                .map(|kept| (kept.item.clone(), kept.user.clone()))
                .collect::<Vec<_>>()
        };
        let mut preview = Vec::new();
        let result = execute(
            "paths",
            false,
            &mut preview,
            || async { Ok(Some("paths".into())) },
            std::future::pending(),
            |stage| {
                if stopping && stage == "document" {
                    Err(ValidationError::ProfileDeleteIo.into())
                } else {
                    Ok(())
                }
            },
        )
        .await;
        assert_eq!(
            result.ok,
            !stopping,
            "{}",
            serde_json::to_string(&result).unwrap()
        );
        if stopping {
            assert_eq!(
                code(&result),
                "profile.delete_io",
                "{}",
                serde_json::to_string(&result).unwrap()
            );
        }
        let preview = String::from_utf8(preview).unwrap();
        let configured_root = canonical_data_root().unwrap();
        let canonical_root = configured_root.canonicalize().unwrap();
        if configured_root != canonical_root {
            assert!(
                !preview.contains(canonical_root.to_str().unwrap()),
                "{preview}"
            );
        }

        if let Some(configured) = configured {
            let configured = canonical_data_root()
                .unwrap()
                .join("audit")
                .join(configured.file_name().unwrap());
            assert!(
                preview.contains(&format!("Delete: {}\n", configured.display()))
                    || preview.contains(&format!("Keep: {} (", configured.display())),
                "{preview}"
            );
        } else {
            assert_eq!(
                result
                    .data
                    .unwrap()
                    .kept_as_shared
                    .iter()
                    .map(|kept| (kept.item.clone(), kept.user.clone()))
                    .collect::<Vec<_>>(),
                kept_before
            );
            for (item, user) in kept_before {
                assert!(
                    preview.contains(&format!("Keep: {item} (used by {user})")),
                    "{preview}"
                );
            }
        }
        return;
    }
    for linked_root in [false, true] {
        for spelling in ["relative", "bare", "unreadable"] {
            let mut fixture = Fixture::new("paths", Caip2::Testnet, false);
            let cwd = std::env::current_dir().unwrap();
            let alias = tempfile::tempdir_in(&cwd).unwrap();
            std::os::unix::fs::symlink(
                fixture.home.path().parent().unwrap(),
                alias.path().join("parent"),
            )
            .unwrap();
            let root = if linked_root {
                alias
                    .path()
                    .join("parent")
                    .join(fixture.home.path().file_name().unwrap())
            } else {
                fixture.home.path().to_owned()
            };
            let audit_dir = fixture.home.path().join("audit");
            std::fs::create_dir_all(&audit_dir).unwrap();
            fixture.profile.audit_log_path = if spelling != "relative" {
                PathBuf::from("paths.jsonl")
            } else {
                PathBuf::from("audit").join("paths.jsonl")
            };
            loader::save_to_dir(
                "paths",
                &fixture.profile,
                &fixture.home.path().join("profiles"),
            )
            .unwrap();
            let cert = fixture
                .home
                .path()
                .join("remote-approval-tls")
                .join("operator.pem");
            std::fs::create_dir_all(cert.parent().unwrap()).unwrap();
            std::fs::write(&cert, "operator TLS fixture").unwrap();
            let cert_reference = if spelling == "relative" {
                PathBuf::from("remote-approval-tls").join("operator.pem")
            } else {
                root.join("remote-approval-tls").join("operator.pem")
            };
            let document = fixture.home.path().join("profiles").join("paths.toml");
            let mut table: toml::Table =
                toml::from_str(&std::fs::read_to_string(&document).unwrap()).unwrap();
            table.insert(
                "remote_approval".into(),
                toml::Value::try_from(serde_json::json!({"cert_path":cert_reference})).unwrap(),
            );
            std::fs::write(&document, toml::to_string(&table).unwrap()).unwrap();
            let files = [
                "paths.jsonl",
                "paths.jsonl.20261220T000000",
                "paths.jsonl.outbox.g3",
            ];
            for file in files {
                std::fs::write(audit_dir.join(file), "audit fixture").unwrap();
            }
            if spelling == "unreadable" {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&audit_dir, std::fs::Permissions::from_mode(0o300))
                    .unwrap();
            }
            let other_cwd = tempfile::tempdir().unwrap();
            let _poison = EnvGuard::set(
                "STELLAR_AGENT_HOME".into(),
                other_cwd.path().to_str().unwrap(),
            );
            for stage in ["stop", "resume"] {
                let child = stellar_agent_test_support::cli_child::cli_command(
                std::env::current_exe().unwrap(),
                &root,
            )
            .unwrap()
            .args([
                "--exact",
                "commands::profile::delete::tests::relative_audit_paths_resume_under_normal_and_symlinked_roots",
                "--nocapture",
            ])
            .env("PROFILE_DELETE_RESUME_TEST", stage)
            .current_dir(if stage == "resume" {
                other_cwd.path()
            } else if spelling != "relative" {
                &audit_dir
            } else {
                &root
            })
            .output()
            .unwrap();
                assert!(
                    child.status.success(),
                    "{}\n{}",
                    String::from_utf8_lossy(&child.stdout),
                    String::from_utf8_lossy(&child.stderr)
                );
                if stage == "stop" {
                    let record: DeletionRecord = serde_json::from_slice(
                        &std::fs::read(
                            fixture
                                .home
                                .path()
                                .join("profiles")
                                .join("paths.delete.json"),
                        )
                        .unwrap(),
                    )
                    .unwrap();
                    assert_eq!(
                        record.external_tls,
                        [if cert_reference.is_absolute() {
                            cert_reference.clone()
                        } else {
                            normalized_path(&cert).unwrap().unwrap()
                        }]
                    );
                    assert_eq!(
                        record.inventory.audit_path,
                        Some(audit_dir.join("paths.jsonl"))
                    );
                    for file in files {
                        assert!(
                            if spelling == "unreadable" {
                                !record.inventory.files.contains(&audit_dir.join(file))
                            } else {
                                record.inventory.files.contains(&audit_dir.join(file))
                            },
                            "{spelling}: {file}"
                        );
                    }
                    assert!(
                    record
                        .inventory
                        .files
                        .iter()
                        .chain(&record.inventory.locks)
                        .chain(&record.inventory.directories)
                        .chain(&record.inventory.references)
                        .chain(&record.inventory.audit_files)
                        .all(|path| path.is_absolute() && path.starts_with(fixture.home.path()))
                );
                }
            }
            if spelling == "unreadable" {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&audit_dir, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
            assert!(cert.exists());
            for file in files {
                assert_eq!(
                    audit_dir.join(file).exists(),
                    spelling == "unreadable",
                    "{spelling}: {file}"
                );
            }
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn partial_reports_count_document_once_and_distinguish_io_recovery() {
    let fixture = Fixture::new("report", Caip2::Testnet, false);
    let inventory = fixture.populate("report");
    let _tty = test_tty(true, true);
    for mut writer in [render::FailingWriter::Write, render::FailingWriter::Flush] {
        let result = execute(
            "report",
            false,
            &mut writer,
            || async { Ok(Some("report".into())) },
            std::future::pending(),
            |_| Ok(()),
        )
        .await;
        assert_eq!(code(&result), "profile.delete_io");
        assert!(!result.error.unwrap().message.contains("resume"));
    }
    let document = fixture
        .home
        .path()
        .join("profiles")
        .join("report.toml")
        .display()
        .to_string();
    let files = std::cell::Cell::new(0);
    let result = execute(
        "report",
        false,
        &mut Vec::new(),
        || async { Ok(Some("report".into())) },
        std::future::pending(),
        |stage| {
            if stage == "file" {
                files.set(files.get() + 1);
            }
            if stage == "lock" {
                Err(ValidationError::ProfileDeleteIo.into())
            } else {
                Ok(())
            }
        },
    )
    .await;
    assert_eq!(code(&result), "profile.delete_io");
    assert!(result.error.unwrap().message.contains("resume"));
    let removed = result.data.unwrap().removed;
    assert_eq!(removed.iter().filter(|item| **item == document).count(), 1);
    assert_eq!(files.get(), inventory.files.len() - 1);
    assert!(
        !fixture
            .home
            .path()
            .join("profiles")
            .join("report.toml")
            .exists()
    );
    assert!(accept("report", false).await.ok);
}

#[tokio::test]
#[serial_test::serial]
async fn installation_paths_and_non_pin_entries_stay_in_the_preview() {
    for (relative, service) in [
        ("networks.toml", TOOLSET_PIN_KEY_SERVICE),
        ("toolsets/registry", "x.stellar-agent-toolsets"),
        ("headless-keyring/store", TOOLSET_PIN_KEY_SERVICE),
        (TOOLSET_PIN_KEY_LOCK_FILE_NAME, TOOLSET_PIN_KEY_SERVICE),
        #[cfg(unix)]
        ("installation-alias/registry", TOOLSET_PIN_KEY_SERVICE),
    ] {
        let mut fixture = Fixture::new("installation", Caip2::Testnet, false);
        let installation_path = relative
            .split('/')
            .fold(fixture.home.path().to_owned(), |path, component| {
                path.join(component)
            });
        fixture.profile.mcp_nonce_key_alias = KeyringEntryRef::new(service, "another-entry");
        loader::save_to_dir(
            "installation",
            &fixture.profile,
            &fixture.home.path().join("profiles"),
        )
        .unwrap();
        std::fs::create_dir_all(installation_path.parent().unwrap()).unwrap();
        std::fs::write(&installation_path, "installation fixture").unwrap();
        #[cfg(unix)]
        if relative == "installation-alias/registry" {
            std::os::unix::fs::symlink(
                installation_path.parent().unwrap(),
                fixture.home.path().join("toolsets"),
            )
            .unwrap();
        }
        seed(&fixture.profile.mcp_nonce_key_alias, "installation fixture");
        let _tty = test_tty(true, true);
        let mut preview = Vec::new();
        let result = execute(
            "installation",
            false,
            &mut Vec::new(),
            || async { Ok(Some("installation".into())) },
            std::future::pending(),
            |stage| {
                if stage == "record" {
                    Err(ValidationError::ProfileDeleteIo.into())
                } else {
                    Ok(())
                }
            },
        )
        .await;
        assert!(!result.ok);
        let root = fixture.home.path().canonicalize().unwrap();
        let document = root.join("profiles").join("installation.toml");
        let record_path = document.with_extension("delete.json");
        let mut record: DeletionRecord =
            serde_json::from_slice(&std::fs::read(&record_path).unwrap()).unwrap();
        record
            .inventory
            .files
            .push(normalized_path(&installation_path).unwrap().unwrap());
        retain_shared(&mut record, &root, fixture.home.path(), &document).unwrap();
        let mut data = DeleteData::default();
        copy_report(&record, &mut data);
        show_preview(&mut record, &data, &root, false, &mut preview).unwrap();
        let result = accept("installation", false).await;
        assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
        assert_eq!(
            std::fs::read(&installation_path).unwrap(),
            b"installation fixture"
        );
        assert!(
            raw(&fixture.profile.mcp_nonce_key_alias)
                .get_secret()
                .is_ok()
        );
        let preview = String::from_utf8(preview).unwrap();
        for item in [
            installation_path.display().to_string(),
            coordinate_label(&fixture.profile.mcp_nonce_key_alias),
        ] {
            assert!(
                preview.contains(&format!("Keep: {item} (used by installation)")),
                "{preview}"
            );
        }
    }
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn symlinked_data_root_removes_document_before_entries() {
    for (shared_document, spelling) in [
        (false, "omitted"),
        (true, "configured"),
        (false, "canonical"),
    ] {
        let fixture = Fixture::new("rootlink", Caip2::Testnet, false);
        fixture.populate("rootlink");
        let alias = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(
            fixture.home.path().parent().unwrap(),
            alias.path().join("parent"),
        )
        .unwrap();
        let root = alias
            .path()
            .join("parent")
            .join(fixture.home.path().file_name().unwrap());
        let _home = EnvGuard::set("STELLAR_AGENT_HOME".into(), root.to_str().unwrap());
        assert_eq!(canonical_data_root().unwrap(), root);
        let profile_path = root.join("profiles").join("rootlink.toml");
        let mut table: toml::Table =
            toml::from_str(&std::fs::read_to_string(&profile_path).unwrap()).unwrap();
        if spelling == "omitted" {
            table.remove("audit_log_path");
        } else {
            table.insert(
                "audit_log_path".into(),
                toml::Value::String(
                    profile_state_path(
                        if spelling == "configured" {
                            &root
                        } else {
                            fixture.home.path()
                        },
                        "audit",
                        "rootlink",
                        "jsonl",
                    )
                    .display()
                    .to_string(),
                ),
            );
        }
        std::fs::write(&profile_path, toml::to_string(&table).unwrap()).unwrap();
        let mut audit_entries = ProfileInventory::default();
        expected_audit(
            &mut audit_entries,
            &fixture.profile.audit_log_hash_chain_key_id,
            &log_path_sha256(
                &read_profile_ownership("rootlink", &root.join("profiles"))
                    .unwrap()
                    .audit_path,
            ),
            0,
        );
        for entry in &audit_entries.entries {
            if !entry.account.ends_with("-carriers") {
                seed(entry, "configured root fixture");
            }
        }
        if shared_document {
            let mut sibling =
                Profile::builder_testnet_named("reader", "reader", "reader", "reader", "reader")
                    .with_noop_engine()
                    .build();
            sibling.audit_log_path = profile_path.clone();
            loader::save_to_dir("reader", &sibling, &root.join("profiles")).unwrap();
            let sibling_cache = root.join("reader-cache");
            std::fs::create_dir_all(&sibling_cache).unwrap();
            std::os::unix::fs::symlink(&sibling_cache, root.join("counterparty").join("reader"))
                .unwrap();
        }
        let cache = root.join("counterparty").join("rootlink");
        std::fs::create_dir_all(cache.join("unknown")).unwrap();
        let _tty = test_tty(true, true);
        let mut preview = Vec::new();
        let mutations = keyring_mock::record_mutations().unwrap();
        let result = execute(
            "rootlink",
            false,
            &mut preview,
            || async { Ok(Some("rootlink".into())) },
            std::future::pending(),
            |stage| {
                if stage == "document" {
                    Err(ValidationError::ProfileDeleteIo.into())
                } else {
                    Ok(())
                }
            },
        )
        .await;
        assert!(!result.ok);
        let document = fixture.home.path().join("profiles").join("rootlink.toml");
        assert_eq!(
            document.exists(),
            shared_document,
            "{}",
            serde_json::to_string(&result).unwrap()
        );
        let preview = String::from_utf8(preview).unwrap();
        assert!(
            !preview.contains(fixture.home.path().to_str().unwrap()),
            "{preview}"
        );
        assert!(preview.contains(&format!(
            "temporary files that name no profile, in {}: ",
            root.display()
        )));
        let data = result.data.unwrap();
        if shared_document {
            assert!(
                data.kept_as_shared
                    .iter()
                    .any(|kept| kept.item == profile_path.display().to_string())
            );
            assert!(
                data.still_present
                    .contains(&profile_path.display().to_string())
            );
        } else {
            assert!(data.removed.contains(&profile_path.display().to_string()));
        }
        assert!(mutations.mutations().is_empty());
        let record: DeletionRecord = serde_json::from_slice(
            &std::fs::read(root.join("profiles").join("rootlink.delete.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            record
                .inventory
                .files
                .iter()
                .filter(|path| **path == document)
                .count(),
            1
        );
        assert!(
            record
                .inventory
                .files
                .iter()
                .all(|path| path.starts_with(fixture.home.path()))
        );
        assert!(
            audit_entries
                .entries
                .iter()
                .all(|entry| record.inventory.entries.contains(entry))
        );
        if shared_document {
            std::fs::rename(alias.path().join("parent"), alias.path().join("detached")).unwrap();
            assert!(check_document(&record, &document, false).is_ok());
            std::fs::rename(alias.path().join("detached"), alias.path().join("parent")).unwrap();
            let incomplete = accept("rootlink", false).await;
            assert_eq!(code(&incomplete), "profile.delete_incomplete");
            assert!(
                incomplete
                    .data
                    .unwrap()
                    .still_present
                    .contains(&profile_path.display().to_string())
            );
            std::fs::remove_file(root.join("profiles").join("reader.toml")).unwrap();
        }
        let result = accept("rootlink", false).await;
        assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
        let data = result.data.unwrap();
        assert!(
            !data
                .kept_as_shared
                .iter()
                .any(|kept| kept.item == profile_path.display().to_string())
        );
        assert!(
            data.removed
                .iter()
                .all(|item| !item.starts_with(fixture.home.path().to_str().unwrap()))
        );
        assert!(data.unlocatable.contains(&format!(
            "unattributable directory contents: {}",
            cache.display()
        )));
        for entry in &audit_entries.entries {
            assert!(matches!(
                raw(entry).get_secret(),
                Err(keyring_core::Error::NoEntry)
            ));
        }
    }
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn audit_parent_components_refuse_before_resolution() {
    let mut fixture = Fixture::new("escape", Caip2::Testnet, false);
    let outside = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(outside.path().join("sub")).unwrap();
    let audit_dir = fixture.home.path().join("audit");
    std::fs::create_dir_all(&audit_dir).unwrap();
    std::os::unix::fs::symlink(outside.path().join("sub"), audit_dir.join("escape")).unwrap();
    fixture.profile.audit_log_path = audit_dir.join("escape").join("..").join("secret");
    loader::save_to_dir(
        "escape",
        &fixture.profile,
        &fixture.home.path().join("profiles"),
    )
    .unwrap();
    for path in [audit_dir.join("secret"), outside.path().join("secret")] {
        std::fs::write(path, b"unowned fixture").unwrap();
    }
    Fixture::refuse_link(
        fixture.home.path(),
        "escape",
        "audit log path is empty or holds a dot segment",
    )
    .await;
    for path in [audit_dir.join("secret"), outside.path().join("secret")] {
        assert_eq!(std::fs::read(path).unwrap(), b"unowned fixture");
    }
    for first in ["sub", "absent", "external"] {
        let mut fixture = Fixture::new("parents", Caip2::Testnet, false);
        let root = fixture.home.path();
        std::fs::create_dir_all(root.join("audit").join("sub")).unwrap();
        std::fs::create_dir_all(root.join("unowned")).unwrap();
        std::fs::write(root.join("unowned").join("p.jsonl"), "unowned").unwrap();
        std::os::unix::fs::symlink(root.join("unowned"), root.join("audit").join("link")).unwrap();
        fixture.profile.audit_log_path = if first == "external" {
            Path::new("..").join("ext").join("p.jsonl")
        } else {
            root.join("audit")
                .join(first)
                .join("..")
                .join("link")
                .join("p.jsonl")
        };
        loader::save_to_dir("parents", &fixture.profile, &root.join("profiles")).unwrap();
        Fixture::refuse_link(
            fixture.home.path(),
            "parents",
            "audit log path is empty or holds a dot segment",
        )
        .await;
    }
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn resume_rejects_changed_parents_symlink_leaves_and_nonlocations() {
    for change in [
        "parent",
        "leaf",
        "relative",
        "dot",
        "dotdot",
        "root",
        "record-link",
        "storage-relative",
        "storage-root",
        "storage-dot",
        "audit-files",
        "audit-path",
        "references",
        "configured-paths",
        "undetermined-directories",
    ] {
        let fixture = Fixture::new("recordpaths", Caip2::Testnet, false);
        fixture.populate("recordpaths");
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("recordpaths.jsonl");
        std::fs::write(&target, b"unowned fixture").unwrap();
        let _tty = test_tty(true, true);
        let result = execute(
            "recordpaths",
            false,
            &mut Vec::new(),
            || async { Ok(Some("recordpaths".into())) },
            std::future::pending(),
            |stage| {
                if stage == "record" {
                    Err(ValidationError::ProfileDeleteIo.into())
                } else {
                    Ok(())
                }
            },
        )
        .await;
        assert!(!result.ok);
        let root = fixture.home.path();
        let record_path = root.join("profiles").join("recordpaths.delete.json");
        let mut record: DeletionRecord =
            serde_json::from_slice(&std::fs::read(&record_path).unwrap()).unwrap();
        match change {
            "parent" => {
                std::fs::rename(root.join("audit"), root.join("held-audit")).unwrap();
                std::os::unix::fs::symlink(outside.path(), root.join("audit")).unwrap();
            }
            "leaf" => {
                std::fs::remove_file(&fixture.profile.audit_log_path).unwrap();
                std::os::unix::fs::symlink(&target, &fixture.profile.audit_log_path).unwrap();
            }
            "relative" => record
                .inventory
                .files
                .push(PathBuf::from("audit/recordpaths.jsonl")),
            "dot" => record
                .inventory
                .files
                .push(root.join("absent").join(".").join("recordpaths.jsonl")),
            "dotdot" => record.inventory.files.push(
                root.join("absent")
                    .join("..")
                    .join("audit")
                    .join("recordpaths.jsonl"),
            ),
            "root" => record.inventory.files.push(root.to_owned()),
            "storage-relative" => record.storage_scope = Some(PathBuf::from("headless-keyring")),
            "storage-root" => record.storage_scope = Some(root.to_owned()),
            "storage-dot" => {
                record.storage_scope = Some(root.join("absent").join(".").join("store"))
            }
            "audit-files" => record.inventory.audit_files.push(target.clone()),
            "audit-path" => record.inventory.audit_path = Some(target.clone()),
            "references" => record.inventory.references.push(target.clone()),
            "configured-paths" => {
                record
                    .inventory
                    .configured_paths
                    .insert(target.clone(), target.clone());
            }
            "undetermined-directories" => record
                .inventory
                .undetermined_directories
                .push(target.clone()),
            _ => {}
        }
        write_record(&record_path, &record).unwrap();
        if change == "record-link" {
            let held = root.join("held-record.json");
            std::fs::rename(&record_path, &held).unwrap();
            std::os::unix::fs::symlink(held, &record_path).unwrap();
        }
        let before = tree(root);
        let mutations = keyring_mock::record_mutations().unwrap();
        let result = refuse_before_prompt("recordpaths", false).await;
        let detail = match change {
            "parent" => Some("audit directory is a link"),
            "leaf" => Some("audit log path is a link"),
            "record-link" => Some("deletion record is a link"),
            _ => None,
        };
        assert_eq!(
            code(&result),
            if detail.is_some() {
                "profile.ownership_undetermined"
            } else {
                "profile.delete_record_invalid"
            },
            "{change}"
        );
        if let Some(detail) = detail {
            assert_eq!(
                result.error.unwrap().message,
                format!("profile ownership is undetermined: {detail}")
            );
        } else {
            assert_eq!(
                result.error.unwrap().message,
                "deletion record is invalid: deletion record contains an invalid file location"
            );
        }
        assert_eq!(tree(root), before);
        assert!(mutations.mutations().is_empty());
        assert_eq!(std::fs::read(&target).unwrap(), b"unowned fixture");
        assert!(record_path.symlink_metadata().is_ok());
        match change {
            "parent" => {
                std::fs::remove_file(root.join("audit")).unwrap();
                std::fs::rename(root.join("held-audit"), root.join("audit")).unwrap();
            }
            "leaf" => {
                std::fs::remove_file(&fixture.profile.audit_log_path).unwrap();
            }
            "record-link" => {
                std::fs::remove_file(&record_path).unwrap();
                std::fs::rename(root.join("held-record.json"), &record_path).unwrap();
            }
            _ => continue,
        }
        let resumed = accept("recordpaths", false).await;
        assert!(resumed.ok, "{}", serde_json::to_string(&resumed).unwrap());
        assert!(!record_path.exists());
    }
}

#[tokio::test]
#[serial_test::serial]
async fn absent_headless_directory_has_no_entries_to_delete() {
    let fixture = Fixture::new("headless", Caip2::Testnet, false);
    let storage = fixture.home.path().join("headless-keyring");
    let _store = fixture.headless_store();
    let _tty = test_tty(true, true);
    let before = tree(fixture.home.path());
    let declined = execute(
        "headless",
        false,
        &mut Vec::new(),
        || async { Ok(None) },
        std::future::pending(),
        |_| Ok(()),
    )
    .await;
    assert_eq!(code(&declined), "profile.delete_canceled");
    assert_eq!(tree(fixture.home.path()), before);
    let interrupted = execute(
        "headless",
        false,
        &mut Vec::new(),
        || async { Ok(Some("headless".into())) },
        std::future::pending(),
        |stage| {
            if stage == "record" {
                Err(ValidationError::ProfileDeleteIo.into())
            } else {
                Ok(())
            }
        },
    )
    .await;
    assert_eq!(code(&interrupted), "profile.delete_io");
    let record: DeletionRecord = serde_json::from_slice(
        &std::fs::read(
            fixture
                .home
                .path()
                .join("profiles")
                .join("headless.delete.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(record.storage_scope, normalized_path(&storage).unwrap());
    assert!(record.inventory.left_external.is_empty());
    assert!(record.inventory.audit_files.contains(&profile_state_path(
        &fixture.home.path().canonicalize().unwrap(),
        "audit",
        "headless",
        "jsonl"
    )));
    assert!(!storage.exists());
    let resumed = accept("headless", false).await;
    assert!(resumed.ok, "{}", serde_json::to_string(&resumed).unwrap());
    assert!(!storage.exists());
}

/// The line about a key that the deletion does not find.
const REPLACED_KEY_LINE: &str = "\nA payment key that you replaced earlier with enroll-signer stays \
     in the keyring under its own address. This command does not find it.\n";

#[tokio::test]
#[serial_test::serial]
async fn signer_in_another_store_is_not_found_and_stays() {
    let mut fixture = Fixture::new("elsewhere", Caip2::Testnet, false);
    let signer = fixture.enroll("elsewhere");
    let root = fixture.home.path().canonicalize().unwrap();
    let file = root
        .join(HEADLESS_STORAGE_DIRECTORY)
        .join(HEADLESS_STORAGE_FILES[0]);
    {
        let _store = fixture.headless_store();
        seed(
            &fixture.profile.mcp_signer_default,
            "synthetic headless fixture",
        );
    }
    let bytes = std::fs::read(&file).unwrap();
    let _tty = test_tty(true, true);
    let (result, preview) = accept_with_preview("elsewhere", false).await;
    assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
    let data = result.data.unwrap();
    assert_eq!(data.backend, "platform");
    assert_eq!(data.not_found, std::slice::from_ref(&signer));
    assert!(!data.removed.contains(&signer));
    let absent = coordinate_label(&fixture.profile.mcp_nonce_key_alias);
    let report = serde_json::to_string(&data).unwrap();
    assert!(!report.contains(&absent), "{report}");
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
    assert!(preview.contains("Keyring backend: platform"), "{preview}");
    assert!(
        preview.contains("The platform keyring backend does not hold the signer key"),
        "{preview}"
    );
    assert!(preview.contains(&file.display().to_string()), "{preview}");
    assert!(!preview.contains("signer seed"), "{preview}");
    assert!(preview.contains(REPLACED_KEY_LINE), "{preview}");

    #[cfg(unix)]
    for link in [file.as_path(), file.parent().unwrap()] {
        fixture.enroll("elsewhere");
        fixture.replace_with_link(link);
        let (result, preview) = accept_with_preview("elsewhere", false).await;
        assert_eq!(
            result.data.unwrap().not_found,
            std::slice::from_ref(&signer)
        );
        assert!(!preview.contains("store.keyring"), "{preview}");
        std::fs::remove_file(link).unwrap();
        std::fs::rename(root.join("unowned"), link).unwrap();
    }

    seed(
        &fixture.profile.mcp_signer_default,
        "synthetic platform fixture",
    );
    let store = fixture.headless_store();
    for held in [true, false] {
        fixture.enroll("elsewhere");
        let (result, preview) = accept_with_preview("elsewhere", false).await;
        assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
        let data = result.data.unwrap();
        assert_eq!(data.backend, "headless-env");
        assert_eq!(data.removed.contains(&signer), held);
        assert_eq!(data.not_found.contains(&signer), !held);
        assert!(
            preview.contains("Keyring backend: headless-env"),
            "{preview}"
        );
        assert_eq!(preview.contains("signer seed"), held, "{preview}");
        assert_eq!(preview.contains("does not hold"), !held, "{preview}");
        assert!(preview.contains(REPLACED_KEY_LINE), "{preview}");
        assert_eq!(
            preview.contains("cancel and unset STELLAR_AGENT_KEYRING_BACKEND"),
            !held,
            "{preview}"
        );
        assert!(!preview.contains("store.keyring"), "{preview}");
        assert!(
            read_for_deletion(&fixture.profile.mcp_signer_default)
                .unwrap()
                .is_none()
        );
    }
    drop(store);
    assert_eq!(
        raw(&fixture.profile.mcp_signer_default)
            .get_password()
            .unwrap(),
        "synthetic platform fixture"
    );
}

#[tokio::test]
#[serial_test::serial]
async fn absent_signer_is_told_apart_from_a_present_related_entry() {
    for outbox in [true, false] {
        let mut fixture = Fixture::new("related", Caip2::Testnet, false);
        let profile = &mut fixture.profile;
        let present = if outbox {
            let entry = AuditKeyringEntries::for_path_digest(
                &profile.audit_log_hash_chain_key_id,
                &log_path_sha256(&profile.audit_log_path),
            )
            .outbox_state;
            profile.mcp_signer_default = outbox_generation_entry(&entry, 7);
            entry
        } else {
            // Both entries have the same label.
            profile.mcp_signer_default = KeyringEntryRef::new("stellar-agent-nonce/a", "b");
            profile.mcp_nonce_key_alias = KeyringEntryRef::new("stellar-agent-nonce", "a/b");
            profile.mcp_nonce_key_alias.clone()
        };
        loader::save_to_dir(
            "related",
            &fixture.profile,
            &fixture.home.path().join("profiles"),
        )
        .unwrap();
        seed(&present, "owned fixture");
        let _tty = test_tty(true, true);
        let (result, preview) = accept_with_preview("related", false).await;
        assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
        let data = result.data.unwrap();
        assert!(data.removed.contains(&coordinate_label(&present)));
        assert_eq!(
            data.not_found,
            [coordinate_label(&fixture.profile.mcp_signer_default)]
        );
        assert!(preview.contains("does not hold"), "{preview}");
        assert!(!preview.contains("signer seed"), "{preview}");
    }
}

#[tokio::test]
#[serial_test::serial]
async fn signer_deleted_once_stays_removed_when_the_second_deletion_misses_it() {
    let mut fixture = Fixture::new("twice", Caip2::Testnet, false);
    let signer = fixture.enroll("twice");
    let key = &fixture.profile.mcp_signer_default;
    seed(key, "owned fixture");
    let _tty = test_tty(true, true);
    let mut returned = false;
    let result = execute(
        "twice",
        false,
        &mut Vec::new(),
        || async { Ok(Some("twice".into())) },
        std::future::pending(),
        |stage| {
            if stage == "file" {
                // The nonce key precedes the signer in the second pass.
                seed(&fixture.profile.mcp_nonce_key_alias, "returned");
                seed(key, "returned");
                returned = true;
            } else if stage == "entry" && std::mem::take(&mut returned) {
                raw(key).delete_credential().unwrap();
            }
            Ok(())
        },
    )
    .await;
    assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
    let data = result.data.unwrap();
    assert!(data.removed.contains(&signer));
    assert!(data.not_found.is_empty());
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn linked_counterparty_directory_refuses() {
    let fixture = Fixture::new("linked", Caip2::Testnet, false);
    fixture.populate("linked");
    let root = fixture.home.path();
    fixture.replace_with_link(&root.join("counterparty").join("linked"));
    Fixture::refuse_link(
        fixture.home.path(),
        "linked",
        "counterparty directory is a link",
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn linked_counterparty_parent_refuses() {
    let fixture = Fixture::new("linked", Caip2::Testnet, false);
    fixture.populate("linked");
    let root = fixture.home.path();
    fixture.replace_with_link(&root.join("counterparty"));
    Fixture::refuse_link(
        fixture.home.path(),
        "linked",
        "counterparty parent directory is a link",
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn linked_tls_directory_refuses() {
    let fixture = Fixture::new("linked", Caip2::Testnet, false);
    fixture.populate("linked");
    let root = fixture.home.path();
    fixture.replace_with_link(&root.join("remote-approval-tls"));
    Fixture::refuse_link(fixture.home.path(), "linked", "TLS directory is a link").await;
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn linked_generated_tls_file_refuses() {
    let fixture = Fixture::new("linked", Caip2::Testnet, false);
    fixture.populate("linked");
    let root = fixture.home.path();
    fixture.replace_with_link(&root.join("remote-approval-tls").join("linked-cert.pem"));
    Fixture::refuse_link(fixture.home.path(), "linked", "recorded location is a link").await;
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn linked_profiles_directory_refuses() {
    let fixture = Fixture::new("linked", Caip2::Testnet, false);
    fixture.populate("linked");
    let root = fixture.home.path();
    let link = root.join("profiles");
    fixture.replace_with_link(&link);
    Fixture::refuse_link(
        fixture.home.path(),
        "linked",
        "profiles directory is a link",
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn linked_profile_document_refuses() {
    let fixture = Fixture::new("linked", Caip2::Testnet, false);
    fixture.populate("linked");
    let root = fixture.home.path();
    let link = root.join("profiles").join("linked.toml");
    fixture.replace_with_link(&link);
    Fixture::refuse_link(fixture.home.path(), "linked", "profile document is a link").await;
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn linked_lock_file_refuses() {
    for (directory, file, detail) in [
        (
            "approvals",
            "linked.producer.lock",
            "recorded location is a link",
        ),
        ("profiles", "linked.profile.lock", "profile lock is a link"),
    ] {
        let fixture = Fixture::new("linked", Caip2::Testnet, false);
        fixture.populate("linked");
        let root = fixture.home.path();
        fixture.replace_with_link(&root.join(directory).join(file));
        Fixture::refuse_link(root, "linked", detail).await;
    }
}

/// Every stage of a deletion meets an editor. None brings a file back.
#[tokio::test]
#[serial_test::serial]
async fn an_editor_during_a_deletion_brings_no_file_back() {
    let fixture = Fixture::new("edited", Caip2::Testnet, false);
    fixture.populate("edited");
    let dir = fixture.home.path().join("profiles");
    let _tty = test_tty(true, true);
    let result = execute(
        "edited",
        false,
        &mut Vec::new(),
        || async { Ok(Some("edited".into())) },
        std::future::pending(),
        |stage| {
            let edit = loader::save_to_dir("edited", &fixture.profile, &dir);
            assert!(
                matches!(edit, Err(ProfileSaveError::DeletionPending(_))),
                "{stage}: {edit:?}"
            );
            Ok(())
        },
    )
    .await;
    assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
}

/// `a.b` and `a_b` share one profile lock. The deletion of one takes it and
/// leaves it for the other.
#[tokio::test]
#[serial_test::serial]
async fn a_shared_profile_lock_is_taken_and_stays() {
    let fixture = Fixture::new("a.b", Caip2::Testnet, false);
    let dir = fixture.home.path().join("profiles");
    let sibling = Profile::builder_testnet_named("a_b", "s", "default", "n", "default")
        .with_noop_engine()
        .build();
    loader::save_to_dir("a_b", &sibling, &dir).unwrap();
    let _tty = test_tty(true, true);

    let held = loader::lock_profile_for_deletion("a_b", &dir).unwrap();
    let refused = accept("a.b", false).await;
    assert_eq!(code(&refused), "profile.delete_locked");
    assert!(dir.join("a.b.toml").exists() && !dir.join("a.b.delete.json").exists());
    drop(held);

    let deleted = accept("a.b", false).await;
    assert!(deleted.ok, "{}", serde_json::to_string(&deleted).unwrap());
    assert!(!dir.join("a.b.toml").exists());
    assert!(loader::profile_lock_path(&dir, "a_b").exists());
}

/// A profile from before the lock has no lock file. The deletion creates one
/// and removes it again.
#[tokio::test]
#[serial_test::serial]
async fn a_deletion_leaves_no_profile_lock_behind_when_the_file_never_existed() {
    let fixture = Fixture::new("fresh", Caip2::Testnet, false);
    let dir = fixture.home.path().join("profiles");
    let lock = loader::profile_lock_path(&dir, "fresh");
    std::fs::remove_file(&lock).unwrap();
    let _tty = test_tty(true, true);
    let deleted = accept("fresh", false).await;
    assert!(deleted.ok, "{}", serde_json::to_string(&deleted).unwrap());
    assert!(!lock.exists());
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn linked_cache_file_refuses() {
    let fixture = Fixture::new("linked", Caip2::Testnet, false);
    fixture.populate("linked");
    let root = fixture.home.path();
    let link = root
        .join("counterparty")
        .join("linked")
        .join("example_org.toml.cache");
    fixture.replace_with_link(&link);
    Fixture::refuse_link(fixture.home.path(), "linked", "cache file is a link").await;
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn linked_audit_directory_refuses_only_for_default_audit() {
    for external in [false, true] {
        let fixture = Fixture::new("linked", Caip2::Testnet, false);
        fixture.populate("linked");
        let root = fixture.home.path();
        let link = root.join("audit");
        fixture.replace_with_link(&link);
        let document = root.join("profiles").join("linked.toml");
        let mut table: toml::Table =
            toml::from_str(&std::fs::read_to_string(&document).unwrap()).unwrap();
        let outside = tempfile::tempdir().unwrap();
        if external {
            table.insert(
                "audit_log_path".into(),
                toml::Value::try_from(outside.path().join("external.jsonl")).unwrap(),
            );
        } else {
            table.remove("audit_log_path");
        }
        std::fs::write(&document, toml::to_string(&table).unwrap()).unwrap();
        if external {
            let before = tree(&root.join("unowned"));
            let _tty = test_tty(true, true);
            let result = accept("linked", false).await;
            assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
            assert_eq!(tree(&root.join("unowned")), before);
            assert_eq!(std::fs::read_link(link).unwrap(), root.join("unowned"));
        } else {
            Fixture::refuse_link(root, "linked", "audit directory is a link").await;
        }
    }
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn dangling_audit_directory_refuses() {
    let fixture = Fixture::new("linked", Caip2::Testnet, false);
    fixture.populate("linked");
    let root = fixture.home.path();
    let link = root.join("audit");
    let target = root.join("unowned");
    std::fs::rename(&link, &target).unwrap();

    std::os::unix::fs::symlink(root.join("absent"), &link).unwrap();
    Fixture::refuse_link(fixture.home.path(), "linked", "audit directory is a link").await;
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn resume_checks_owned_directories_before_tls_resolution() {
    for (directory, detail) in [
        ("audit", "audit directory is a link"),
        ("headless-keyring", "headless storage directory is a link"),
    ] {
        let fixture = Fixture::new("linked", Caip2::Testnet, false);
        let root = fixture.home.path();
        let parent = root.join(directory);
        std::fs::create_dir(&parent).unwrap();
        let document = root.join("profiles").join("linked.toml");
        let mut table: toml::Table =
            toml::from_str(&std::fs::read_to_string(&document).unwrap()).unwrap();
        table.insert(
            "remote_approval".into(),
            toml::Value::try_from(serde_json::json!({"cert_path": parent.join("operator.pem")}))
                .unwrap(),
        );
        std::fs::write(&document, toml::to_string(&table).unwrap()).unwrap();
        let headless = directory == "headless-keyring";
        let _backend =
            headless.then(|| EnvGuard::set("STELLAR_AGENT_KEYRING_BACKEND".into(), "headless-env"));
        let _store = headless.then(|| fixture.headless_store());
        let _tty = test_tty(true, true);
        let interrupted = execute(
            "linked",
            false,
            &mut Vec::new(),
            || async { Ok(Some("linked".into())) },
            std::future::pending(),
            |stage| {
                if stage == "record" {
                    Err(ValidationError::ProfileDeleteIo.into())
                } else {
                    Ok(())
                }
            },
        )
        .await;
        assert_eq!(code(&interrupted), "profile.delete_io");
        assert!(document.with_extension("delete.json").exists());
        let _cleared = headless.then(keyring_mock::DefaultStoreGuard::cleared);
        std::fs::rename(&parent, root.join("unowned")).unwrap();
        std::os::unix::fs::symlink(root.join("absent"), &parent).unwrap();
        Fixture::refuse_link(root, "linked", detail).await;
    }
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn linked_audit_scan_entry_refuses() {
    let fixture = Fixture::new("linked", Caip2::Testnet, false);
    fixture.populate("linked");
    let root = fixture.home.path();
    let link = root.join("audit").join("linked.jsonl.outbox.g4");
    fixture.replace_with_link(&link);
    Fixture::refuse_link(fixture.home.path(), "linked", "audit entry is a link").await;
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn looping_policy_directory_refuses() {
    let fixture = Fixture::new("linked", Caip2::Testnet, false);
    let link = fixture.home.path().join("policy");
    std::os::unix::fs::symlink(&link, &link).unwrap();
    Fixture::refuse_link(fixture.home.path(), "linked", "policy directory is a link").await;
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn external_audit_parent_alias_into_root_refuses() {
    for kind in [
        "existing",
        "loop",
        "absent",
        "out-link",
        "configured-out-link",
    ] {
        let mut fixture = Fixture::new("linked", Caip2::Testnet, false);
        fixture.populate("linked");
        let alias = tempfile::tempdir().unwrap();
        let parent = alias.path().join("audit");
        std::os::unix::fs::symlink(
            if kind == "loop" {
                parent.clone()
            } else {
                fixture.home.path().join("audit")
            },
            &parent,
        )
        .unwrap();
        let configured_root = alias.path().join("configured-root");
        std::os::unix::fs::symlink(fixture.home.path(), &configured_root).unwrap();
        let configured_root = configured_root.join("");
        let _home = EnvGuard::set(
            "STELLAR_AGENT_HOME".into(),
            configured_root.to_str().unwrap(),
        );
        fixture.profile.audit_log_path = match kind {
            "absent" => parent.join("absent").join("custom.jsonl"),
            "out-link" | "configured-out-link" => {
                std::os::unix::fs::symlink(alias.path(), fixture.home.path().join("out-link"))
                    .unwrap();
                if kind == "out-link" {
                    fixture.home.path()
                } else {
                    &configured_root
                }
                .join("out-link")
                .join("custom.jsonl")
            }
            _ => parent.join("linked.jsonl"),
        };
        loader::save_to_dir(
            "linked",
            &fixture.profile,
            &fixture.home.path().join("profiles"),
        )
        .unwrap();
        let before = tree(alias.path());
        Fixture::refuse_link(
            fixture.home.path(),
            "linked",
            if kind == "loop" {
                "audit log path cannot be resolved"
            } else {
                "custom audit log path is inside the data root"
            },
        )
        .await;
        assert_eq!(tree(alias.path()), before);
    }
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn directory_link_after_prompt_refuses_before_record() {
    let fixture = Fixture::new("linked", Caip2::Testnet, false);
    fixture.populate("linked");
    let root = fixture.home.path();
    let mutations = keyring_mock::record_mutations().unwrap();
    let _tty = test_tty(true, true);
    let mut before = Vec::new();
    let result = execute(
        "linked",
        false,
        &mut Vec::new(),
        || async {
            std::fs::rename(root.join("audit"), root.join("unowned")).unwrap();
            std::os::unix::fs::symlink(root.join("unowned"), root.join("audit")).unwrap();
            before = tree(root);
            Ok(Some("linked".into()))
        },
        std::future::pending(),
        |_| Ok(()),
    )
    .await;
    assert_eq!(code(&result), "profile.ownership_undetermined");
    assert_eq!(
        result.error.unwrap().message,
        "profile ownership is undetermined: audit directory is a link"
    );
    assert_eq!(tree(root), before);
    assert!(mutations.mutations().is_empty());
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn linked_headless_storage_directory_refuses() {
    for registered in [true, false] {
        let fixture = Fixture::new("linked", Caip2::Testnet, false);
        let root = fixture.home.path();
        let storage = root.join("headless-keyring");
        std::fs::create_dir_all(&storage).unwrap();
        let _store = fixture.headless_store();
        seed(
            &fixture.profile.mcp_signer_default,
            "synthetic headless fixture",
        );
        if !registered {
            let carrier = AuditKeyringEntries::for_path_digest(
                &fixture.profile.audit_log_hash_chain_key_id,
                &log_path_sha256(&fixture.profile.audit_log_path),
            )
            .carrier_record;
            seed(
                &carrier,
                "invalid carrier must not be read before checking the link",
            );
        }
        drop(_store);
        let _backend = EnvGuard::set("STELLAR_AGENT_KEYRING_BACKEND".into(), "headless-env");
        let _key = EnvGuard::set(
            "STELLAR_AGENT_HEADLESS_KEYRING_KEY".into(),
            "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI",
        );
        let _store = if registered {
            fixture.headless_store()
        } else {
            keyring_mock::DefaultStoreGuard::cleared()
        };
        fixture.replace_with_link(&storage);
        if registered {
            Fixture::refuse_link(root, "linked", "headless storage directory is a link").await;
        } else {
            let before = tree(root);
            let _tty = test_tty(true, true);
            let result = refuse_before_prompt("linked", false).await;
            assert_eq!(code(&result), "profile.ownership_undetermined");
            assert_eq!(
                result.error.unwrap().message,
                "profile ownership is undetermined: headless storage directory is a link"
            );
            assert_eq!(tree(root), before);
            assert_eq!(
                &*read_for_deletion(&fixture.profile.mcp_signer_default)
                    .unwrap()
                    .unwrap(),
                b"synthetic headless fixture"
            );
        }
    }
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn linked_headless_store_file_refuses() {
    let fixture = Fixture::new("linked", Caip2::Testnet, false);
    let root = fixture.home.path();
    let storage = root.join("headless-keyring");
    std::fs::create_dir_all(&storage).unwrap();
    let path = storage.join("store.keyring");
    let _store = fixture.headless_store();
    seed(
        &fixture.profile.mcp_signer_default,
        "synthetic headless fixture",
    );
    fixture.replace_with_link(&path);
    Fixture::refuse_link(root, "linked", "headless storage file is a link").await;
    let _tty = test_tty(true, true);

    std::fs::remove_file(&path).unwrap();
    std::fs::rename(root.join("unowned"), &path).unwrap();
    let interrupted = execute(
        "linked",
        false,
        &mut Vec::new(),
        || async { Ok(Some("linked".into())) },
        std::future::pending(),
        |stage| {
            if stage == "record" {
                Err(ValidationError::ProfileDeleteIo.into())
            } else {
                Ok(())
            }
        },
    )
    .await;
    assert_eq!(code(&interrupted), "profile.delete_io");
    let mut record: DeletionRecord = serde_json::from_slice(
        &std::fs::read(root.join("profiles").join("linked.delete.json")).unwrap(),
    )
    .unwrap();
    fixture.replace_with_link(&path);
    let before = tree(root);
    let error = remaining_inventory(&mut record, &root.canonicalize().unwrap())
        .err()
        .unwrap();
    assert!(
        matches!(error, WalletError::Validation(ValidationError::ProfileOwnershipUndetermined { detail }) if detail == "headless storage file is a link")
    );
    assert_eq!(tree(root), before);
    assert_eq!(
        &*read_for_deletion(&fixture.profile.mcp_signer_default)
            .unwrap()
            .unwrap(),
        b"synthetic headless fixture"
    );
}

#[tokio::test]
#[serial_test::serial]
async fn dotted_profile_deletes_default_audit_stem() {
    let fixture = Fixture::new("a.b", Caip2::Testnet, false);
    fixture.populate("a.b");
    assert!(
        fixture
            .home
            .path()
            .join("audit")
            .join("a_b.jsonl")
            .is_file()
    );
    #[cfg(windows)]
    {
        let document = fixture.home.path().join("profiles").join("a.b.toml");
        let mut table: toml::Table =
            toml::from_str(&std::fs::read_to_string(&document).unwrap()).unwrap();
        let audit = fixture.profile.audit_log_path.canonicalize().unwrap();
        assert!(audit.as_os_str().to_string_lossy().starts_with(r"\\?\"));
        table.insert(
            "audit_log_path".into(),
            toml::Value::try_from(audit).unwrap(),
        );
        std::fs::write(&document, toml::to_string(&table).unwrap()).unwrap();
    }
    let _tty = test_tty(true, true);
    let result = accept("a.b", false).await;
    assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
    assert!(!fixture.home.path().join("audit").join("a_b.jsonl").exists());
    assert!(result.data.unwrap().left_external.is_empty());
}

#[tokio::test]
#[serial_test::serial]
async fn custom_and_dot_audit_paths_refuse_without_changes() {
    for kind in [
        "custom",
        "absent",
        "empty",
        "dot",
        #[cfg(not(unix))]
        "parent",
        #[cfg(not(unix))]
        "external-parent",
        #[cfg(windows)]
        "verbatim",
        #[cfg(windows)]
        "verbatim-parent",
        #[cfg(windows)]
        "verbatim-dot",
        #[cfg(windows)]
        "device",
        #[cfg(windows)]
        "drive-relative",
        #[cfg(not(unix))]
        "dot-link",
    ] {
        let mut fixture = Fixture::new("auditpaths", Caip2::Testnet, false);
        fixture.populate("auditpaths");
        let root = &document_root(fixture.home.path());
        fixture.profile.audit_log_path = match kind {
            "custom" | "absent" => root.join("audit").join("custom.jsonl"),
            "empty" => PathBuf::new(),
            "dot" => PathBuf::from(".").join("audit").join("auditpaths.jsonl"),
            "parent" => root
                .join("audit")
                .join("sub")
                .join("..")
                .join("auditpaths.jsonl"),
            "external-parent" => PathBuf::from("..").join("ext").join("p.jsonl"),
            #[cfg(windows)]
            "verbatim" => PathBuf::from(r"\\?\C:\ext\p.jsonl"),
            #[cfg(windows)]
            "verbatim-parent" => PathBuf::from(r"\\?\C:\ext\sub\..\p.jsonl"),
            #[cfg(windows)]
            "verbatim-dot" => PathBuf::from(r"\\?\C:\ext\.\p.jsonl"),
            #[cfg(windows)]
            "device" => PathBuf::from(r"\\.\C:\ext\p.jsonl"),
            #[cfg(windows)]
            "drive-relative" => PathBuf::from(r"C:audit\p.jsonl"),
            #[cfg(not(unix))]
            "dot-link" => PathBuf::from(r".\link\p.jsonl"),
            _ => unreachable!(),
        };
        if kind == "custom" {
            std::fs::write(&fixture.profile.audit_log_path, "unowned audit").unwrap();
        }
        loader::save_to_dir("auditpaths", &fixture.profile, &root.join("profiles")).unwrap();
        let detail = match kind {
            "custom" | "absent" => "custom audit log path is inside the data root",
            "verbatim" | "device" | "drive-relative" => {
                "custom audit log path has an unsupported prefix"
            }
            _ => "audit log path is empty or holds a dot segment",
        };
        Fixture::refuse_link(fixture.home.path(), "auditpaths", detail).await;
    }
}

#[cfg(windows)]
#[test]
fn windows_document_path_segments_and_prefixes() {
    for (path, dot) in [
        (r"C:\ext\.\p", true),
        (r"\\?\C:\ext\.\p", true),
        (r"C:\ext\..\p", true),
        (r"C:\ext\p", false),
        (r"\\?\C:\ext\p", false),
        (r"\\.\C:\ext\p", false),
        (r"C:audit\p", false),
    ] {
        assert_eq!(has_dot_segment(Path::new(path)), dot, "{path}");
    }
    for audit in [false, true] {
        let context = audit.then_some((Path::new(r"C:\wallet"), Path::new(r"C:\wallet"), "p"));
        for path in [r"C:\ext.\p", r"C:\ext \p", r"C:\ext\p:stream"] {
            let error = resolve_document_path(&mut PathBuf::from(path), true, context).unwrap_err();
            assert_eq!(
                error.0,
                if audit {
                    "audit log path has an unsupported component"
                } else {
                    "TLS path has an unsupported component"
                },
                "{path}"
            );
        }
        for path in [r"\ext\p", "/ext/p", "//?/C:/ext/p", "//./C:/ext/p"] {
            let error = resolve_document_path(&mut PathBuf::from(path), true, context).unwrap_err();
            assert_eq!(
                error.0,
                if audit {
                    "custom audit log path has an unsupported prefix"
                } else {
                    "TLS path has an unsupported prefix"
                },
                "{path}"
            );
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn explicit_tls_conflicts_refuse_before_prompt_and_on_resume() {
    if let Some(detail) = std::env::var_os("PROFILE_DELETE_TLS_REFUSAL") {
        keyring_mock::install().unwrap();
        let root = canonical_data_root().unwrap();
        let profile = read_profile_ownership("tls", &root.join("profiles")).unwrap();
        seed(&profile.signer, "fixture signer");
        Fixture::refuse_link(&root, "tls", detail.to_str().unwrap()).await;
        return;
    }
    for kind in [
        "lock",
        "document",
        "record",
        "cache",
        "profiles-directory",
        "audit-directory",
        "file-ancestor",
        #[cfg(unix)]
        "dangling-ancestor",
        "hard",
        "absent-state",
        "absent-audit",
        "absent-cache-lock",
        "relative-record",
        "dotdot-record",
        "empty",
        "dot",
        #[cfg(windows)]
        "verbatim",
        #[cfg(windows)]
        "device",
        #[cfg(windows)]
        "drive-relative",
        "storage",
        #[cfg(any(target_os = "macos", windows))]
        "storage-case",
        #[cfg(unix)]
        "record-link",
        #[cfg(unix)]
        "record-trailing-link",
        #[cfg(unix)]
        "storage-temp-trailing-link",
        #[cfg(unix)]
        "storage-lock-link",
        #[cfg(unix)]
        "storage-temp-link",
        #[cfg(unix)]
        "storage-parent-link",
        "storage-lock",
        "storage-temp",
        #[cfg(unix)]
        "identity",
    ] {
        for resume in [false, true] {
            if kind.ends_with("-record") && !resume {
                continue;
            }
            let fixture = Fixture::new("tls", Caip2::Testnet, false);
            if !kind.starts_with("absent-") {
                fixture.populate("tls");
            }
            let store = kind
                .starts_with("storage")
                .then(|| fixture.headless_store());
            if store.is_some() && kind != "storage-case" {
                seed(
                    &fixture.profile.mcp_signer_default,
                    "synthetic headless fixture",
                );
            }
            let root = &document_root(fixture.home.path());
            let outside = tempfile::tempdir().unwrap();
            let document = root.join("profiles").join("tls.toml");
            let record_path = document.with_extension("delete.json");
            let reference = match kind {
                "lock" => root.join("approvals").join("tls.toml.lock"),
                "document" => document.clone(),
                "record" => record_path.clone(),
                "cache" => root.join("counterparty").join("tls"),
                "profiles-directory" => root.join("profiles"),
                "audit-directory" => root.join("audit"),
                "file-ancestor" => {
                    let file = outside.path().join("file");
                    std::fs::write(&file, "regular ancestor").unwrap();
                    file.join("absent").join("child")
                }
                #[cfg(unix)]
                "dangling-ancestor" => {
                    let link = outside.path().join("dangling-dir");
                    std::os::unix::fs::symlink(outside.path().join("absent"), &link).unwrap();
                    link.join("absent").join("child")
                }
                "hard" => {
                    let alias = root.join("explicit-cert");
                    std::fs::hard_link(root.join("policies").join("tls.toml"), &alias).unwrap();
                    alias
                }
                "absent-state" => profile_state_path(root, "policy", "tls", "window"),
                "absent-audit" => profile_state_path(root, "audit", "tls", "jsonl"),
                "absent-cache-lock" => root.join("counterparty").join("tls").join(".lock"),
                "relative-record" => PathBuf::from("relative-cert"),
                "dotdot-record" => root.join("absent").join("..").join("cert"),
                "empty" => PathBuf::new(),
                "dot" => PathBuf::from(".").join("cert"),
                #[cfg(windows)]
                "verbatim" => PathBuf::from(r"\\?\C:\ext\cert"),
                #[cfg(windows)]
                "device" => PathBuf::from(r"\\.\C:\ext\cert"),
                #[cfg(windows)]
                "drive-relative" => PathBuf::from(r"C:ext\cert"),
                #[cfg(any(target_os = "macos", windows))]
                "storage-case" => root.join("HEADLESS-KEYRING").join("store.keyring.tmp"),
                #[cfg(unix)]
                "record-link"
                | "record-trailing-link"
                | "storage-lock-link"
                | "storage-temp-link"
                | "storage-temp-trailing-link" => {
                    let target = match kind {
                        "record-link" | "record-trailing-link" => record_path.clone(),
                        "storage-lock-link" => {
                            root.join("headless-keyring").join("store.keyring.lock")
                        }
                        _ => root.join("headless-keyring").join("store.keyring.tmp"),
                    };
                    if target.exists() {
                        std::fs::remove_file(&target).unwrap();
                    }
                    let mut alias = outside.path().join("cert");
                    std::os::unix::fs::symlink(target, &alias).unwrap();
                    if kind.ends_with("-trailing-link") {
                        alias.as_mut_os_string().push("/");
                    }
                    alias
                }
                #[cfg(unix)]
                "storage-parent-link" => {
                    let alias = outside.path().join("link");
                    std::os::unix::fs::symlink(root.join("headless-keyring"), &alias).unwrap();
                    alias.join("store.keyring.tmp")
                }
                "storage" => root.join("headless-keyring").join("store.keyring"),
                "storage-lock" => root.join("headless-keyring").join("store.keyring.lock"),
                "storage-temp" => root.join("headless-keyring").join("store.keyring.tmp"),
                #[cfg(unix)]
                "identity" => {
                    let alias = root.join("loop");
                    std::os::unix::fs::symlink(&alias, &alias).unwrap();
                    alias
                }
                _ => unreachable!(),
            };
            let detail = match kind {
                "identity" | "relative-record" | "file-ancestor" | "dangling-ancestor" => {
                    "TLS path cannot be resolved"
                }
                "verbatim" | "device" | "drive-relative" => "TLS path has an unsupported prefix",
                "empty" | "dot" | "dotdot-record" => "TLS path is empty or holds a dot segment",
                "record-link" | "record-trailing-link" if !resume => "TLS path cannot be resolved",
                "storage-lock-link" | "storage-temp-link" | "storage-temp-trailing-link" => {
                    "TLS path cannot be resolved"
                }
                _ => "TLS path names a deletion resource",
            };
            let external_before = tree(outside.path());
            if resume {
                let _tty = test_tty(true, true);
                let interrupted = execute(
                    "tls",
                    false,
                    &mut Vec::new(),
                    || async { Ok(Some("tls".into())) },
                    std::future::pending(),
                    |stage| {
                        if stage == "record" {
                            Err(ValidationError::ProfileDeleteIo.into())
                        } else {
                            Ok(())
                        }
                    },
                )
                .await;
                assert!(!interrupted.ok);
                let mut record: DeletionRecord =
                    serde_json::from_slice(&std::fs::read(&record_path).unwrap()).unwrap();
                record.external_tls = vec![reference];
                write_record(&record_path, &record).unwrap();
                let other = tempfile::tempdir().unwrap();
                let child = stellar_agent_test_support::cli_child::cli_command(std::env::current_exe().unwrap(), root).unwrap()
                    .args(["--exact", "commands::profile::delete::tests::explicit_tls_conflicts_refuse_before_prompt_and_on_resume", "--nocapture"])
                    .env("PROFILE_DELETE_TLS_REFUSAL", detail)
                    .current_dir(other.path()).output().unwrap();
                assert!(
                    child.status.success(),
                    "{kind}: {}\n{}",
                    String::from_utf8_lossy(&child.stdout),
                    String::from_utf8_lossy(&child.stderr)
                );
            } else {
                let mut table: toml::Table =
                    toml::from_str(&std::fs::read_to_string(&document).unwrap()).unwrap();
                table.insert(
                    "remote_approval".into(),
                    toml::Value::try_from(serde_json::json!({"cert_path": reference})).unwrap(),
                );
                std::fs::write(&document, toml::to_string(&table).unwrap()).unwrap();
                Fixture::refuse_link(fixture.home.path(), "tls", detail).await;
                assert!(!record_path.exists());
            }
            assert_eq!(tree(outside.path()), external_before);
        }
    }
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn linked_halt_refuses_on_resume() {
    let fixture = Fixture::new("haltlink", Caip2::Testnet, false);
    fixture.populate("haltlink");
    let _tty = test_tty(true, true);
    let result = execute(
        "haltlink",
        false,
        &mut Vec::new(),
        || async { Ok(Some("haltlink".into())) },
        std::future::pending(),
        |stage| {
            if stage == "record" {
                Err(ValidationError::ProfileDeleteIo.into())
            } else {
                Ok(())
            }
        },
    )
    .await;
    assert!(!result.ok);
    fixture.replace_with_link(&fixture.home.path().join("profiles").join("haltlink.halt"));
    Fixture::refuse_link(fixture.home.path(), "haltlink", "halt file is a link").await;
}

#[cfg(any(target_os = "macos", windows))]
#[tokio::test]
#[serial_test::serial]
async fn retention_prefixes_ignore_leaf_case() {
    let fixture = Fixture::new("prefix", Caip2::Testnet, false);
    let _tty = test_tty(true, true);
    let result = execute(
        "prefix",
        false,
        &mut Vec::new(),
        || async { Ok(Some("prefix".into())) },
        std::future::pending(),
        |stage| {
            if stage == "record" {
                Err(ValidationError::ProfileDeleteIo.into())
            } else {
                Ok(())
            }
        },
    )
    .await;
    assert!(!result.ok);
    let root = fixture.home.path().canonicalize().unwrap();
    let document = root.join("profiles").join("prefix.toml");
    let mut record: DeletionRecord =
        serde_json::from_slice(&std::fs::read(document.with_extension("delete.json")).unwrap())
            .unwrap();
    std::fs::create_dir(root.join("toolsets")).unwrap();
    record
        .inventory
        .files
        .extend([root.join("TOOLSETS"), root.join("UNKNOWN")]);
    record
        .inventory
        .undetermined_directories
        .push(root.join("unknown"));
    retain_shared(&mut record, &root, fixture.home.path(), &document).unwrap();
    for (leaf, user) in [
        ("TOOLSETS", "installation"),
        ("UNKNOWN", "undetermined directory ownership"),
    ] {
        assert!(!record.inventory.files.contains(&root.join(leaf)));
        assert!(record.kept_as_shared.iter().any(|kept| kept.item == root.join(leaf).display().to_string() && kept.user == user));
    }
}

#[test]
#[serial_test::serial]
fn deletion_paths_refuse_non_normal_components() {
    let fixture = Fixture::new("paths", Caip2::Testnet, false);
    let root = fixture.home.path().canonicalize().unwrap();
    std::fs::create_dir_all(root.join("audit").join("sub")).unwrap();
    #[cfg(windows)]
    assert!(root.as_os_str().to_string_lossy().starts_with(r"\\?\"));
    let before = tree(fixture.home.path());
    let mutations = keyring_mock::record_mutations().unwrap();
    for (prefix, parts) in [
        (
            root.as_path(),
            ["audit", "sub", "..", "link", "p.jsonl"].as_slice(),
        ),
        (
            root.as_path(),
            ["audit", "absent", "..", "link", "p.jsonl"].as_slice(),
        ),
        (root.as_path(), ["..", "ext", "p.jsonl"].as_slice()),
        #[cfg(windows)]
        (root.as_path(), [".", "link", "p.jsonl"].as_slice()),
    ] {
        let mut path = prefix.as_os_str().to_owned();
        for part in parts {
            if !path.is_empty() {
                path.push(std::path::MAIN_SEPARATOR_STR);
            }
            path.push(part);
        }
        let path = PathBuf::from(path);
        let error = check_deletion_path(&path, &root, "audit log path").unwrap_err();
        assert!(
            matches!(error, WalletError::Validation(ValidationError::ProfileOwnershipUndetermined { detail }) if detail == "deletion path holds a non-normal component")
        );
    }
    assert_eq!(tree(fixture.home.path()), before);
    assert!(mutations.mutations().is_empty());
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn tls_parent_changes_are_resolved_after_confirmation_and_on_resume() {
    for (resume, leaf) in [(false, false), (true, false), (true, true)] {
        let fixture = Fixture::new("tls-parent", Caip2::Testnet, false);
        let root = fixture.home.path();
        let outside = tempfile::tempdir().unwrap();
        let parent = outside.path().join("parent");
        std::fs::create_dir(&parent).unwrap();
        let reference = if leaf {
            PathBuf::from(format!("{}//cert/", outside.path().display()))
        } else {
            parent.join("store.keyring.tmp")
        };
        let document = root.join("profiles").join("tls-parent.toml");
        let mut table: toml::Table =
            toml::from_str(&std::fs::read_to_string(&document).unwrap()).unwrap();
        table.insert(
            "remote_approval".into(),
            toml::Value::try_from(serde_json::json!({"cert_path": reference})).unwrap(),
        );
        std::fs::write(&document, toml::to_string(&table).unwrap()).unwrap();
        let _store = fixture.headless_store();
        seed(
            &fixture.profile.mcp_signer_default,
            "synthetic headless fixture",
        );
        let signer = read_for_deletion(&fixture.profile.mcp_signer_default).unwrap();
        let _tty = test_tty(true, true);
        let replace_parent = || {
            std::fs::rename(&parent, outside.path().join("held-parent")).unwrap();
            std::os::unix::fs::symlink(root.join("headless-keyring"), &parent).unwrap();
        };
        if resume {
            let interrupted = execute(
                "tls-parent",
                false,
                &mut Vec::new(),
                || async { Ok(Some("tls-parent".into())) },
                std::future::pending(),
                |stage| {
                    if stage == "record" {
                        Err(ValidationError::ProfileDeleteIo.into())
                    } else {
                        Ok(())
                    }
                },
            )
            .await;
            assert!(!interrupted.ok);
            let mut record: DeletionRecord = serde_json::from_slice(
                &std::fs::read(document.with_extension("delete.json")).unwrap(),
            )
            .unwrap();
            let detail = if leaf {
                let cert = outside.path().join("cert");
                assert_eq!(record.external_tls.len(), 1);
                assert_eq!(record.external_tls[0].as_os_str(), cert.as_os_str());
                record.external_tls[0].as_mut_os_string().push("/");
                write_record(&document.with_extension("delete.json"), &record).unwrap();
                std::os::unix::fs::symlink(
                    root.join("headless-keyring").join("store.keyring.tmp"),
                    cert,
                )
                .unwrap();
                "TLS path cannot be resolved"
            } else {
                assert_eq!(record.external_tls, [reference]);
                replace_parent();
                "TLS path names a deletion resource"
            };
            let before = tree(outside.path());
            Fixture::refuse_link(root, "tls-parent", detail).await;
            assert_eq!(tree(outside.path()), before);
        } else {
            let mut before = Vec::new();
            let mut external_before = Vec::new();
            let result = execute(
                "tls-parent",
                false,
                &mut Vec::new(),
                || async {
                    replace_parent();
                    before = tree(root);
                    external_before = tree(outside.path());
                    Ok(Some("tls-parent".into()))
                },
                std::future::pending(),
                |_| Ok(()),
            )
            .await;
            assert_eq!(code(&result), "profile.ownership_undetermined");
            assert_eq!(
                result.error.unwrap().message,
                "profile ownership is undetermined: TLS path names a deletion resource"
            );
            assert_eq!(tree(root), before);
            assert_eq!(tree(outside.path()), external_before);
            assert!(!document.with_extension("delete.json").exists());
        }
        assert_eq!(
            read_for_deletion(&fixture.profile.mcp_signer_default).unwrap(),
            signer
        );
    }
}

#[cfg(unix)]
#[test]
#[serial_test::serial]
fn recorded_tls_refuses_undetermined_target_identity() {
    let fixture = Fixture::new("identity", Caip2::Testnet, false);
    let root = fixture.home.path().canonicalize().unwrap();
    let external = root.join("external-cert");
    std::fs::write(&external, "synthetic TLS fixture").unwrap();
    let target = root.join("counterparty").join("identity");
    std::fs::create_dir(target.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&target, &target).unwrap();
    let document = read_profile_ownership("identity", &root.join("profiles")).unwrap();
    let mut record = DeletionRecord {
        version: 1,
        name: "identity".into(),
        document_sha256: document.sha256,
        protection_level: ProtectionSetting::Standard,
        chain: Caip2::Testnet,
        signer: None,
        backend: active_keyring_backend().label().into(),
        storage_scope: None,
        external_tls: vec![external],
        inventory: ProfileInventory::default(),
        kept_as_shared: Vec::new(),
    };
    let before = tree(&root);
    let mutations = keyring_mock::record_mutations().unwrap();
    let error = validate_record(&mut record, "identity", &root, false).unwrap_err();
    assert!(
        matches!(error, WalletError::Validation(ValidationError::ProfileOwnershipUndetermined { detail }) if detail == "TLS path identity cannot be determined")
    );
    assert_eq!(tree(&root), before);
    assert!(mutations.mutations().is_empty());
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn external_audit_does_not_inventory_colliding_sibling_links() {
    for linked_root in [false, true] {
        for resume in [false, true] {
            let mut fixture = Fixture::new("a.b", Caip2::Testnet, false);
            let outside = tempfile::tempdir().unwrap();
            fixture.profile.audit_log_path = outside.path().join("external.jsonl");
            let root = fixture.home.path();
            loader::save_to_dir("a.b", &fixture.profile, &root.join("profiles")).unwrap();
            let mut sibling = fixture.profile.clone();
            sibling.policy_owner_key_id = KeyringEntryRef::default_owner_key("a_b");
            sibling.audit_log_path = profile_state_path(root, "audit", "a_b", "jsonl");
            loader::save_to_dir("a_b", &sibling, &root.join("profiles")).unwrap();
            std::fs::create_dir(root.join("audit")).unwrap();
            let target = outside.path().join("sibling-log");
            std::fs::write(&target, "sibling audit fixture").unwrap();
            std::os::unix::fs::symlink(&target, &sibling.audit_log_path).unwrap();
            std::os::unix::fs::symlink(
                &target,
                sidecar_path(&sibling.audit_log_path, ".root_hmac"),
            )
            .unwrap();
            std::fs::write(
                sidecar_path(&sibling.audit_log_path, ".unknown"),
                "unattributed sibling fixture",
            )
            .unwrap();
            let configured = outside.path().join("wallet");
            std::os::unix::fs::symlink(root, &configured).unwrap();
            let configured = configured.join("");
            let _home = EnvGuard::set(
                "STELLAR_AGENT_HOME".into(),
                if linked_root { &configured } else { root }
                    .to_str()
                    .unwrap(),
            );
            let _tty = test_tty(true, true);
            let before = tree(&root.join("audit"));
            if resume {
                let result = execute(
                    "a.b",
                    false,
                    &mut Vec::new(),
                    || async { Ok(Some("a.b".into())) },
                    std::future::pending(),
                    |stage| {
                        if stage == "record" {
                            Err(ValidationError::ProfileDeleteIo.into())
                        } else {
                            Ok(())
                        }
                    },
                )
                .await;
                assert_eq!(code(&result), "profile.delete_io");
                let record: DeletionRecord = serde_json::from_slice(
                    &std::fs::read(root.join("profiles").join("a.b.delete.json")).unwrap(),
                )
                .unwrap();
                assert!(record.inventory.audit_files.is_empty());
                assert!(record.inventory.audit_path.is_none());
            }
            let result = accept("a.b", false).await;
            assert!(result.ok, "{}", serde_json::to_string(&result).unwrap());
            assert_eq!(tree(&root.join("audit")), before);
            assert_eq!(std::fs::read(&target).unwrap(), b"sibling audit fixture");
            let data = result.data.unwrap();
            assert!(data.unlocatable.iter().all(|item| !item.contains("audit")));
            assert_eq!(
                data.left_external,
                [fixture.profile.audit_log_path.display().to_string()]
            );
        }
    }
}
