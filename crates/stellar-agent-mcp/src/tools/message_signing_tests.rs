//! Offline fixtures shared by the two message-signing tool test modules, and
//! the tests of the order that both tools share.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use base64::Engine as _;
use stellar_agent_core::profile::loader::{load_with_overlay_from_dir, save_to_dir};
use stellar_agent_core::profile::schema::{KeyringEntryRef, Profile, signer_identity_entry_ref};
use stellar_agent_core::profile::signer_identity::SignerIdentityRecord;
use stellar_agent_test_support::StellarAgentHomeGuard;

pub(super) const MESSAGE: &str = "synthetic message signing challenge";
const SEED: [u8; 32] = [0x63; 32];

pub(super) struct Fixture {
    _home: StellarAgentHomeGuard,
    pub dir: stellar_agent_test_support::sandbox::StateSandbox,
    pub profile: Profile,
    pub account: String,
    name: String,
}

impl Fixture {
    pub fn new() -> Self {
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let home = StellarAgentHomeGuard::new(dir.path());
        let account = stellar_strkey::ed25519::PublicKey(
            ed25519_dalek::SigningKey::from_bytes(&SEED)
                .verifying_key()
                .to_bytes(),
        )
        .to_string()
        .to_string();
        let name = format!("message-{}", uuid::Uuid::new_v4().simple());
        let signer = KeyringEntryRef::default_signer(&name);
        let nonce = KeyringEntryRef::default_nonce(&name);
        let profile = Profile::builder_testnet_named(
            &name,
            &signer.service,
            &account,
            &nonce.service,
            &nonce.account,
        )
        .with_noop_engine()
        .audit_log_path(dir.path().join("audit.jsonl"))
        .build();
        save_to_dir(&name, &profile, &dir.path().join("profiles")).unwrap();
        Self {
            _home: home,
            dir,
            profile,
            account,
            name,
        }
    }

    pub fn protected_testnet_sibling(&self, shared_coordinate: bool) -> Profile {
        use stellar_agent_core::profile::{ProtectionSetting, schema::PrimaryProviderRecord};

        let signer = KeyringEntryRef::default_signer("protected-test");
        let nonce = KeyringEntryRef::default_nonce("protected-test");
        let mut sibling = Profile::builder_testnet_named(
            "protected-test",
            &signer.service,
            &self.account,
            &nonce.service,
            &nonce.account,
        )
        .rpc_url("https://rpc.example.invalid")
        .primary_provider(PrimaryProviderRecord::new(
            "primary-op",
            "rpc.example.invalid",
        ))
        .protections(ProtectionSetting::MainnetEquivalent)
        .build();
        if shared_coordinate {
            sibling.mcp_signer_default = self.profile.mcp_signer_default.clone();
        }
        save_to_dir(
            "protected-test",
            &sibling,
            &self.dir.path().join("profiles"),
        )
        .unwrap();
        sibling
    }

    pub fn invalid_protections_sibling(&self) {
        let other = stellar_strkey::ed25519::PublicKey([0x77; 32]).to_string();
        let content = format!(
            "version = 3\nchain_id = \"stellar:testnet\"\nprotections = \"unknown-level\"\n\
             [mcp_signer_default]\nservice = \"stellar-agent-signer-bad-prot\"\naccount = \"{other}\"\n"
        );
        std::fs::write(
            self.dir.path().join("profiles").join("bad-prot.toml"),
            content,
        )
        .unwrap();
    }

    /// Installs keyring read traps on the selected profile's identity, audit,
    /// and signer seed entries, returning their combined read count.
    pub fn trap_all_keyring_reads(&self) -> Arc<AtomicUsize> {
        let reads = Arc::new(AtomicUsize::new(0));
        let identity = signer_identity_entry_ref(&self.profile.mcp_signer_default);
        let hooks = [
            &self.profile.mcp_signer_default,
            &identity,
            &self.profile.audit_log_hash_chain_key_id,
        ]
        .into_iter()
        .map(|entry| {
            let count = Arc::clone(&reads);
            stellar_agent_test_support::keyring_mock::ReadHook::new(
                &entry.service,
                &entry.account,
                Arc::new(move || {
                    count.fetch_add(1, Ordering::SeqCst);
                }),
            )
        })
        .collect();
        stellar_agent_test_support::keyring_mock::install_with_read_hooks(hooks).unwrap();
        self.seed_signer();
        self.seed_audit();
        reads.store(0, Ordering::SeqCst);
        reads
    }

    pub fn mainnet_sibling(&self, shared_coordinate: bool) -> Profile {
        let signer = KeyringEntryRef::default_signer("main");
        let nonce = KeyringEntryRef::default_nonce("main");
        let mut sibling = Profile::builder_mainnet_named(
            "main",
            "https://rpc.example.invalid",
            &signer.service,
            &self.account,
            &nonce.service,
            &nonce.account,
        )
        .build();
        if shared_coordinate {
            sibling.mcp_signer_default = self.profile.mcp_signer_default.clone();
        }
        save_to_dir("main", &sibling, &self.dir.path().join("profiles")).unwrap();
        sibling
    }

    pub fn overlay_mainnet_signer(&mut self) {
        let sibling = self.mainnet_sibling(false);
        self.profile = load_with_overlay_from_dir(
            &self.name,
            &self.dir.path().join("profiles"),
            std::collections::HashMap::from([(
                "mcp_signer_default",
                serde_json::json!(sibling.mcp_signer_default),
            )]),
            None,
        )
        .unwrap();
        assert!(self.profile.is_overlaid("mcp_signer_default"));
    }

    /// Stores the signer seed and its identity record, as an enrollment does.
    pub fn seed_signer(&self) {
        self.seed_signer_without_identity();
        self.seed_identity();
    }

    /// Stores the signer's identity record alone, without its seed.
    pub fn seed_identity(&self) {
        super::identity_fixture::store_signer_identity(&self.profile, SEED);
    }

    /// Stores the signer seed alone, as an interrupted enrollment leaves it.
    pub fn seed_signer_without_identity(&self) {
        let entry = &self.profile.mcp_signer_default;
        keyring_core::Entry::new(&entry.service, &entry.account)
            .unwrap()
            .set_password(
                &stellar_strkey::ed25519::PrivateKey(SEED)
                    .as_unredacted()
                    .to_string(),
            )
            .unwrap();
    }

    /// Points this testnet profile at the canonical signer coordinate of
    /// mainnet profile `v`, whose seed is stored with a record bound to `v`
    /// and its owner, and moves `v.toml` out of the profiles directory.
    /// Returns the count of reads of the seed entry.
    pub fn transplant_from_mainnet_victim(&mut self) -> Arc<AtomicUsize> {
        self.profile.mcp_signer_default.service = "stellar-agent-signer-v".into();
        let name = stellar_agent_core::profile::name::profile_name_for_approval(&self.profile);
        save_to_dir(&name, &self.profile, &self.dir.path().join("profiles")).unwrap();
        let reads = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&reads);
        let seed = self.profile.mcp_signer_default.clone();
        stellar_agent_test_support::keyring_mock::install_with_read_hooks(vec![
            stellar_agent_test_support::keyring_mock::ReadHook::new(
                &seed.service,
                &seed.account,
                Arc::new(move || {
                    count.fetch_add(1, Ordering::SeqCst);
                }),
            ),
        ])
        .unwrap();
        self.seed_signer_without_identity();
        self.seed_audit();
        let victim = Profile::builder_mainnet_named(
            "v",
            "https://rpc.example.invalid",
            "stellar-agent-signer-v",
            &self.account,
            "stellar-agent-nonce-v",
            "default",
        )
        .build();
        save_to_dir("v", &victim, &self.dir.path().join("profiles")).unwrap();
        std::fs::rename(
            self.dir.path().join("profiles/v.toml"),
            self.dir.path().join("v.toml"),
        )
        .unwrap();
        let record = SignerIdentityRecord::signed_for_test(
            stellar_strkey::ed25519::PublicKey::from_string(&self.account)
                .unwrap()
                .0,
            "v",
            &victim,
            &ed25519_dalek::SigningKey::from_bytes(&[11; 32]),
        );
        stellar_agent_network::keyring::write_keyring_string(
            &signer_identity_entry_ref(&seed),
            &record.render().unwrap(),
        )
        .unwrap();
        assert!(!self.dir.path().join("profiles/v.toml").exists());
        reads
    }

    pub fn seed_audit(&self) {
        let entry = &self.profile.audit_log_hash_chain_key_id;
        keyring_core::Entry::new(&entry.service, &entry.account)
            .unwrap()
            .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x41; 32]))
            .unwrap();
    }

    pub fn server(&self) -> crate::server::WalletServer {
        crate::server::WalletServer::new(self.profile.clone()).unwrap()
    }

    pub fn assert_signed_row(
        &self,
        result: &rmcp::model::CallToolResult,
        tool: &str,
        signature_field: &str,
        signer_field: &str,
    ) {
        let text = &result.content.first().unwrap().as_text().unwrap().text;
        assert_ne!(result.is_error, Some(true), "{text}");
        let response: serde_json::Value = serde_json::from_str(text).unwrap();
        let signature_b64 = response["data"][signature_field].as_str().unwrap();
        let signature: [u8; 64] = base64::engine::general_purpose::STANDARD
            .decode(signature_b64)
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(response["data"][signer_field], self.account);
        stellar_agent_sep53::verify_message(
            MESSAGE.as_bytes(),
            &signature,
            &stellar_strkey::ed25519::PublicKey::from_string(&self.account).unwrap(),
        )
        .unwrap();
        let log = std::fs::read_to_string(&self.profile.audit_log_path).unwrap();
        let rows: Vec<serde_json::Value> = log
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .filter(|row: &serde_json::Value| row["kind"] == "opaque_payload_signed")
            .collect();
        assert_eq!(rows.len(), 1, "{log}");
        let row = &rows[0];
        assert_eq!(row["tool"], tool);
        assert_eq!(row["chain_id"], "stellar:testnet");
        let digest = hex::encode(stellar_agent_sep53::message_digest(MESSAGE.as_bytes()));
        assert_eq!(
            row["payload_sha256_redacted"],
            stellar_agent_network::submit::redact_tx_hash(&digest)
        );
        assert_eq!(
            row["signer_redacted"],
            serde_json::to_value(
                stellar_agent_core::observability::RedactedStrkey::from_full(&self.account)
            )
            .unwrap()
        );
        uuid::Uuid::parse_str(row["request_id"].as_str().unwrap()).unwrap();
        for private in [
            MESSAGE,
            signature_b64,
            &hex::encode(signature),
            &digest,
            &self.account,
        ] {
            assert!(!log.contains(private), "audit contains unredacted material");
        }
    }
}

pub(super) fn assert_refusal(result: &rmcp::model::CallToolResult, expected: &str) {
    let (code, _, text) = crate::tools::common::assert_business_envelope(result);
    assert_eq!(code, expected);
    assert!(!text.contains("\"signature\"") && !text.contains("\"signedMessage\""));
    assert!(!text.contains("unlock") && !text.contains("keyring load failed"));
}

// ── The count between the checks and the key load ────────────────────────────

/// One call of a message-signing tool.
#[derive(Debug)]
enum SignCall<'a> {
    Sep43 {
        message: &'a str,
        address: Option<&'a str>,
        network_passphrase: Option<&'a str>,
    },
    Sep53 {
        message: &'a str,
    },
}

impl SignCall<'_> {
    async fn run(&self, server: &crate::server::WalletServer) -> rmcp::model::CallToolResult {
        match self {
            Self::Sep43 {
                message,
                address,
                network_passphrase,
            } => {
                let args = serde_json::json!({
                    "chain_id": "stellar:testnet",
                    "message": message,
                    "address": address,
                    "network_passphrase": network_passphrase,
                });
                server
                    .call_stellar_sep43_sign_message(serde_json::from_value(args).unwrap())
                    .await
            }
            Self::Sep53 { message } => {
                let args = serde_json::json!({
                    "chain_id": "stellar:testnet",
                    "message": message,
                });
                server
                    .call_stellar_sep53_sign_message(serde_json::from_value(args).unwrap())
                    .await
            }
        }
        .unwrap()
    }
}

/// A wallet whose rule allows one signature of the tool of `call` a minute.
async fn one_call_a_minute(call: &SignCall<'_>) -> super::sep43_effects::tests::Fixture {
    use super::sep43_effects::tests::{Fixture, rate, rule};
    let tool = match call {
        SignCall::Sep43 { .. } => "stellar_sep43_sign_message",
        SignCall::Sep53 { .. } => "stellar_sep53_sign_message",
    };
    Fixture::new(vec![rule(tool, vec![rate(1)], false)]).await
}

/// A fault of the call alone refuses with its code while no key is stored, and
/// costs no quota.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn a_fault_of_the_call_costs_no_quota_and_reads_no_key() {
    let oversized = "a".repeat(stellar_agent_sep53::MAX_MESSAGE_BYTES + 1);
    let other = stellar_strkey::ed25519::PublicKey([0x77; 32]).to_string();
    let sep43 = |message, address, network_passphrase| SignCall::Sep43 {
        message,
        address,
        network_passphrase,
    };
    let mainnet = Some(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE);
    let long = oversized.as_str();
    for (call, code) in [
        (sep43("", None, None), "sep43.invalid_message"),
        (sep43(long, None, None), "sep43.invalid_message"),
        (
            sep43(MESSAGE, Some(other.as_str()), None),
            "sep43.invalid_address",
        ),
        (
            sep43(MESSAGE, None, mainnet),
            "sep43.invalid_network_passphrase",
        ),
        (SignCall::Sep53 { message: long }, "sep53.sign_failed"),
    ] {
        let fx = one_call_a_minute(&call).await;
        stellar_agent_test_support::keyring_mock::install().unwrap();
        assert_refusal(&call.run(&fx.server).await, code);
        assert_eq!(fx.usage("rate_limit").1, 0, "{code}");
    }
}

/// The count falls between the checks before the signature and the key load: a
/// missing audit key costs no quota, and a missing signing key keeps the count.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn a_failed_key_load_stays_counted_and_a_failed_preflight_does_not() {
    let sep43 = SignCall::Sep43 {
        message: MESSAGE,
        address: None,
        network_passphrase: None,
    };
    let sep53 = SignCall::Sep53 { message: MESSAGE };
    for (call, missing_audit_key, code, count) in [
        (&sep43, true, "audit.chain_key_unavailable", 0),
        (&sep43, false, "sep43.wallet_unlock_failed", 1),
        (&sep53, true, "audit.chain_key_unavailable", 0),
        (&sep53, false, "sep53.keyring_load_failed", 1),
    ] {
        let fx = one_call_a_minute(call).await;
        let entry = if missing_audit_key {
            &fx.profile.audit_log_hash_chain_key_id
        } else {
            &fx.profile.mcp_signer_default
        };
        keyring_core::Entry::new(&entry.service, &entry.account)
            .unwrap()
            .delete_credential()
            .unwrap();
        let result = call.run(&fx.server).await;
        let (got, _, text) = super::common::assert_business_envelope(&result);
        assert_eq!(got, code, "{text}");
        assert_eq!(fx.usage("rate_limit").1, count, "{call:?} {code}");
    }
}
