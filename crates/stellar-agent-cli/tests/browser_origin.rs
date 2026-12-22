//! Offline Chromium-free composition, trust-contract, enrollment, consent delivery,
//! rejection, artifact-binding, redaction, and ownership-cleanup assertions.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "offline acceptance orchestration assertions"
)]

mod acceptance;

#[cfg(unix)]
use acceptance::browser::{MODE_BITS_MASK, PERMISSION_BITS_MASK};
use acceptance::{
    approval_fixture,
    browser::{
        self, AUTHENTICATOR_MODE, AssertionReuseReport, BrowserEvidence, BrowserSessionDriver,
        ENROLLMENT_SURFACE, EnrolledCredential, EnrollmentFailuresReport, EnrollmentMode,
        HostPrerequisites, IsolatedControlReport, LIVE_TEST_NAME, OFFLINE_EVIDENCE,
        OWNER_REJECTION_MAP, PageConsentObservation, PeerProbeReport, READINESS_CHILD,
        READINESS_PREFIX, ReadinessObservation, ReadinessRunner, RejectAndCancelReport, Route,
        SeededSubject, StaleListenerReport, TlsFiles, TrustAndAdmissionReport, WORKER,
    },
    consent::{
        self, ConsentSurface, ConsentTarget, ContentionHolder, QueuedRecovery,
        credential_fingerprint,
    },
    ephemeral::{self, GeneratedTls, Identities},
    payment_proof::{ExpectedPayment, ProvenPayment},
    platform::{self, Adapter, ChildContext, Inputs, Secrets},
    providers::{self, ClientFactory, Environment, Refusal},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use keyring_core::api::CredentialStoreApi as _;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, HashMap, HashSet},
    ffi::OsString,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    process::Command,
    sync::{Arc, Mutex},
};
use stellar_agent_approval_remote::{
    RemoteServeConfig, signed_origin_test_leaf, start_remote_serve,
    test_helpers::{ControlledPages, PeerTrust, PinnedLeaf},
};
use stellar_agent_approval_ui::DecisionContext;
#[cfg(unix)]
use stellar_agent_core::constants::{PRIVATE_DIR_MODE, PRIVATE_FILE_MODE};
use stellar_agent_core::{
    approval::{
        ApprovalContext, ConsentAudit, ConsentAuthorization, PendingApprovalStore,
        RemoteApprovalAuthority, Surface,
        attest::attest_and_persist_with_row,
        mainnet_fixtures::{
            ATTESTATION_KEY, ENABLEMENT_NONCE, MainnetConsentFixture, signed_policy_text,
        },
        presence::{MAINNET_APPROVAL_RP_ID, MainnetApprovalCredential},
        subject::SubjectKind,
        witness::verify_durable_intent_approval,
    },
    audit_log::BindingCheck,
    error::{NetworkError, WalletError},
    mainnet::verified_policy::VerifiedPolicy,
    policy::DenyReason,
    policy::v1::{
        presets,
        verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
    },
    profile::{
        caip2::Caip2,
        loader,
        owner_key::OwnerKeyContext,
        schema::{
            KeyringEntryRef, Profile, ProviderRole, RpcCredentialPlacement,
            default_policy_window_state_path_for, mainnet_enablement_entry_ref, provider_host,
        },
    },
};
use stellar_agent_network::{
    NetworkContext, StellarRpcClient,
    operation_entry::{commit_consent, publication_completion_admitted},
    policy_state::{
        ApprovalRecorder, ApprovalStatus, ConsentPayload, ConsentRow, PersistedWindowStore,
        approvals::ConsentDeliveryV1,
    },
};
use stellar_agent_test_support::{
    keyring_mock::DefaultStoreGuard,
    sandbox::StateSandbox,
    webauthn::{TestAuthenticator, fixture_authenticator},
};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};
use zeroize::Zeroizing;

const CLI_BINARY: &str = "stellar-agent";
const DEMO_DESTINATION: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
const DEMO_AMOUNT_STROOPS: i64 = 10_000_000;
const DEMO_TTL_MS: u64 = 600_000;

trait RefusalResult<E> {
    fn refusal(self) -> E;
}
impl<T, E> RefusalResult<E> for Result<T, E> {
    fn refusal(self) -> E {
        assert!(self.is_err(), "expected refusal at the requested boundary");
        self.err().unwrap()
    }
}

fn browser_manifest() -> providers::Manifest {
    serde_json::from_value(json!({
        "schema": 1, "environment": "offline", "configuration": "revision-1",
        "chain": "stellar:testnet", "pairwise_independent": true,
        "platform": {"reference": "linux-secret-service-session-v1", "no_secret": true, "secret_refs": []},
        "remote": {"origin": "https://approve.example.invalid:8443", "rp": "approve.example.invalid",
            "reference": "runner-loopback-v1", "tls": {"reference": "generated-per-run-v1", "no_secret": true, "secret_refs": []}},
        "primary": {"url": "https://primary.example.invalid", "host": "primary.example.invalid", "operator": "primary", "authentication": {"mode": "public"}},
        "secondary": {"url": "https://secondary.example.invalid", "host": "secondary.example.invalid", "operator": "secondary", "independent_of_primary": true, "authentication": {"mode": "public"}},
        "oracle": {"url": "https://oracle.example.invalid", "host": "oracle.example.invalid", "operator": "oracle", "independent_of_primary": true, "authentication": {"mode": "public"}}
    }))
    .unwrap()
}

/// The approval origin's material as the parent generates it.
fn generated_tls() -> GeneratedTls {
    GeneratedTls::generate("approve.example.invalid").unwrap()
}

/// The fixed identities offline ceremonies and profiles expect.
fn fixed_identities() -> Identities {
    Identities::from_bytes([11; 32], [12; 32])
}

/// Whether the pay rule of `policy` lists `recipient`, and its approval threshold.
fn pay_limits(policy: &toml::Table, recipient: &str) -> (bool, Option<i64>) {
    let criteria = policy["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["match"]["tool"].as_str() == Some("stellar_pay"))
        .unwrap()["criteria"]
        .as_array()
        .unwrap();
    let of_kind = |kind| {
        let found: Vec<_> = criteria
            .iter()
            .filter(|c| c["kind"].as_str() == Some(kind))
            .collect();
        assert!(found.len() < 2, "{kind}");
        found.first().copied()
    };
    let listed = of_kind("counterparty_allowlist").unwrap()["allowlist"]
        .as_array()
        .unwrap()
        .contains(&recipient.into());
    let threshold =
        of_kind("approval_above").map(|c| c["max_stroops"].as_str().unwrap().parse().unwrap());
    (listed, threshold)
}

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_stellar-agent"))
}

fn signer_public_strkey() -> String {
    stellar_strkey::ed25519::PublicKey(
        ed25519_dalek::SigningKey::from_bytes(&[12; 32])
            .verifying_key()
            .to_bytes(),
    )
    .to_string()
    .as_str()
    .to_owned()
}

fn full_manifest_toml() -> String {
    format!(
        "schema = 1\n\
         environment = 'offline-maintained'\n\
         configuration = 'offline-revision-1'\n\
         chain = 'stellar:testnet'\n\
         pairwise_independent = true\n\
         [platform]\n\
         reference = '{}'\n\
         no_secret = true\n\
         secret_refs = []\n\
         [remote]\n\
         origin = 'https://approve.example.invalid:8443'\n\
         rp = 'approve.example.invalid'\n\
         reference = 'runner-loopback-v1'\n\
         [remote.tls]\n\
         reference = 'generated-per-run-v1'\n\
         no_secret = true\n\
         secret_refs = []\n\
         [primary]\n\
         url = 'https://primary.example.invalid/rpc'\n\
         host = 'primary.example.invalid'\n\
         operator = 'Fictitious primary'\n\
         [primary.authentication]\n\
         mode = 'public'\n\
         [secondary]\n\
         url = 'https://secondary.example.invalid/rpc'\n\
         host = 'secondary.example.invalid'\n\
         operator = 'Fictitious secondary'\n\
         independent_of_primary = true\n\
         [secondary.authentication]\n\
         mode = 'public'\n\
         [oracle]\n\
         url = 'https://oracle.example.invalid/rpc'\n\
         host = 'oracle.example.invalid'\n\
         operator = 'Fictitious oracle'\n\
         independent_of_primary = true\n\
         [oracle.authentication]\n\
         mode = 'public'\n",
        platform::SETUP
    )
}

fn signed_platform_toml(preexisting_export: Option<&str>) -> String {
    let export_line = preexisting_export
        .map(|json_str| format!("approval_export = '{json_str}'\n"))
        .unwrap_or_default();
    format!(
        "schema = 2\n\
         environment = 'offline-maintained'\n\
         configuration = 'offline-revision-1'\n\
         setup = '{}'\n\
         no_unlock_secret = true\n\
         prefix = 'acceptance-browser'\n\
         {export_line}\
         rp_id = 'approve.example.invalid'\n\
         origin_mode = 'signed'\n\
         approval_origin = 'https://approve.example.invalid:8443'\n\
         preset = 'api-day'\n\
         asset = 'XLM'\n\
         tolerated_loss = '2'\n\
         typical_payment = '0.01'\n\
         unlisted_budget = true\n\
         total_budget = true\n\
         classic_max_fee_per_op_stroops = 1000\n\
         contract_transfer_max_fee_stroops = 1000000\n",
        platform::SETUP
    )
}

struct FullEnv {
    values: BTreeMap<String, OsString>,
    secret_reads: Cell<usize>,
}

impl FullEnv {
    fn new() -> Self {
        let values: BTreeMap<String, OsString> = [
            (providers::MANIFEST, full_manifest_toml()),
            (providers::ENVIRONMENT, "offline-maintained".into()),
            (platform::PLATFORM, signed_platform_toml(None)),
            ("STELLAR_AGENT_TEST_KEYRING", "platform".into()),
            (
                "STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING",
                "real-platform-keyring".into(),
            ),
            (
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/offline/browser-session".into(),
            ),
            ("EXPECTED_REVISION", "b".repeat(40)),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), v.into()))
        .collect();
        Self {
            values,
            secret_reads: Cell::new(0),
        }
    }

    fn put(&mut self, key: &str, value: &str) {
        self.values.insert(key.into(), value.into());
    }

    fn edit(&mut self, key: &str, old: &str, new: &str) {
        let current = self.get(key).unwrap();
        assert!(current.contains(old), "fixture missing {old}");
        self.put(key, &current.replace(old, new));
    }
}

impl Environment for FullEnv {
    fn get(&self, name: &str) -> Result<String, std::env::VarError> {
        if name.ends_with("_SEED") || name.ends_with("_CREDENTIAL") {
            self.secret_reads.set(self.secret_reads.get() + 1);
        }
        self.values
            .get(name)
            .cloned()
            .ok_or(std::env::VarError::NotPresent)?
            .into_string()
            .map_err(std::env::VarError::NotUnicode)
    }

    fn present(&self, name: &str) -> bool {
        self.values.contains_key(name)
    }
}

struct MockHost {
    os: &'static str,
    certutil: Option<PathBuf>,
    chromium: Result<(PathBuf, String), (&'static str, &'static str)>,
    os_bundle_pem: Vec<u8>,
    trust_fail: bool,
    calls: Cell<usize>,
}

impl MockHost {
    fn valid(leaf: &PinnedLeaf) -> Self {
        Self {
            os: "linux",
            certutil: Some(PathBuf::from("/usr/bin/certutil")),
            chromium: Ok((
                PathBuf::from("/usr/bin/chromium"),
                "Chromium 150.0.0.0 offline".into(),
            )),
            os_bundle_pem: leaf.issuer_pem.as_bytes().to_vec(),
            trust_fail: false,
            calls: Cell::new(0),
        }
    }
}

impl HostPrerequisites for MockHost {
    fn os(&self) -> &str {
        self.calls.set(self.calls.get() + 1);
        self.os
    }
    fn find_certutil(&self) -> Option<PathBuf> {
        self.certutil.clone()
    }
    fn discover_chromium(&self, _: &impl Environment) -> Result<(PathBuf, String), Refusal> {
        self.chromium
            .clone()
            .map_err(|(field, category)| browser::refused(field, category))
    }
    fn load_trust(
        &self,
        _: &impl Environment,
        optional_ca: Option<&[u8]>,
    ) -> Result<PeerTrust, Refusal> {
        if self.trust_fail {
            return Err(browser::refused("host", "system_ca_unusable"));
        }
        PeerTrust::load(
            Some("offline-bundle".into()),
            |_| Ok(self.os_bundle_pem.clone()),
            optional_ca,
        )
        .map_err(|_| browser::refused("host", "system_ca_unusable"))
    }
}

struct RpcReply;
impl Respond for RpcReply {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let result = match body["method"].as_str().unwrap() {
            "getNetwork" => json!({
                "passphrase": Caip2::Testnet.network_passphrase(),
                "protocolVersion": 29,
                "friendbotUrl": ""
            }),
            "getHealth" => json!({
                "status": "healthy",
                "latestLedger": 100,
                "oldestLedger": 1,
                "ledgerRetentionWindow": 99
            }),
            "getLedgers" => json!({
                "latestLedger": 100,
                "latestLedgerCloseTime": now.to_string(),
                "oldestLedger": 1,
                "oldestLedgerCloseTime": 1,
                "cursor": "100",
                "ledgers": []
            }),
            other => panic!("unexpected RPC method {other}"),
        };
        ResponseTemplate::new(200)
            .set_body_json(json!({"jsonrpc": "2.0", "id": body["id"], "result": result}))
    }
}

async fn mock_rpc() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::method("POST"))
        .respond_with(RpcReply)
        .mount(&server)
        .await;
    server
}

#[derive(Default)]
struct OfflineFactory {
    transport: Option<String>,
    calls: RefCell<Vec<String>>,
}
impl ClientFactory for OfflineFactory {
    fn create(
        &self,
        role: ProviderRole,
        url: &str,
        _: Option<(&RpcCredentialPlacement, Zeroizing<String>)>,
    ) -> Result<StellarRpcClient, WalletError> {
        self.calls.borrow_mut().push(role.as_str().into());
        match &self.transport {
            Some(transport) => NetworkContext::new(Caip2::Testnet, url.into())
                .with_test_transport_routes(&[(provider_host(url).unwrap().as_str(), transport)])
                .primary_client(),
            None => Err(NetworkError::EndpointIdentityUnavailable {
                url: "offline".into(),
            }
            .into()),
        }
    }
}

#[derive(Debug)]
struct OfflineStore {
    inner: Arc<keyring_core::CredentialStore>,
    delete_events: Arc<Mutex<Vec<String>>>,
}
impl keyring_core::api::CredentialStoreApi for OfflineStore {
    fn vendor(&self) -> String {
        "Secret Service store OFFLINE DOUBLE".into()
    }
    fn id(&self) -> String {
        self.inner.id()
    }
    fn build(
        &self,
        service: &str,
        user: &str,
        modifiers: Option<&HashMap<&str, &str>>,
    ) -> keyring_core::Result<keyring_core::Entry> {
        let entry = self.inner.build(service, user, modifiers)?;
        Ok(keyring_core::Entry::new_with_credential(Arc::new(
            OfflineEntry {
                entry,
                label: format!("{service}:{user}"),
                delete_events: self.delete_events.clone(),
            },
        )))
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[derive(Debug)]
struct OfflineEntry {
    entry: keyring_core::Entry,
    label: String,
    delete_events: Arc<Mutex<Vec<String>>>,
}
impl keyring_core::api::CredentialApi for OfflineEntry {
    fn set_secret(&self, value: &[u8]) -> keyring_core::Result<()> {
        self.entry.set_secret(value)
    }
    fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
        self.entry.get_secret()
    }
    fn delete_credential(&self) -> keyring_core::Result<()> {
        self.delete_events.lock().unwrap().push(self.label.clone());
        self.entry.delete_credential()
    }
    fn get_credential(&self) -> keyring_core::Result<Option<Arc<keyring_core::api::Credential>>> {
        Ok(None)
    }
    fn get_specifiers(&self) -> Option<(String, String)> {
        self.entry.get_specifiers()
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

fn passed_check() -> serde_json::Value {
    let checks: Vec<_> = [
        "chain_id",
        "rpc_url",
        "engine",
        "owner_key",
        "enrolled_signer",
        "key_scope",
        "verified_policy",
        "pin",
        "enablement",
        "approval_credentials",
        "oracle_provider_url",
        "total_budget_usage",
    ]
    .map(|item| json!({"item": item, "status": "passed"}))
    .into();
    json!({"valid": true, "checks": checks})
}

fn put_keyring(entry: &KeyringEntryRef, value: &str) {
    keyring_core::Entry::new(&entry.service, &entry.account)
        .unwrap()
        .set_password(value)
        .unwrap();
}

/// Completes offline owner/signer/attestation/enablement/signing for a freshly initialized
/// protected Testnet profile without wiping the in-process `OfflineStore`.
fn offline_provision_profile(name: &str) {
    let mut profile = loader::load(name, None).unwrap();
    let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
    let owner_pub = stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes())
        .to_string()
        .as_str()
        .to_owned();
    let signer_pub = signer_public_strkey();
    profile.mcp_signer_default.account = signer_pub.clone();
    loader::save_to_dir(name, &profile, &loader::default_profile_dir().unwrap()).unwrap();

    put_keyring(&profile.policy_owner_key_id, &owner_pub);
    put_keyring(&profile.mcp_signer_default, &fixed_identities().signer);
    put_keyring(
        &stellar_agent_core::profile::schema::signer_identity_entry_ref(
            &profile.mcp_signer_default,
        ),
        &stellar_agent_core::profile::signer_identity::SignerIdentityRecord::agent(
            ed25519_dalek::SigningKey::from_bytes(&[12; 32])
                .verifying_key()
                .to_bytes(),
            name,
            Caip2::Testnet,
        )
        .render()
        .unwrap(),
    );
    put_keyring(
        &profile.attestation_key_id,
        &URL_SAFE_NO_PAD.encode(ATTESTATION_KEY),
    );
    put_keyring(
        &profile.mcp_nonce_key_alias,
        &URL_SAFE_NO_PAD.encode([0x42; 32]),
    );
    put_keyring(
        &profile.policy_window_state_key_id,
        &URL_SAFE_NO_PAD.encode([0x43; 32]),
    );
    stellar_agent_network::keyring::rotate_keyring_secret_32(
        &profile.audit_log_hash_chain_key_id.service,
        &profile.audit_log_hash_chain_key_id.account,
    )
    .unwrap();

    let policy_path = loader::default_policy_dir()
        .unwrap()
        .join(format!("{name}.toml"));
    let mut doc: toml_edit::DocumentMut = std::fs::read_to_string(&policy_path)
        .unwrap()
        .parse()
        .unwrap();
    doc["sequence"] = toml_edit::value(2_i64);
    let digest = hex::encode(Sha256::digest(ENABLEMENT_NONCE.as_bytes()));
    doc["protections"]["profile"] = toml_edit::value(name);
    doc["protections"]["endpoint_host"] = toml_edit::value("primary.example.invalid");
    doc["protections"]["oracle_host"] = toml_edit::value("oracle.example.invalid");
    doc["protections"]["installation_nonce_sha256"] = toml_edit::value(digest);
    let signed = signed_policy_text(&doc.to_string(), &owner);
    std::fs::write(&policy_path, signed).unwrap();

    let window = default_policy_window_state_path_for(name);
    std::fs::create_dir_all(window.parent().unwrap()).unwrap();
    load_verified_policy(
        &PolicyLoad {
            path: &policy_path,
            profile: &profile,
            profile_name: name,
            owner_pubkey: &owner.verifying_key().to_bytes(),
            owner_source: OwnerKeySource::Keyring,
            window_path: &window,
        },
        stellar_agent_core::policy::v1::PolicyStateStore::new(),
        PinMode::Advance,
    )
    .unwrap();
    put_keyring(
        &mainnet_enablement_entry_ref(&profile.policy_window_state_key_id),
        ENABLEMENT_NONCE,
    );
}

struct OfflineWorkerAdapter {
    store: Arc<OfflineStore>,
    transport: String,
    profiles: RefCell<Vec<String>>,
    cancelled: Cell<bool>,
    fail_identities: bool,
    approval_pin: [u8; 32],
}

/// The adapter of an attempt that is cancelled once the named file exists.
#[cfg(unix)]
struct CancelledOnce<'a>(&'a OfflineWorkerAdapter, &'a Path);

#[cfg(unix)]
impl Adapter for CancelledOnce<'_> {
    fn initialize(&self) -> Result<(), Refusal> {
        self.0.initialize()
    }
    fn command(&self, bin: &Path, home: &Path) -> Result<Command, Refusal> {
        self.0.command(bin, home)
    }
    fn primary(&self, profile: &Profile) -> Result<StellarRpcClient, Refusal> {
        self.0.primary(profile)
    }
    fn grant(&self) -> &str {
        self.0.grant()
    }
    fn cancelled(&self) -> bool {
        self.1.exists()
    }
}

impl Adapter for OfflineWorkerAdapter {
    fn initialize(&self) -> Result<(), Refusal> {
        assert!(
            !self.fail_identities,
            "no native initialization without identities"
        );
        keyring_core::set_default_store(self.store.clone());
        Ok(())
    }
    fn command(&self, bin: &Path, home: &Path) -> Result<Command, Refusal> {
        let mut command = stellar_agent_test_support::cli_child::cli_command(bin, home)
            .map_err(|_| platform::refused("child", "isolation_failed"))?;
        command
            .arg("offline-grant")
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/offline/browser-session",
            )
            .env("STELLAR_AGENT_TEST_KEYRING", "platform")
            .env(
                "STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING",
                "real-platform-keyring",
            );
        Ok(command)
    }
    fn primary(&self, profile: &Profile) -> Result<StellarRpcClient, Refusal> {
        NetworkContext::new(Caip2::Testnet, profile.rpc_url.clone())
            .with_test_transport_routes(&[(
                provider_host(&profile.rpc_url).unwrap().as_str(),
                &self.transport,
            )])
            .primary_client()
            .map_err(|_| platform::refused("readiness", "client_failed"))
    }
    fn grant(&self) -> &str {
        "offline-grant"
    }
    fn cancelled(&self) -> bool {
        self.cancelled.get()
    }
    fn generate_identities(&self) -> Result<Identities, Refusal> {
        if self.fail_identities {
            return Err(ephemeral::refused("identities", "random_unavailable"));
        }
        Ok(fixed_identities())
    }
    fn invoke(
        &self,
        context: &ChildContext<'_>,
        stage: &'static str,
        args: &[String],
        _: Option<(&str, &str)>,
        input: Option<&str>,
    ) -> Result<serde_json::Value, Refusal> {
        if matches!(
            stage,
            "local_init" | "local_oracle" | "init" | "oracle_configuration"
        ) {
            if matches!(stage, "local_init" | "init") {
                self.profiles.borrow_mut().push(args[3].clone());
            }
            let mut command =
                stellar_agent_test_support::cli_child::cli_command(binary(), context.home).unwrap();
            command.args(args);
            platform::execute_owned(
                &mut command,
                stage,
                || false,
                std::time::Duration::from_secs(30),
                input,
            )?;
            return Ok(serde_json::Value::Null);
        }
        if stage == "initial_sign" && self.profiles.borrow().len() == 2 {
            let name = self.profiles.borrow().last().unwrap().clone();
            let policy = std::fs::read_to_string(
                loader::default_policy_dir()
                    .unwrap()
                    .join(format!("{name}.toml")),
            )
            .unwrap();
            let body: toml_edit::DocumentMut = policy.parse().unwrap();
            assert_eq!(
                body["protections"]["approval_cert_spki_sha256"].as_str(),
                Some(hex::encode(self.approval_pin).as_str()),
                "policy pin before initial_sign"
            );
        }
        if stage == "audit_key" {
            let name = self.profiles.borrow().last().unwrap().clone();
            offline_provision_profile(&name);
            return Ok(serde_json::Value::Null);
        }
        if stage == "check" {
            return Ok(passed_check());
        }
        Ok(serde_json::Value::Null)
    }
}

struct OfflineReadiness {
    fail_on_call: Option<usize>,
    calls: Cell<usize>,
    timeline: Arc<Mutex<Vec<String>>>,
}

impl OfflineReadiness {
    fn new(timeline: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            fail_on_call: None,
            calls: Cell::new(0),
            timeline,
        }
    }
}

impl ReadinessRunner for OfflineReadiness {
    fn check_readiness<'a>(
        &'a self,
        _: &'a ChildContext<'a>,
        profile_name: &'a str,
        _: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<ReadinessObservation, Refusal>> + 'a>> {
        Box::pin(async move {
            let call = self.calls.get() + 1;
            self.calls.set(call);
            self.timeline
                .lock()
                .unwrap()
                .push(format!("readiness_exit:{profile_name}:{call}"));
            if self.fail_on_call == Some(call) {
                return Err(browser::refused("readiness_child", "failed"));
            }
            Ok(ReadinessObservation {
                readiness: "passed".into(),
                audit_anchored_count: call as u64,
                audit_path_digest: "c".repeat(64),
                audit_verified_at_ms: 1_700_000_000_000,
                ledger_close_time: 1_700_000_000,
                observed_at_ms: 1_700_000_000_500,
            })
        })
    }
}

/// Real in-process attestation + durable consent commit using a TestAuthenticator,
/// matching the exact CLI `approve serve` / `approve --id` durable write path.
#[allow(
    clippy::too_many_arguments,
    reason = "offline consent attestation fixture"
)]
fn attest_and_commit_offline(
    profile: &Profile,
    profile_name: &str,
    pending_path: &Path,
    policy: &VerifiedPolicy,
    target: &ConsentTarget<'_>,
    consent_origin: &str,
    authenticator: &TestAuthenticator,
    sign_count: u32,
    queued_under_contention: bool,
) {
    let mut pending = PendingApprovalStore::open(pending_path.to_path_buf()).unwrap();
    let entry = pending.get(target.approval_nonce).unwrap().clone();
    let binding = stellar_agent_core::approval::AttestationBinding::new(
        profile_name,
        Caip2::Testnet.caip2_str(),
    );
    let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
    let identity = match target.expected_pin_hex {
        Some(pin_hex) => {
            let pin: [u8; 32] = hex::decode(pin_hex).unwrap().try_into().unwrap();
            let id = stellar_agent_core::approval::ListenerIdentity::capture(policy).unwrap();
            assert_eq!(id.cert_spki_sha256(), pin);
            Some(id)
        }
        None => None,
    };
    let listener = match &identity {
        Some(id) => stellar_agent_core::approval::PresenceListener::SignedOrigin(id),
        None => stellar_agent_core::approval::PresenceListener::Loopback(consent_origin),
    };
    let now_instant = std::time::Instant::now();
    let issued = stellar_agent_core::approval::issue_mainnet_intent_presence(
        &entry,
        &binding,
        policy,
        listener,
        target.expected_intent,
        now_ms,
        now_instant,
    )
    .unwrap();
    let rp_id = url::Url::parse(consent_origin)
        .unwrap()
        .host_str()
        .unwrap()
        .to_owned();
    let raw = authenticator.assert(
        MainnetConsentFixture::challenge_bytes(&issued),
        consent_origin,
        &rp_id,
        0x05,
        sign_count,
    );
    let presence = stellar_agent_core::approval::verify_mainnet_presence(
        issued,
        MainnetConsentFixture::input(&raw),
        now_ms,
        now_instant,
    )
    .unwrap();

    let window = PersistedWindowStore::for_profile(profile_name);
    if queued_under_contention {
        let outbox = stellar_agent_network::policy_state::approvals::consent_evidence_outbox(
            profile,
            profile_name,
            BindingCheck::Enforce,
        )
        .unwrap();
        let view = ApprovalStatus::new(&window, profile)
            .find_by_nonce(target.approval_nonce)
            .unwrap()
            .unwrap();
        let reservation = stellar_agent_network::operation_entry::ConsentAdmission::reacquire(
            &window,
            profile,
            view.record.operation_id,
            &view.record.facts(),
            &outbox,
        )
        .unwrap();
        let reserved_outbox = outbox.with_evidence_reservation(reservation);
        let (_, reference) = attest_and_persist_with_row(
            &mut pending,
            &entry,
            &ATTESTATION_KEY,
            &binding,
            Surface::Cli,
            ConsentAudit::Outbox(&reserved_outbox),
            ConsentAuthorization::Mainnet { presence, policy },
            |_, _| unreachable!(),
        )
        .unwrap();
        assert!(reference.is_some(), "contention must select outbox row");
        drop(reserved_outbox);
    } else {
        let mut writer = approval_fixture::seed_writer(profile, profile_name).unwrap();
        attest_and_persist_with_row(
            &mut pending,
            &entry,
            &ATTESTATION_KEY,
            &binding,
            Surface::Serve,
            ConsentAudit::Writer(&mut writer),
            ConsentAuthorization::Mainnet { presence, policy },
            |_, _| unreachable!(),
        )
        .unwrap();
        drop(writer);
    }

    let authority =
        stellar_agent_core::approval::MainnetApprovalAuthority::for_profile(profile_name).unwrap();
    let admission = authority.admit().unwrap();
    let completion = publication_completion_admitted(
        &pending,
        &window,
        profile,
        profile_name,
        target.approval_nonce,
        policy,
        &admission,
    )
    .unwrap();
    drop(pending);
    drop(admission);
    commit_consent(&window, profile, &completion).unwrap();
}

struct OfflineDriver {
    local_auth: TestAuthenticator,
    signed_auth: TestAuthenticator,
    counter: Cell<u32>,
    next_local_consent_port: Cell<u16>,
    timeline: Arc<Mutex<Vec<String>>>,
    fail_stage: Option<&'static str>,
    expire_policy_on_check: Option<usize>,
    policy_checks: Cell<usize>,
    panic_on_stage: Option<&'static str>,
    fail_cleanup: bool,
    substitute_local_for_remote: bool,
}

impl OfflineDriver {
    fn new(timeline: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            local_auth: TestAuthenticator::from_seed([0x31; 32], vec![0x41; 16]),
            signed_auth: TestAuthenticator::from_seed([0x32; 32], vec![0x42; 16]),
            counter: Cell::new(1),
            next_local_consent_port: Cell::new(4201),
            timeline,
            fail_stage: None,
            expire_policy_on_check: None,
            policy_checks: Cell::new(0),
            panic_on_stage: None,
            fail_cleanup: false,
            substitute_local_for_remote: false,
        }
    }

    fn next_local_port(&self) -> u16 {
        let port = self.next_local_consent_port.get();
        self.next_local_consent_port.set(port + 1);
        port
    }

    fn next_count(&self) -> u32 {
        let count = self.counter.get();
        self.counter.set(count + 1);
        count
    }

    fn credential_of(auth: &TestAuthenticator) -> MainnetApprovalCredential {
        MainnetApprovalCredential::from_raw(auth.credential_id(), &auth.public_key_sec1()).unwrap()
    }
}

impl BrowserSessionDriver for OfflineDriver {
    fn enroll_local_control<'a>(
        &'a self,
        _: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<EnrolledCredential, Refusal>> + 'a>> {
        Box::pin(async move {
            self.timeline.lock().unwrap().push("enroll_local".into());
            Ok(EnrolledCredential {
                credential: Self::credential_of(&self.local_auth),
                mode: EnrollmentMode::LocalControl,
                origin: "http://localhost:4100".into(),
                rp_id: MAINNET_APPROVAL_RP_ID.into(),
                entry_surface: ENROLLMENT_SURFACE,
                authenticator_mode: AUTHENTICATOR_MODE,
            })
        })
    }

    fn enroll_signed_origin<'a>(
        &'a self,
        _: &'a str,
        _: &'a Profile,
        route: &'a Route,
        _: &'a TlsFiles,
    ) -> Pin<Box<dyn Future<Output = Result<EnrolledCredential, Refusal>> + 'a>> {
        Box::pin(async move {
            self.timeline.lock().unwrap().push("enroll_signed".into());
            if self.fail_stage == Some("enroll_signed") {
                return Err(browser::refused("signed_enrollment", "offline_refused"));
            }
            let auth = if self.substitute_local_for_remote {
                &self.local_auth
            } else {
                &self.signed_auth
            };
            Ok(EnrolledCredential {
                credential: Self::credential_of(auth),
                mode: EnrollmentMode::SignedRemote,
                origin: route.origin.as_str().into(),
                rp_id: route.origin.rp_id().into(),
                entry_surface: ENROLLMENT_SURFACE,
                authenticator_mode: AUTHENTICATOR_MODE,
            })
        })
    }

    fn verify_enrollment_failures<'a>(
        &'a self,
        _: &'a str,
        _: &'a Profile,
        _: &'a Route,
        _: &'a TlsFiles,
    ) -> Pin<Box<dyn Future<Output = Result<EnrollmentFailuresReport, Refusal>> + 'a>> {
        Box::pin(async move {
            self.timeline
                .lock()
                .unwrap()
                .push("enrollment_failures".into());
            if self.fail_stage == Some("enrollment_failures") {
                return Err(browser::refused("enrollment_failures", "offline_refused"));
            }
            Ok(EnrollmentFailuresReport {
                cancel_exported_none: true,
                wrong_confirmation_refused: true,
                reused_bootstrap_refused: true,
                expired_bootstrap_refused: true,
                exhausted_code_attempts_refused: true,
                bad_registration_wrong_challenge_refused: true,
                bad_registration_wrong_origin_refused: true,
                bad_registration_wrong_rp_refused: true,
                bad_registration_missing_uv_refused: true,
                no_policy_written: true,
            })
        })
    }

    fn verify_trust_and_admission<'a>(
        &'a self,
        _: &'a str,
        _: &'a Profile,
        _: &'a Route,
        _: &'a TlsFiles,
        _: &'a PeerTrust,
    ) -> Pin<Box<dyn Future<Output = Result<TrustAndAdmissionReport, Refusal>> + 'a>> {
        Box::pin(async move {
            self.timeline
                .lock()
                .unwrap()
                .push("trust_and_admission".into());
            if self.fail_stage == Some("trust_and_admission") {
                return Err(browser::refused("trust_and_admission", "prebind_refused"));
            }
            Ok(TrustAndAdmissionReport {
                positive_trusted_loaded: true,
                untrusted_chain_with_valid_pin_refused_tls: true,
                pin_mismatch_with_trusted_cert_refused_prebind: true,
                prebind_refusal_started_no_browser: true,
                independent_backend_port_preserved: true,
            })
        })
    }

    fn probe_live_headers<'a>(
        &'a self,
        permit: browser::ReadinessPermit,
        _: &'a str,
        _: &'a Profile,
        route: &'a Route,
        _: &'a PeerTrust,
        _: &'a dyn Adapter,
        _: &'a ChildContext<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<PeerProbeReport, Refusal>> + 'a>> {
        Box::pin(async move {
            let _ = permit;
            {
                let mut timeline = self.timeline.lock().unwrap();
                timeline.push("consent_child_start:live_header_probes".into());
                timeline.push("live_header_probes".into());
            }
            Ok(PeerProbeReport {
                observed_spki_matches_pin: true,
                foreign_host_status: 421,
                foreign_origin_status: 403,
                forwarded_host_status: 421,
                dial_host: "127.0.0.1".into(),
                dial_port: route.bind.port(),
                server_name: route.origin.rp_id().into(),
                authority: route.authority().into(),
            })
        })
    }

    fn verify_isolated_controls<'a>(
        &'a self,
        _: &'a Route,
        _: &'a VerifiedPolicy,
    ) -> Pin<Box<dyn Future<Output = Result<IsolatedControlReport, Refusal>> + 'a>> {
        Box::pin(async move {
            self.timeline
                .lock()
                .unwrap()
                .push("isolated_controls".into());
            Ok(IsolatedControlReport {
                label: "isolated-control",
                separate_browser_process: true,
                separate_nss_profile: true,
                resolver_rules_isolated_to_control: true,
                positive_route_retained_during_controls: true,
                foreign_rp_security_error: true,
                control_credential_id: "isolated-control-cred-id".into(),
                control_credential_enrolled_and_listed: true,
                control_same_origin_verified: true,
                control_foreign_origin_assertion_produced: true,
                control_foreign_origin_error: "approval.presence_invalid".into(),
            })
        })
    }

    fn drive_consent<'a>(
        &'a self,
        permit: browser::ReadinessPermit,
        surface: &'a ConsentSurface,
        profile_name: &'a str,
        profile: &'a Profile,
        policy: &'a VerifiedPolicy,
        pending_path: &'a Path,
        target: &'a ConsentTarget<'a>,
        expected_signed_origin: Option<&'a str>,
        adapter: &'a dyn Adapter,
        context: &'a ChildContext<'a>,
        readiness: &'a dyn ReadinessRunner,
        env: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<PageConsentObservation, Refusal>> + 'a>> {
        Box::pin(async move {
            let _ = permit;
            let label = match surface {
                ConsentSurface::LocalInbox => "consent_local_inbox",
                ConsentSurface::SignedInbox => "consent_signed_inbox",
                ConsentSurface::LocalOneShot { .. } => "consent_local_oneshot",
                ConsentSurface::SignedOneShot { .. } => "consent_signed_oneshot",
                ConsentSurface::YesRefusal { .. } => "consent_yes",
                ConsentSurface::Pay { .. } => "consent_pay",
            };
            {
                let mut timeline = self.timeline.lock().unwrap();
                timeline.push(format!("consent_child_start:{label}"));
                timeline.push(label.into());
            }
            if self.panic_on_stage == Some(label) {
                panic!("simulated offline stage unwind");
            }
            // Validate real CLI command construction for every consent surface: no
            // stored-material slot and no pin slot reaches a consent child.
            let cmd = consent::consent_command(adapter, context, profile_name, surface)?;
            assert!(cmd.get_envs().all(|(k, v)| v.is_none()
                || (!ephemeral::RETIRED_SLOTS.iter().any(|slot| k == *slot)
                    && k != ephemeral::PIN_SLOT)));
            // One-shot surfaces finish UV-off cancellation, acquire fresh readiness, and start
            // a fresh eligible ceremony before UV-on consent.
            if matches!(
                surface,
                ConsentSurface::LocalOneShot { .. } | ConsentSurface::SignedOneShot { .. }
            ) {
                if expected_signed_origin.is_none() {
                    let _cancelled_port = self.next_local_port();
                }
                let (_, fresh_permit) =
                    browser::acquire_readiness_permit(readiness, context, profile_name, env)
                        .await?;
                let _ = fresh_permit;
                self.timeline
                    .lock()
                    .unwrap()
                    .push(format!("consent_child_start:{label}_fresh"));
            }
            let (auth, consent_origin) = match expected_signed_origin {
                Some(signed) => (&self.signed_auth, signed.to_owned()),
                None => {
                    // Local consent children bind fresh ephemeral ports distinct from enrollment (4100).
                    let port = self.next_local_port();
                    (&self.local_auth, format!("http://localhost:{port}"))
                }
            };
            attest_and_commit_offline(
                profile,
                profile_name,
                pending_path,
                policy,
                target,
                &consent_origin,
                auth,
                self.next_count(),
                false,
            );
            let rp_id = url::Url::parse(&consent_origin)
                .unwrap()
                .host_str()
                .unwrap()
                .to_owned();
            Ok(PageConsentObservation {
                idle_calls_zero: true,
                subject_and_amount_matched: true,
                uv_required_get_invoked: true,
                uv_off_refused_without_consent: true,
                handoff_origin: consent_origin.clone(),
                origin_observed: consent_origin,
                rp_id_observed: rp_id,
            })
        })
    }

    fn verify_queued_recovery<'a>(
        &'a self,
        profile_name: &'a str,
        profile: &'a Profile,
        policy: &'a VerifiedPolicy,
        pending_path: &'a Path,
        target: &'a ConsentTarget<'a>,
        _: &'a dyn Adapter,
        context: &'a ChildContext<'a>,
        readiness: &'a dyn ReadinessRunner,
        env: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<QueuedRecovery, Refusal>> + 'a>> {
        Box::pin(async move {
            if self.fail_stage == Some("queued_recovery") {
                self.timeline.lock().unwrap().push("queued_recovery".into());
                return Err(browser::refused("queued_recovery", "offline_refused"));
            }
            let (_, permit) =
                browser::acquire_readiness_permit(readiness, context, profile_name, env).await?;
            let _ = permit;
            {
                let mut timeline = self.timeline.lock().unwrap();
                timeline.push("consent_child_start:queued_recovery".into());
                timeline.push("queued_recovery".into());
            }
            let holder = ContentionHolder::acquire(profile, profile_name)?;
            attest_and_commit_offline(
                profile,
                profile_name,
                pending_path,
                policy,
                target,
                target.expected_origin,
                &self.signed_auth,
                self.next_count(),
                true,
            );
            consent::verify_queued_delivery_recovery(
                profile,
                profile_name,
                pending_path,
                policy,
                target,
                holder,
            )
        })
    }

    fn verify_reject_and_cancel<'a>(
        &'a self,
        profile_name: &'a str,
        _: &'a Profile,
        _: &'a VerifiedPolicy,
        _: &'a Path,
        _: &'a dyn Adapter,
        context: &'a ChildContext<'a>,
        readiness: &'a dyn ReadinessRunner,
        env: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<RejectAndCancelReport, Refusal>> + 'a>> {
        Box::pin(async move {
            if self.fail_stage == Some("reject_and_cancel") {
                self.timeline
                    .lock()
                    .unwrap()
                    .push("reject_and_cancel".into());
                return Err(browser::refused("reject_and_cancel", "offline_refused"));
            }
            let (_, inbox_permit) =
                browser::acquire_readiness_permit(readiness, context, profile_name, env).await?;
            let _ = inbox_permit;
            self.timeline
                .lock()
                .unwrap()
                .push("consent_child_start:reject_inbox".into());
            let (_, oneshot_permit) =
                browser::acquire_readiness_permit(readiness, context, profile_name, env).await?;
            let _ = oneshot_permit;
            {
                let mut timeline = self.timeline.lock().unwrap();
                timeline.push("consent_child_start:cancel_oneshot".into());
            }
            let (_, yes_permit) =
                browser::acquire_readiness_permit(readiness, context, profile_name, env).await?;
            let _ = yes_permit;
            {
                let mut timeline = self.timeline.lock().unwrap();
                timeline.push("consent_child_start:consent_yes".into());
                timeline.push("reject_and_cancel".into());
            }
            Ok(RejectAndCancelReport {
                cookie_only_reject_refused: true,
                authenticated_reject_recorded_no_consent: true,
                oneshot_cancel_no_fabricated_reject_or_consent: true,
                yes_flag_refused_without_consent: true,
            })
        })
    }

    fn verify_stale_listener<'a>(
        &'a self,
        profile_name: &'a str,
        _: &'a Profile,
        _: &'a Inputs,
        _: &'a Secrets,
        _: &'a Route,
        _: &'a TlsFiles,
        _: &'a Path,
        _: &'a dyn Adapter,
        context: &'a ChildContext<'a>,
        readiness: &'a dyn ReadinessRunner,
        env: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<StaleListenerReport, Refusal>> + 'a>> {
        Box::pin(async move {
            if self.fail_stage == Some("stale_listener") {
                self.timeline.lock().unwrap().push("stale_listener".into());
                return Err(browser::refused("stale_listener", "offline_refused"));
            }
            let (_, initial_permit) =
                browser::acquire_readiness_permit(readiness, context, profile_name, env).await?;
            let _ = initial_permit;
            self.timeline
                .lock()
                .unwrap()
                .push("consent_child_start:stale_initial".into());
            let (_, restart_permit) =
                browser::acquire_readiness_permit(readiness, context, profile_name, env).await?;
            let _ = restart_permit;
            {
                let mut timeline = self.timeline.lock().unwrap();
                timeline.push("consent_child_start:stale_restarted".into());
                timeline.push("stale_listener".into());
            }
            Ok(StaleListenerReport {
                same_pin_resign_refused_stale_listener: true,
                changed_pin_returned_redacted_404: true,
                profile_drift_invalidated_listener: true,
                restarted_listener_succeeded: true,
            })
        })
    }

    fn verify_assertion_reuse<'a>(
        &'a self,
        profile_name: &'a str,
        _: &'a Profile,
        _: &'a VerifiedPolicy,
        _: &'a Route,
        _: &'a Path,
        _: &'a dyn Adapter,
        context: &'a ChildContext<'a>,
        readiness: &'a dyn ReadinessRunner,
        env: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<AssertionReuseReport, Refusal>> + 'a>> {
        Box::pin(async move {
            if self.fail_stage == Some("assertion_reuse") {
                self.timeline.lock().unwrap().push("assertion_reuse".into());
                return Err(browser::refused("assertion_reuse", "offline_refused"));
            }
            let (_, permit) =
                browser::acquire_readiness_permit(readiness, context, profile_name, env).await?;
            let _ = permit;
            {
                let mut timeline = self.timeline.lock().unwrap();
                timeline.push("consent_child_start:assertion_reuse".into());
                timeline.push("assertion_reuse".into());
            }
            Ok(AssertionReuseReport {
                replayed_assertion_refused: true,
                no_duplicate_authority: true,
            })
        })
    }

    fn verify_payment<'a>(
        &'a self,
        profile_name: &'a str,
        _: &'a Profile,
        payment: ExpectedPayment<'a>,
        _: &'a Route,
        _: &'a str,
        _: &'a Path,
        _: &'a dyn Adapter,
        context: &'a ChildContext<'a>,
        readiness: &'a dyn ReadinessRunner,
        env: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<ProvenPayment, Refusal>> + 'a>> {
        Box::pin(async move {
            if self.fail_stage == Some("payment") {
                return Err(browser::refused("payment", "offline_refused"));
            }
            assert_ne!(payment.source, payment.destination);
            // The installed policy lists the recipient and asks approval of the amount.
            let policy = loader::default_policy_dir()
                .unwrap()
                .join(format!("{profile_name}.toml"));
            let policy: toml::Table =
                toml::from_str(&std::fs::read_to_string(policy).unwrap()).unwrap();
            assert_eq!(
                pay_limits(&policy, payment.destination),
                (true, Some(payment.amount_stroops - 1))
            );
            let (_, permit) =
                browser::acquire_readiness_permit(readiness, context, profile_name, env).await?;
            let _ = permit;
            let mut timeline = self.timeline.lock().unwrap();
            timeline.push("consent_child_start:payment".into());
            timeline.push("payment".into());
            Ok(ProvenPayment {
                tx_hash: "d".repeat(64),
                ledger: 1,
            })
        })
    }

    fn seed_payment<'a>(
        &'a self,
        profile_name: &'a str,
        profile: &'a Profile,
        policy: &'a VerifiedPolicy,
        pending_path: &'a Path,
        canonical_intent: bool,
    ) -> Pin<Box<dyn Future<Output = Result<SeededSubject, Refusal>> + 'a>> {
        Box::pin(async move {
            if !canonical_intent {
                self.timeline.lock().unwrap().push("seed_envelope".into());
            }
            consent::build_and_seed_payment(
                profile_name,
                profile,
                policy,
                pending_path,
                DEMO_DESTINATION,
                DEMO_AMOUNT_STROOPS,
                DEMO_TTL_MS,
                canonical_intent,
            )
        })
    }

    fn check_policy_fresh<'a>(
        &'a self,
        profile: &'a Profile,
        profile_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedPolicy, Refusal>> + 'a>> {
        Box::pin(async move {
            let count = self.policy_checks.get() + 1;
            self.policy_checks.set(count);
            if self.expire_policy_on_check == Some(count) {
                return Err(browser::refused("policy", "expired"));
            }
            platform::verified_installation_policy(profile, profile_name)
        })
    }

    fn stop_and_cleanup<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>> {
        Box::pin(async move {
            self.timeline.lock().unwrap().push("driver_cleanup".into());
            if self.fail_cleanup {
                Err(browser::refused("browser_cleanup", "join_failed"))
            } else {
                Ok(())
            }
        })
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Existing helper-level tests (retained and strengthened)
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial_test::parallel]
async fn browser_runner_route_refuses_metadata_before_reading_secrets() {
    let tls = generated_tls();
    let leaf = tls.leaf();
    let route = Route::validate(&browser_manifest(), leaf.pin).unwrap();
    assert_eq!(route.bind.to_string(), "127.0.0.1:8443");
    assert_eq!(route.environment, "offline");
    assert_eq!(route.configuration, "revision-1");
    assert_eq!(
        route.resolver_rule(),
        "MAP approve.example.invalid 127.0.0.1"
    );
    let endpoint = route.endpoint();
    assert_eq!(
        (endpoint.dial_host, endpoint.dial_port),
        ("127.0.0.1", 8443)
    );
    assert_eq!(endpoint.server_name, "approve.example.invalid");
    assert_eq!(endpoint.authority, "approve.example.invalid:8443");
    type Change = fn(&mut providers::Manifest);
    let cases: [(Change, &str, &str); 10] = [
        (
            |m| m.remote.reference = "other".into(),
            "route",
            "unsupported",
        ),
        (
            |m| m.remote.origin = "https://approve.example.invalid".into(),
            "origin",
            "explicit_unprivileged_port_required",
        ),
        (
            |m| m.remote.origin = "https://approve.example.invalid:1023".into(),
            "origin",
            "explicit_unprivileged_port_required",
        ),
        (
            |m| m.remote.origin = "http://approve.example.invalid:8443".into(),
            "origin",
            "invalid",
        ),
        (
            |m| m.remote.rp = "foreign.example.invalid".into(),
            "rp",
            "origin_mismatch",
        ),
        (
            |m| m.remote.tls.reference = "pem-bundle-v1".into(),
            "tls_setup",
            "unsupported",
        ),
        (
            |m| m.remote.tls.reference = "other".into(),
            "tls_setup",
            "unsupported",
        ),
        (
            |m| m.remote.tls.no_secret = false,
            "tls_setup",
            "unsupported",
        ),
        (
            |m| m.remote.tls.secret_refs.push("STORED_TLS".into()),
            "tls_setup",
            "unsupported",
        ),
        (
            |m| {
                m.remote.tls.reference = "pem-bundle-v1".into();
                m.remote.tls.no_secret = false;
                m.remote.tls.secret_refs.push("STORED_TLS".into());
            },
            "tls_setup",
            "unsupported",
        ),
    ];
    for (change, field, category) in cases {
        let mut manifest = browser_manifest();
        change(&mut manifest);
        assert_eq!(
            Route::validate(&manifest, leaf.pin).refusal(),
            browser::refused(field, category)
        );
    }
    for local in [false, true] {
        let mut env = FullEnv::new();
        env.edit(providers::MANIFEST, "approve.example.invalid", "127.0.0.1");
        if local {
            env.put(
                platform::PLATFORM,
                &signed_platform_toml(None)
                    .replace("origin_mode = 'signed'", "origin_mode = 'local'")
                    .replace("rp_id = 'approve.example.invalid'", "rp_id = 'localhost'")
                    .replace(
                        "approval_origin = 'https://approve.example.invalid:8443'\n",
                        "",
                    ),
            );
        } else {
            env.edit(providers::MANIFEST, "generated-per-run-v1", "pem-bundle-v1");
        }
        let factory = OfflineFactory::default();
        assert_eq!(
            browser::stage_attempt(&env, &factory, &MockHost::valid(leaf), binary(), true)
                .await
                .refusal(),
            if local {
                browser::refused("origin_mode", "signed_required")
            } else {
                browser::refused("tls_setup", "unsupported")
            }
        );
        assert_eq!(env.secret_reads.get(), 0);
        assert!(factory.calls.borrow().is_empty());
    }
    // A present retired TLS slot refuses in public parsing, before any generation.
    for slot in &ephemeral::RETIRED_SLOTS[4..] {
        for value in ["stored-sentinel", ""] {
            let mut env = FullEnv::new();
            env.put(slot, value);
            let error = browser::stage_attempt(
                &env,
                &OfflineFactory::default(),
                &MockHost::valid(leaf),
                binary(),
                true,
            )
            .await
            .err()
            .unwrap();
            assert_eq!(error, ephemeral::refused("retired_slot", "present"));
            assert_eq!(env.secret_reads.get(), 0);
        }
    }
}

#[test]
#[serial_test::serial]
#[cfg(unix)]
fn browser_tls_files_are_private_fresh_and_removed() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    let first = generated_tls();
    let second = generated_tls();
    assert_ne!(
        first.leaf().issuer_pem.as_bytes(),
        second.leaf().issuer_pem.as_bytes()
    );
    assert_ne!(
        first.leaf().key_pem.as_bytes(),
        second.leaf().key_pem.as_bytes()
    );
    assert_ne!(first.pin(), second.pin());
    browser::Pair::check(
        first.leaf().chain_pem().as_bytes(),
        first.leaf().key_pem.as_bytes(),
        Some(first.leaf().issuer_pem.as_bytes()),
        &first.pin(),
    )
    .unwrap();
    assert_eq!(
        browser::Pair::check(
            first.leaf().chain_pem().as_bytes(),
            first.leaf().key_pem.as_bytes(),
            Some(first.leaf().issuer_pem.as_bytes()),
            &second.pin()
        )
        .refusal(),
        browser::refused("tls_bundle", "pair_or_pin_invalid")
    );
    assert_eq!(
        GeneratedTls::generate("bad host").refusal(),
        ephemeral::refused("tls", "generation_failed")
    );
    let tls = first;
    let leaf = tls.leaf();
    let route = Route::validate(&browser_manifest(), leaf.pin).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("attempt");
    let files = TlsFiles::create(&path, &tls).unwrap();
    assert_eq!(PERMISSION_BITS_MASK, 0o777);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & PERMISSION_BITS_MASK,
        0o700
    );
    for name in ["chain.pem", "key.pem", "ca.pem"] {
        assert_eq!(
            std::fs::metadata(path.join(name))
                .unwrap()
                .permissions()
                .mode()
                & PERMISSION_BITS_MASK,
            0o600
        );
        assert!(TlsFiles::write_new(&path.join(name), b"replacement").is_err());
    }
    let fixture = MainnetConsentFixture::on_chain("browser-files", Caip2::Testnet);
    let mut profile = fixture.profile().clone();
    files.configure(&mut profile, &route).unwrap();
    let remote = profile.remote_approval.as_ref().unwrap();
    assert!(remote.enabled);
    assert_eq!(remote.bind, "127.0.0.1:8443");
    assert_eq!(remote.rp_id, "approve.example.invalid");
    assert_eq!(
        remote.cert_path.as_deref(),
        Some(path.join("chain.pem").as_path())
    );
    assert_eq!(
        remote.key_path.as_deref(),
        Some(path.join("key.pem").as_path())
    );
    assert_eq!(
        TlsFiles::create(&path, &tls).refusal(),
        browser::refused("tls_directory", "fresh_required")
    );
    let alias = temp.path().join("alias");
    symlink(&path, &alias).unwrap();
    assert!(TlsFiles::create(&alias, &tls).is_err());
    assert!(TlsFiles::create(&alias.join("nested"), &tls).is_err());
    assert!(TlsFiles::write_new(&alias, b"replacement").is_err());
    assert_eq!(
        std::fs::read(path.join("chain.pem")).unwrap(),
        leaf.chain_pem().as_bytes()
    );
    files.close().unwrap();
    assert!(!path.exists());
    let files = TlsFiles::create(&path, &tls).unwrap();
    drop(files);
    assert!(!path.exists());
    let files = TlsFiles::create(&path, &tls).unwrap();
    std::fs::rename(&path, temp.path().join("preserved")).unwrap();
    std::fs::write(&path, b"preexisting replacement").unwrap();
    assert_eq!(
        files.close().unwrap_err(),
        browser::refused("tls_cleanup", "failed").teardown()
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"preexisting replacement");
    assert_eq!(
        TlsFiles::create(&path.join("nested"), &tls).refusal(),
        browser::refused("tls_directory", "parent_invalid")
    );
    assert_eq!(
        TlsFiles::create(&temp.path().join("absent/nested"), &tls).refusal(),
        browser::refused("tls_directory", "parent_unavailable")
    );
}

#[tokio::test]
#[serial_test::parallel]
async fn browser_runner_listener_refuses_a_port_collision() {
    let tls = generated_tls();
    let leaf = tls.leaf();
    let first = ControlledPages::start("127.0.0.1:0".parse().unwrap(), leaf, "owned".into())
        .await
        .unwrap();
    let address = first.address();
    let second = ControlledPages::start(address, leaf, "must not bind".into()).await;
    assert_eq!(second.refusal().to_string(), "control_bind_failed");
    first.shutdown().await.unwrap();
    let next = ControlledPages::start(address, leaf, "new attempt".into())
        .await
        .unwrap();
    next.shutdown().await.unwrap();
}

#[test]
#[serial_test::serial]
fn browser_seeded_payment_verifies_canonical_intent_and_releases_writer() {
    let fixture = MainnetConsentFixture::on_chain("browser-seed", Caip2::Testnet);
    let profile = fixture.profile();
    let policy = fixture.current_policy();
    let (mut entry, intent) = fixture.intent_payment(120_000);
    entry.subject_kind = SubjectKind::EnvelopeText;
    let key = &profile.audit_log_hash_chain_key_id;
    keyring_core::Entry::new(&key.service, &key.account)
        .unwrap()
        .set_password(&URL_SAFE_NO_PAD.encode([0x24; 32]))
        .unwrap();
    let record = approval_fixture::seed_payment(
        fixture.name(),
        profile,
        &policy,
        &mut entry,
        Some(&intent),
        &fixture.store_path(),
    )
    .unwrap();
    assert_eq!(record.subject_kind, SubjectKind::IntentDigest);
    assert_eq!(record.subject, *intent.digest().as_bytes());
    assert_eq!(record.nonce, entry.approval_nonce);
    assert!(record.consent.is_none());
    let window = PersistedWindowStore::for_profile(fixture.name());
    let outbox = stellar_agent_network::policy_state::approvals::consent_evidence_outbox(
        profile,
        fixture.name(),
        BindingCheck::Enforce,
    )
    .unwrap();
    assert!(outbox.evidence().unwrap().is_some());
    drop(outbox);
    let mut writer = approval_fixture::seed_writer(profile, fixture.name()).unwrap();
    assert!(writer.has_tip_anchor());
    assert!(approval_fixture::seed_writer(profile, fixture.name()).is_err());
    let mut pending = PendingApprovalStore::open(fixture.store_path()).unwrap();
    let presence = fixture.intent_presence(&entry, &policy, &intent);
    attest_and_persist_with_row(
        &mut pending,
        &entry,
        &ATTESTATION_KEY,
        &fixture.binding(),
        Surface::Cli,
        ConsentAudit::Writer(&mut writer),
        ConsentAuthorization::Mainnet {
            presence,
            policy: &policy,
        },
        |_, _| unreachable!(),
    )
    .unwrap();
    let admission = fixture.authority().admit().unwrap();
    let completion = publication_completion_admitted(
        &pending,
        &window,
        profile,
        fixture.name(),
        &entry.approval_nonce,
        &policy,
        &admission,
    )
    .unwrap();
    let blob: [u8; 32] = URL_SAFE_NO_PAD
        .decode(
            pending
                .get(&entry.approval_nonce)
                .unwrap()
                .attestation_blob_b64
                .as_ref()
                .unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
    drop(pending);
    drop(writer);
    drop(admission);
    commit_consent(&window, profile, &completion).unwrap();
    let facts = ApprovalStatus::new(&window, profile)
        .facts_by_nonce(&entry.approval_nonce)
        .unwrap()
        .unwrap();
    let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
    verify_durable_intent_approval(
        Some(&facts),
        Some(record.operation_id.as_bytes()),
        &blob,
        profile,
        fixture.name(),
        &intent,
        &fixture.decision(120_000),
        &policy,
        now,
    )
    .unwrap();
    drop(approval_fixture::seed_writer(profile, fixture.name()).unwrap());
}

#[test]
#[serial_test::serial]
fn browser_seeded_payment_preserves_envelopes_and_propagates_failures() {
    use stellar_agent_core::approval::{ClassicIntent, IntentBase, witness::ApprovedKind};
    use stellar_agent_network::policy_state::{IntentSlot, OperationRecorder};
    let fixture = MainnetConsentFixture::on_chain("browser-seed-errors", Caip2::Testnet);
    let profile = fixture.profile();
    let policy = fixture.current_policy();
    let (entry, intent) = fixture.intent_payment(120_000);
    assert!(approval_fixture::seed_writer(profile, fixture.name()).is_err());
    assert!(!profile.audit_log_path.exists());
    let key = &profile.audit_log_hash_chain_key_id;
    keyring_core::Entry::new(&key.service, &key.account)
        .unwrap()
        .set_password(&URL_SAFE_NO_PAD.encode([0x24; 32]))
        .unwrap();
    for mut rejected in [
        fixture.entry(ApprovedKind::Claim, 120_000),
        {
            let mut e = entry.clone();
            e.attestation_blob_b64 = Some("already-approved".into());
            e
        },
        {
            let mut e = entry.clone();
            e.expires_at_unix_ms = e.created_at_unix_ms - 1;
            e
        },
    ] {
        assert!(
            approval_fixture::seed_payment(
                fixture.name(),
                profile,
                &policy,
                &mut rejected,
                Some(&intent),
                &fixture.store_path()
            )
            .is_err()
        );
        assert!(!fixture.store_path().exists());
    }
    let changed = ClassicIntent::new(
        IntentBase::new(
            Caip2::Mainnet.caip2_str().into(),
            intent.base().source().into(),
            policy.digest(),
            intent.base().fee_bound_stroops(),
            intent.base().memo().clone(),
        )
        .unwrap(),
        intent.payload().clone(),
    )
    .unwrap();
    assert!(
        approval_fixture::seed_payment(
            fixture.name(),
            profile,
            &policy,
            &mut entry.clone(),
            Some(&changed),
            &fixture.store_path()
        )
        .is_err()
    );
    let mut envelope = fixture.payment(120_000);
    let record = approval_fixture::seed_payment(
        fixture.name(),
        profile,
        &policy,
        &mut envelope,
        None,
        &fixture.store_path(),
    )
    .unwrap();
    assert_eq!(record.subject_kind, SubjectKind::EnvelopeText);
    let window = PersistedWindowStore::for_profile(fixture.name());
    let mut writer = approval_fixture::seed_writer(profile, fixture.name()).unwrap();
    let slot = OperationRecorder::new(&window, profile, &mut writer, "seed-readback")
        .retained_intent(record.operation_id)
        .unwrap()
        .unwrap();
    assert!(matches!(slot, IntentSlot::Envelope { .. }));
    drop(writer);
}

// ─────────────────────────────────────────────────────────────────────────────
// Named orchestration tests
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial_test::serial]
async fn browser_inputs_bind_the_provisioned_attempt() {
    let tls = generated_tls();
    let leaf = tls.leaf();
    let env = FullEnv::new();
    let inputs = Inputs::read_for_browser(&env, binary(), true, Some(leaf.pin)).unwrap();
    let route = Route::validate_for_platform(&inputs).unwrap();
    assert_eq!(env.secret_reads.get(), 0);
    assert_eq!(route.pin(), leaf.pin);
    assert_eq!(
        route.origin.as_str(),
        "https://approve.example.invalid:8443"
    );

    // Platform origin/RP/mode mismatches refuse before opening worker TLS files.
    for (old, new, field, category) in [
        (
            "origin_mode = 'signed'",
            "origin_mode = 'local'",
            "origin_mode",
            "signed_required",
        ),
        (
            "approval_origin = 'https://approve.example.invalid:8443'",
            "approval_origin = 'https://approve.example.invalid:9443'",
            "origin",
            "platform_mismatch",
        ),
    ] {
        let mut bad_env = FullEnv::new();
        if old.contains("origin_mode") {
            bad_env.put(
                platform::PLATFORM,
                &signed_platform_toml(None)
                    .replace("origin_mode = 'signed'", "origin_mode = 'local'")
                    .replace("rp_id = 'approve.example.invalid'", "rp_id = 'localhost'")
                    .replace(
                        "approval_origin = 'https://approve.example.invalid:8443'\n",
                        "",
                    ),
            );
        } else {
            bad_env.edit(platform::PLATFORM, old, new);
        }
        // A local origin takes no pin.
        let pin = if old.contains("origin_mode") {
            None
        } else {
            Some(leaf.pin)
        };
        let bad_inputs = Inputs::read_for_browser(&bad_env, binary(), true, pin).unwrap();
        assert_eq!(
            Route::validate_for_platform(&bad_inputs).refusal(),
            browser::refused(field, category),
            "{old}"
        );
    }

    // Mismatched inherited environment/configuration refuses before secrets or host checks.
    let mut mismatch_env = FullEnv::new();
    mismatch_env.edit(platform::PLATFORM, "offline-revision-1", "stale-revision");
    assert!(Inputs::read_for_browser(&mismatch_env, binary(), true, Some(leaf.pin)).is_err());
    assert_eq!(mismatch_env.secret_reads.get(), 0);

    // Host prerequisite checks: OS, certutil, Chromium, and system CA bundle.
    let host = MockHost::valid(leaf);
    let facts = browser::validate_host_prerequisites(&host, &env, Some(leaf.issuer_pem.as_bytes()))
        .unwrap();
    assert_eq!(facts.chromium_version, "Chromium 150.0.0.0 offline");

    let mut non_linux = MockHost::valid(leaf);
    non_linux.os = "macos";
    assert_eq!(
        browser::validate_host_prerequisites(&non_linux, &env, None).refusal(),
        browser::refused("host", "linux_nss_required")
    );

    let mut no_certutil = MockHost::valid(leaf);
    no_certutil.certutil = None;
    assert_eq!(
        browser::validate_host_prerequisites(&no_certutil, &env, None).refusal(),
        browser::refused("host", "certutil_missing")
    );

    let mut no_chromium = MockHost::valid(leaf);
    no_chromium.chromium = Err(("host", "chromium_missing"));
    assert_eq!(
        browser::validate_host_prerequisites(&no_chromium, &env, None).refusal(),
        browser::refused("host", "chromium_missing")
    );

    let mut empty_ver = MockHost::valid(leaf);
    empty_ver.chromium = Ok((PathBuf::from("/usr/bin/chromium"), "   ".into()));
    assert_eq!(
        browser::validate_host_prerequisites(&empty_ver, &env, None).refusal(),
        browser::refused("host", "chromium_version_missing")
    );

    let mut bad_trust = MockHost::valid(leaf);
    bad_trust.trust_fail = true;
    assert_eq!(
        browser::validate_host_prerequisites(&bad_trust, &env, None).refusal(),
        browser::refused("host", "system_ca_unusable")
    );

    // Worker file open refuses an inherited stored-material slot, bad pin, or corrupted ca.pem.
    let dir = tempfile::tempdir().unwrap();
    let tls_path = dir.path().join("tls");
    let files = TlsFiles::create(&tls_path, &tls).unwrap();
    let mut slotted = FullEnv::new();
    slotted.put(ephemeral::RETIRED_SLOTS[5], "stored-bundle-sentinel");
    assert_eq!(
        TlsFiles::open_worker_files(files.directory(), &leaf.pin, &slotted).refusal(),
        ephemeral::refused("retired_slot", "present")
    );
    let (opened, ca) = TlsFiles::open_worker_files(files.directory(), &leaf.pin, &env).unwrap();
    assert!(ca.is_some());
    assert_eq!(opened.chain_path(), tls_path.join("chain.pem"));
    assert_eq!(opened.key_path(), tls_path.join("key.pem"));
    assert_eq!(opened.ca_path(), Some(tls_path.join("ca.pem")));
    assert_eq!(
        TlsFiles::open_worker_files(files.directory(), &[0x99; 32], &env).refusal(),
        browser::refused("tls_bundle", "pair_or_pin_invalid")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(files.key_path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            TlsFiles::open_worker_files(files.directory(), &leaf.pin, &env).refusal(),
            browser::refused("tls_file", "permissions_invalid")
        );
        std::fs::set_permissions(
            files.key_path(),
            std::fs::Permissions::from_mode(PRIVATE_FILE_MODE),
        )
        .unwrap();
        std::fs::set_permissions(files.directory(), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert_eq!(
            TlsFiles::open_worker_files(files.directory(), &leaf.pin, &env).refusal(),
            browser::refused("tls_directory", "permissions_invalid")
        );
        std::fs::set_permissions(
            files.directory(),
            std::fs::Permissions::from_mode(PRIVATE_DIR_MODE),
        )
        .unwrap();
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(files.directory(), &alias).unwrap();
        assert_eq!(
            TlsFiles::open_worker_files(&alias, &leaf.pin, &env).refusal(),
            browser::refused("tls_directory", "invalid")
        );
        let moved = dir.path().join("moved-key.pem");
        std::fs::rename(files.key_path(), &moved).unwrap();
        std::os::unix::fs::symlink(&moved, files.key_path()).unwrap();
        assert_eq!(
            TlsFiles::open_worker_files(files.directory(), &leaf.pin, &env).refusal(),
            browser::refused("tls_file", "invalid")
        );
        std::fs::remove_file(files.key_path()).unwrap();
        std::fs::rename(&moved, files.key_path()).unwrap();
    }
    let other = generated_tls();
    std::fs::write(files.key_path(), other.leaf().key_pem.as_bytes()).unwrap();
    assert_eq!(
        TlsFiles::open_worker_files(files.directory(), &leaf.pin, &env).refusal(),
        browser::refused("tls_bundle", "pair_or_pin_invalid")
    );
    std::fs::write(files.key_path(), tls.leaf().key_pem.as_bytes()).unwrap();
    std::fs::write(files.ca_path().unwrap(), "not-a-pem").unwrap();
    assert_eq!(
        TlsFiles::open_worker_files(files.directory(), &leaf.pin, &env).refusal(),
        browser::refused("tls_bundle", "ca_invalid")
    );
    std::fs::remove_file(files.ca_path().unwrap()).unwrap();
    assert!(
        TlsFiles::open_worker_files(files.directory(), &leaf.pin, &env)
            .unwrap()
            .1
            .is_none()
    );
    files.close().unwrap();
    let rpc = mock_rpc().await;
    let factory = OfflineFactory {
        transport: Some(rpc.uri()),
        calls: RefCell::new(Vec::new()),
    };
    let roots = tempfile::tempdir().unwrap();
    let _roots = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
        "TMPDIR",
        Some(roots.path().as_os_str()),
    );
    let (root, files, staged_route) = browser::stage_attempt(&env, &factory, &host, binary(), true)
        .await
        .unwrap();
    let (_, ca) =
        TlsFiles::open_worker_files(files.directory(), &staged_route.pin(), &env).unwrap();
    assert!(ca.is_some());
    assert_ne!(staged_route.pin(), leaf.pin);
    let chromium_tmp = root.paths().chromium_tmp_dir();
    #[cfg(unix)]
    assert_eq!(chromium_tmp.parent(), Some(Path::new("/tmp")));
    assert!(std::fs::read_dir(&chromium_tmp).unwrap().next().is_none());
    drop(files);
    drop(root);
    assert!(!chromium_tmp.exists());
    for (slot, old, new, expected) in [
        (
            ephemeral::PIN_SLOT,
            "",
            "ab",
            ephemeral::refused("approval_pin", "internal_slot_present"),
        ),
        (
            platform::PLATFORM,
            "offline-revision-1",
            "stale",
            platform::refused("configuration", "identity_mismatch"),
        ),
        (
            platform::PLATFORM,
            "8443",
            "9443",
            browser::refused("origin", "platform_mismatch"),
        ),
        (
            providers::MANIFEST,
            "runner-loopback-v1",
            "unsupported",
            browser::refused("route", "unsupported"),
        ),
        (
            providers::MANIFEST,
            "generated-per-run-v1",
            "pem-bundle-v1",
            browser::refused("tls_setup", "unsupported"),
        ),
    ] {
        let mut invalid = FullEnv::new();
        if slot == ephemeral::PIN_SLOT {
            invalid.put(slot, new);
        } else {
            invalid.edit(slot, old, new);
        }
        let factory = OfflineFactory::default();
        let error = browser::stage_attempt(&invalid, &factory, &host, binary(), true)
            .await
            .refusal();
        assert_eq!(error, expected, "{slot}: {old}");
        assert_eq!(invalid.secret_reads.get(), 0);
        assert!(
            factory.calls.borrow().is_empty(),
            "validation before provider preflight"
        );
    }
    assert!(std::fs::read_dir(roots.path()).unwrap().next().is_none());
    // An identity generation failure stops the worker before native initialization.
    let home = StateSandbox::temporary().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let tls_files = TlsFiles::create(&home.path().join("tls"), &tls).unwrap();
    let timeline = Arc::new(Mutex::new(Vec::new()));
    let adapter = OfflineWorkerAdapter {
        store: Arc::new(OfflineStore {
            inner: keyring_core::mock::Store::new().unwrap(),
            delete_events: timeline.clone(),
        }),
        transport: rpc.uri(),
        profiles: RefCell::new(Vec::new()),
        cancelled: Cell::new(false),
        fail_identities: true,
        approval_pin: tls.pin(),
    };
    let revision = Command::new("git")
        .args(["log", "-1", "--format=%H"])
        .output()
        .unwrap();
    assert!(revision.status.success());
    let revision = String::from_utf8(revision.stdout).unwrap();
    let worker_browser = browser::OwnedAttemptRoot::browser().unwrap();
    for (old, new, pin, field) in [
        ("offline-revision-1", "stale", tls.pin(), "configuration"),
        ("8443", "9443", tls.pin(), "origin"),
        ("8443", "8443", [0; 32], "tls_bundle"),
    ] {
        let mut worker = FullEnv::new();
        worker.edit(platform::PLATFORM, old, new);
        worker.put("EXPECTED_REVISION", revision.trim());
        worker.put(WORKER, "validate-only");
        worker.put(
            browser::CHROMIUM_TMP,
            worker_browser.paths().chromium_tmp_dir().to_str().unwrap(),
        );
        worker.put(ephemeral::PIN_SLOT, &hex::encode(pin));
        worker.put(browser::TLS_DIR, tls_files.directory().to_str().unwrap());
        let factory = OfflineFactory::default();
        let error = browser::entry::<OfflineDriver, _>(
            &worker,
            &factory,
            &adapter,
            &host,
            &binary(),
            true,
            |_, _, _, _| panic!("validation starts no browser"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.field, field);
        assert_eq!(worker.secret_reads.get(), 0);
        assert!(
            factory.calls.borrow().is_empty(),
            "worker checks before provider preflight"
        );
    }
    #[cfg(unix)]
    for (path, mode) in [None, Some("/tmp/sa-missing00000")]
        .into_iter()
        .flat_map(|path| ["validate-only", "fresh-owned-home"].map(|mode| (path, mode)))
    {
        let attempt = browser::OwnedAttemptRoot::browser().unwrap();
        let _worker_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(attempt.paths().home());
        let mut worker = FullEnv::new();
        worker.put(
            browser::ATTEMPT_ROOT,
            attempt.paths().root().to_str().unwrap(),
        );
        worker.put("EXPECTED_REVISION", revision.trim());
        worker.put(WORKER, mode);
        if let Some(path) = path {
            worker.put(browser::CHROMIUM_TMP, path);
        }
        let error = browser::entry::<OfflineDriver, _>(
            &worker,
            &factory,
            &adapter,
            &host,
            &binary(),
            true,
            |_, _, _, _| panic!("invalid Chromium directory must refuse before browser launch"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.field, "chromium_tmp");
    }
    let error = browser::run_attempt(
        &env,
        &factory,
        &adapter,
        &host,
        &OfflineReadiness::new(timeline.clone()),
        &OfflineDriver::new(timeline.clone()),
        binary(),
        true,
        home.path(),
        tls_files,
        Some(tls.leaf().issuer_pem.as_bytes()),
        &route,
    )
    .await
    .unwrap_err();
    assert_eq!(
        (error.role, error.field, error.category),
        ("material", "identities", "random_unavailable")
    );
    assert!(!error.cleanup_failed);
    assert!(timeline.lock().unwrap().is_empty(), "no stage ran");
}

#[tokio::test]
#[serial_test::serial]
async fn browser_origin_requires_both_trust_and_signed_admission() {
    let tls = generated_tls();
    let leaf = tls.leaf();
    let env = FullEnv::new();
    let inputs = Inputs::read_for_browser(&env, binary(), true, Some(leaf.pin)).unwrap();
    let route = Route::validate_for_platform(&inputs).unwrap();

    // Independent backend dial target preserves non-loopback host & distinct port
    // without rewriting signed SNI or HTTP Host authority.
    let remote_ep = route.endpoint_for_backend("203.0.113.42", 18443);
    assert_eq!(remote_ep.dial_host, "203.0.113.42");
    assert_eq!(remote_ep.dial_port, 18443);
    assert_eq!(remote_ep.server_name, "approve.example.invalid");
    assert_eq!(remote_ep.authority, "approve.example.invalid:8443");

    // Live foreign-header probes directly against a real loopback signed listener.
    let tls_dir = tempfile::tempdir().unwrap();
    let cert_path = tls_dir.path().join("chain.pem");
    let key_path = tls_dir.path().join("key.pem");
    TlsFiles::write_new(&cert_path, leaf.chain_pem().as_bytes()).unwrap();
    TlsFiles::write_new(&key_path, leaf.key_pem.as_bytes()).unwrap();
    let mut fixture = MainnetConsentFixture::with_profile("browser-probe-live", |profile| {
        let mut value = serde_json::to_value(&*profile).unwrap();
        value["chain_id"] = json!(Caip2::Testnet.caip2_str());
        value["network_passphrase"] = json!(Caip2::Testnet.network_passphrase());
        value["protections"] = json!("mainnet-equivalent");
        value["version"] = json!(3);
        *profile = serde_json::from_value(value).unwrap();
        profile.remote_approval = Some(
            serde_json::from_value(json!({
                "enabled": true,
                "bind": "127.0.0.1:0",
                "rp_id": "approve.example.invalid",
                "cert_path": cert_path,
                "key_path": key_path,
            }))
            .unwrap(),
        );
    });
    fixture.sign_signed_origin_policy(&[&fixture_authenticator()], &leaf.pin);
    let current = fixture.authority().load_current().unwrap();
    let profile = current.profile();
    let remote = profile.remote_approval.as_ref().unwrap();
    let decision = DecisionContext::new(
        ApprovalContext::from_profile(fixture.name(), profile),
        fixture.store_path(),
        profile.attestation_key_id.clone(),
        OwnerKeyContext::for_profile(fixture.name(), profile),
        Arc::new(Mutex::new(fixture.audit_writer())),
        None,
    )
    .with_mainnet_authority(fixture.authority());
    let config = RemoteServeConfig::from_profile(
        "127.0.0.1:0".parse().unwrap(),
        remote,
        RemoteApprovalAuthority::for_profile(fixture.name()).unwrap(),
        decision,
    )
    .await
    .unwrap();
    let listener = start_remote_serve(config).await.unwrap();
    let trust = PeerTrust::load(
        Some("offline-bundle".into()),
        |_| Ok(leaf.issuer_pem.as_bytes().to_vec()),
        None,
    )
    .unwrap();
    let ep = route.endpoint_for_backend("127.0.0.1", listener.local_addr().port());
    let probe = browser::probe_live_listener_headers(&ep, &leaf.pin, &trust)
        .await
        .unwrap();
    assert!(probe.observed_spki_matches_pin);
    assert_eq!(probe.foreign_host_status, 421);
    assert_eq!(probe.foreign_origin_status, 403);
    assert_eq!(probe.forwarded_host_status, 421);
    // Wrong expected pin fails the peer probe immediately.
    let mut bad_pin = leaf.pin;
    bad_pin[0] ^= 0x55;
    assert_eq!(
        browser::probe_live_listener_headers(&ep, &bad_pin, &trust)
            .await
            .refusal(),
        browser::refused("peer_probe", "baseline_tls_failed")
    );
    listener.shutdown().await.unwrap();

    // IsolatedControlReport rejects unproduced assertions, wrong error codes,
    // missing isolation, or control credentials leaked into the live policy.
    let live_policy = fixture.current_policy();
    let live_cred_id = fixture_authenticator().credential_id_b64url();
    let good_iso = IsolatedControlReport {
        label: "isolated-control",
        separate_browser_process: true,
        separate_nss_profile: true,
        resolver_rules_isolated_to_control: true,
        positive_route_retained_during_controls: true,
        foreign_rp_security_error: true,
        control_credential_id: "control-only-id".into(),
        control_credential_enrolled_and_listed: true,
        control_same_origin_verified: true,
        control_foreign_origin_assertion_produced: true,
        control_foreign_origin_error: "approval.presence_invalid".into(),
    };
    good_iso.validate(&live_policy).unwrap();
    for case in 0..10 {
        let mut bad = good_iso.clone();
        match case {
            0 => bad.label = "live",
            1 => bad.separate_browser_process = false,
            2 => bad.separate_nss_profile = false,
            3 => bad.resolver_rules_isolated_to_control = false,
            4 => bad.positive_route_retained_during_controls = false,
            5 => bad.foreign_rp_security_error = false,
            6 => bad.control_credential_enrolled_and_listed = false,
            7 => bad.control_same_origin_verified = false,
            8 => bad.control_foreign_origin_assertion_produced = false,
            9 => bad.control_credential_id = live_cred_id.clone(),
            _ => unreachable!(),
        }
        assert_eq!(
            bad.validate(&live_policy).refusal(),
            browser::refused("isolated_controls", "incomplete_or_invalid"),
            "case {case}"
        );
    }
    let mut wrong_err = good_iso.clone();
    wrong_err.control_foreign_origin_error = "NotAllowedError".into();
    assert!(wrong_err.validate(&live_policy).is_err());

    // Prebind refusal inside run_attempt halts before signed enrollment runs.
    let rpc = mock_rpc().await;
    let home = StateSandbox::temporary().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let _store_guard = DefaultStoreGuard::cleared();
    let delete_events = Arc::new(Mutex::new(Vec::new()));
    let store = Arc::new(OfflineStore {
        inner: keyring_core::mock::Store::new().unwrap(),
        delete_events,
    });
    let timeline = Arc::new(Mutex::new(Vec::new()));
    let adapter = OfflineWorkerAdapter {
        fail_identities: false,
        approval_pin: tls.pin(),
        store,
        transport: rpc.uri(),
        profiles: RefCell::new(Vec::new()),
        cancelled: Cell::new(false),
    };
    let factory = OfflineFactory {
        transport: Some(rpc.uri()),
        calls: RefCell::new(Vec::new()),
    };
    let host = MockHost::valid(leaf);
    let readiness = OfflineReadiness::new(timeline.clone());
    let mut driver = OfflineDriver::new(timeline.clone());
    driver.fail_stage = Some("trust_and_admission");
    let tls_files = TlsFiles::create(&home.path().join("tls"), &tls).unwrap();
    let err = browser::run_attempt(
        &env,
        &factory,
        &adapter,
        &host,
        &readiness,
        &driver,
        binary(),
        true,
        home.path(),
        tls_files,
        Some(leaf.issuer_pem.as_bytes()),
        &route,
    )
    .await
    .unwrap_err();
    assert_eq!(
        (err.field, err.category),
        ("trust_and_admission", "prebind_refused")
    );
    assert!(!timeline.lock().unwrap().contains(&"enroll_signed".into()));
    {
        use stellar_agent_approval_remote::enroll_listener::{
            SignedEnrollmentConfig, start_signed_enrollment,
        };
        let attempt = browser::OwnedAttemptRoot::temporary().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(attempt.paths().home());
        let files = TlsFiles::create(&attempt.tls_dir(), &tls).unwrap();
        let mut route = route.clone();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut profile = Profile::builder_testnet_named(
            "wrong-pin-test",
            "stellar-agent-signer-wrong-pin-test",
            "default",
            "stellar-agent-nonce-wrong-pin-test",
            "default",
        )
        .protections(stellar_agent_core::profile::protections::ProtectionSetting::MainnetEquivalent)
        .build();
        route.bind.set_port(port);
        files.configure(&mut profile, &route).unwrap();
        let start = |pin, wrong_pin: bool| {
            start_signed_enrollment(
                SignedEnrollmentConfig::new(
                    "wrong-pin-test",
                    profile.clone(),
                    route.origin.clone(),
                    pin,
                    std::time::Duration::from_secs(60),
                ),
                move |_| assert!(!wrong_pin, "no bootstrap code before binding"),
            )
        };
        let mut flipped = tls.pin();
        flipped[0] ^= 0x01;
        assert!(
            start(flipped, true).await.is_err(),
            "a flipped pin refuses before binding"
        );
        std::net::TcpListener::bind(("127.0.0.1", port)).expect("the port stays free");
        let handle = start(tls.pin(), false).await.unwrap();
        assert_eq!(handle.local_addr().port(), port);
        drop(handle);
        drop(files);
    }
}

#[tokio::test]
#[serial_test::serial]
async fn browser_enrollment_supplies_the_signed_credential() {
    let tls = generated_tls();
    let leaf = tls.leaf();
    let local_auth = TestAuthenticator::from_seed([0x51; 32], vec![0x61; 16]);
    let signed_auth = TestAuthenticator::from_seed([0x52; 32], vec![0x62; 16]);
    let preexisting_auth = fixture_authenticator();
    let export_json = json!({
        "profile": "other",
        "rp_id": "approve.example.invalid",
        "credential_id_b64url": preexisting_auth.credential_id_b64url(),
        "public_key_sec1_b64url": preexisting_auth.public_key_sec1_b64url(),
    })
    .to_string();

    let mut env = FullEnv::new();
    env.put(
        platform::PLATFORM,
        &signed_platform_toml(Some(&export_json)),
    );
    let mut inputs = Inputs::read_for_browser(&env, binary(), true, Some(leaf.pin)).unwrap();
    assert!(inputs.supplied_credential().is_none());
    assert_eq!(
        inputs.preexisting_export_id(),
        Some(preexisting_auth.credential_id_b64url().as_str())
    );
    let route = Route::validate_for_platform(&inputs).unwrap();

    // Localhost substitution, wrong mode, wrong surface, and preexisting reuse all refuse.
    let valid_enrolled = EnrolledCredential {
        credential: OfflineDriver::credential_of(&signed_auth),
        mode: EnrollmentMode::SignedRemote,
        origin: route.origin.as_str().into(),
        rp_id: route.origin.rp_id().into(),
        entry_surface: ENROLLMENT_SURFACE,
        authenticator_mode: AUTHENTICATOR_MODE,
    };
    browser::validate_signed_enrollment_result(
        &valid_enrolled,
        &route,
        Some(&local_auth.credential_id_b64url()),
        inputs.preexisting_export_id(),
    )
    .unwrap();

    let mut local_mode = valid_enrolled.clone();
    local_mode.mode = EnrollmentMode::LocalControl;
    assert_eq!(
        browser::validate_signed_enrollment_result(&local_mode, &route, None, None).refusal(),
        browser::refused("enrollment", "remote_mode_required")
    );

    let mut localhost_rp = valid_enrolled.clone();
    localhost_rp.rp_id = MAINNET_APPROVAL_RP_ID.into();
    assert_eq!(
        browser::validate_signed_enrollment_result(&localhost_rp, &route, None, None).refusal(),
        browser::refused("enrollment", "origin_or_rp_mismatch")
    );

    let mut substituted_local = valid_enrolled.clone();
    substituted_local.credential = OfflineDriver::credential_of(&local_auth);
    assert_eq!(
        browser::validate_signed_enrollment_result(
            &substituted_local,
            &route,
            Some(&local_auth.credential_id_b64url()),
            None,
        )
        .refusal(),
        browser::refused("enrollment", "local_credential_substituted")
    );

    let mut substituted_preexisting = valid_enrolled.clone();
    substituted_preexisting.credential = OfflineDriver::credential_of(&preexisting_auth);
    assert_eq!(
        browser::validate_signed_enrollment_result(
            &substituted_preexisting,
            &route,
            None,
            inputs.preexisting_export_id(),
        )
        .refusal(),
        browser::refused("enrollment", "preexisting_credential_substituted")
    );
    assert_eq!(
        inputs
            .supply_credential(OfflineDriver::credential_of(&preexisting_auth))
            .refusal(),
        platform::refused("approval_credential", "preexisting_reused")
    );

    // Substituting the local credential inside run_attempt refuses before signing/readback.
    let rpc = mock_rpc().await;
    let home = StateSandbox::temporary().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let _store_guard = DefaultStoreGuard::cleared();
    let store = Arc::new(OfflineStore {
        inner: keyring_core::mock::Store::new().unwrap(),
        delete_events: Arc::new(Mutex::new(Vec::new())),
    });
    let timeline = Arc::new(Mutex::new(Vec::new()));
    let adapter = OfflineWorkerAdapter {
        fail_identities: false,
        approval_pin: tls.pin(),
        store,
        transport: rpc.uri(),
        profiles: RefCell::new(Vec::new()),
        cancelled: Cell::new(false),
    };
    let factory = OfflineFactory {
        transport: Some(rpc.uri()),
        calls: RefCell::new(Vec::new()),
    };
    let host = MockHost::valid(leaf);
    let readiness = OfflineReadiness::new(timeline.clone());
    let mut driver = OfflineDriver::new(timeline.clone());
    driver.substitute_local_for_remote = true;
    let tls_files = TlsFiles::create(&home.path().join("tls"), &tls).unwrap();
    let stripped = FullEnv::new();
    let err = browser::run_attempt(
        &stripped,
        &factory,
        &adapter,
        &host,
        &readiness,
        &driver,
        binary(),
        true,
        home.path(),
        tls_files,
        Some(leaf.issuer_pem.as_bytes()),
        &route,
    )
    .await
    .unwrap_err();
    assert_eq!(
        (err.field, err.category),
        ("enrollment", "local_credential_substituted")
    );
    assert!(
        !timeline
            .lock()
            .unwrap()
            .contains(&"consent_signed_inbox".into())
    );
}

#[tokio::test]
#[serial_test::serial]
async fn browser_consent_requires_verified_delivery() {
    // 1. CLI command selection and startup handoff parsing for all consent surfaces.
    let home = StateSandbox::temporary().unwrap();
    let context = ChildContext {
        binary: &binary(),
        home: home.path(),
        session: "unix:path=/offline/browser-session",
    };
    let store = Arc::new(OfflineStore {
        inner: keyring_core::mock::Store::new().unwrap(),
        delete_events: Arc::new(Mutex::new(Vec::new())),
    });
    let adapter = OfflineWorkerAdapter {
        fail_identities: false,
        approval_pin: [0; 32],
        store,
        transport: "http://127.0.0.1:9".into(),
        profiles: RefCell::new(Vec::new()),
        cancelled: Cell::new(false),
    };
    for (surface, expected_args, notice, expected_url) in [
        (
            ConsentSurface::LocalInbox,
            vec!["approve", "serve", "--open-by-operator", "--profile", "p1"],
            "Open this URL in your browser: http://localhost:4100/bootstrap/tok",
            Some("http://localhost:4100/bootstrap/tok"),
        ),
        (
            ConsentSurface::SignedInbox,
            vec![
                "approve",
                "serve",
                "--remote",
                "--confirm-remote-exposure",
                "--profile",
                "p1",
            ],
            "Remote approval inbox: https://approve.example.invalid:8443/",
            Some("https://approve.example.invalid:8443"),
        ),
        (
            ConsentSurface::LocalOneShot { nonce: "n1".into() },
            vec![
                "approve",
                "--id",
                "n1",
                "--profile",
                "p1",
                "--open-by-operator",
            ],
            "Open this URL in your browser: http://localhost:4100/bootstrap/tok2",
            Some("http://localhost:4100/bootstrap/tok2"),
        ),
        (
            ConsentSurface::SignedOneShot { nonce: "n2".into() },
            vec!["approve", "--id", "n2", "--profile", "p1"],
            "Approve at the signed origin: https://approve.example.invalid:8443/approvals/n2",
            Some("https://approve.example.invalid:8443/approvals/n2"),
        ),
        (
            ConsentSurface::YesRefusal { nonce: "n3".into() },
            vec!["approve", "--id", "n3", "--profile", "p1", "--yes"],
            "ignored",
            None,
        ),
        (
            ConsentSurface::pay(&ExpectedPayment {
                business_id: "b1",
                source: "GSOURCE",
                destination: "GDESTINATION",
                amount_stroops: 25_000_001,
            }),
            vec![
                "pay",
                "GDESTINATION",
                "2.5000001 XLM",
                "--source",
                "GSOURCE",
                "--business-id",
                "b1",
                "--profile",
                "p1",
            ],
            "Approve at the signed origin: https://approve.example.invalid:8443/approvals/n4",
            Some("https://approve.example.invalid:8443/approvals/n4"),
        ),
    ] {
        let cmd = consent::consent_command(&adapter, &context, "p1", &surface).unwrap();
        let args: Vec<_> = cmd
            .get_args()
            .skip(1)
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, expected_args);
        assert_eq!(
            consent::parse_startup_handoff(&surface, notice).as_deref(),
            expected_url
        );
    }

    // 2. Readiness child command selects exact single live test, sets marker, strips secrets.
    let mut env_with_tls = FullEnv::new();
    for slot in ephemeral::RETIRED_SLOTS
        .iter()
        .chain([&ephemeral::PIN_SLOT])
    {
        env_with_tls.put(slot, "must-be-stripped");
    }
    let _poison: Vec<_> = ephemeral::RETIRED_SLOTS
        .iter()
        .chain([&ephemeral::PIN_SLOT, &WORKER])
        .map(|slot| {
            stellar_agent_test_support::env_guard::ScopedEnvVar::new(
                slot,
                Some(std::ffi::OsStr::new("must-be-stripped")),
            )
        })
        .collect();
    let rc_cmd =
        browser::readiness_child_command(&binary(), &context, "p1", &env_with_tls).unwrap();
    let rc_args: Vec<_> = rc_cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        rc_args,
        [LIVE_TEST_NAME, "--exact", "--test-threads=1", "--nocapture"]
    );
    let env_map: BTreeMap<_, _> = rc_cmd
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|x| x.to_string_lossy().into_owned()),
            )
        })
        .collect();
    assert_eq!(
        env_map.get(READINESS_CHILD).and_then(|v| v.as_deref()),
        Some("1")
    );
    for stripped in ephemeral::RETIRED_SLOTS
        .into_iter()
        .chain([ephemeral::PIN_SLOT, WORKER])
    {
        assert_eq!(
            env_map.get(stripped).and_then(|v| v.as_deref()),
            None,
            "{stripped} must not be passed to readiness child"
        );
    }

    // Readiness child branch refuses wrong marker or present secret slots without spawning.
    let mut bad_marker_env = FullEnv::new();
    bad_marker_env.put(READINESS_CHILD, "0");
    assert_eq!(
        browser::run_readiness_child_branch(&bad_marker_env, &adapter, &binary(), true)
            .await
            .refusal()
            .category,
        "marker_invalid"
    );
    for forbidden_slot in ephemeral::RETIRED_SLOTS.into_iter().chain([
        ephemeral::PIN_SLOT,
        providers::SLOTS[0].1,
        providers::SLOTS[1].1,
        providers::SLOTS[2].1,
    ]) {
        let mut isolated_slot_env = FullEnv::new();
        isolated_slot_env.put(READINESS_CHILD, "1");
        isolated_slot_env.put(forbidden_slot, "secret-present");
        assert_eq!(
            browser::run_readiness_child_branch(&isolated_slot_env, &adapter, &binary(), true)
                .await
                .refusal()
                .category,
            if forbidden_slot == ephemeral::PIN_SLOT {
                "pin_slot_present"
            } else {
                "secret_slots_present"
            },
            "readiness child must refuse isolated forbidden slot {forbidden_slot}"
        );
    }

    // Readiness observation parser rejects missing or invalid lines.
    let valid_line = format!(
        "{READINESS_PREFIX}{}",
        json!({
            "readiness": "passed",
            "audit_anchored_count": 2,
            "audit_path_digest": "a".repeat(64),
            "audit_verified_at_ms": 1_700_000_000_000_u64,
            "ledger_close_time": 1_700_000_000_u64,
            "observed_at_ms": 1_700_000_000_100_u64,
        })
    );
    assert_eq!(
        browser::parse_readiness_observation(valid_line.as_bytes())
            .unwrap()
            .audit_anchored_count,
        2
    );
    assert!(browser::parse_readiness_observation(b"no observation").is_err());
    for bad in [
        valid_line.replace("\"passed\"", "\"failed\""),
        valid_line.replace(&"a".repeat(64), "deadbeef"),
        valid_line.replace(
            "\"ledger_close_time\":1700000000",
            "\"ledger_close_time\":0",
        ),
    ] {
        assert_eq!(
            browser::parse_readiness_observation(bad.as_bytes()).refusal(),
            browser::refused("readiness_child", "observation_invalid")
        );
    }

    // 3. Caller-nonce consent driver enforces readiness exit before consent, page observation,
    //    and verified durable delivery for both canonical-intent and envelope subjects.
    let fixture = MainnetConsentFixture::on_chain("browser-consent-t4", Caip2::Testnet);
    let profile = fixture.profile();
    let policy = fixture.current_policy();
    let key = &profile.audit_log_hash_chain_key_id;
    // Missing audit key refuses ContentionHolder without falling back to unkeyed.
    assert_eq!(
        ContentionHolder::acquire(profile, fixture.name()).refusal(),
        consent::refused("contention", "writer_unavailable")
    );
    put_keyring(key, &URL_SAFE_NO_PAD.encode([0x25; 32]));
    let mut profile_with_signer = profile.clone();
    profile_with_signer.mcp_signer_default.account = signer_public_strkey();

    // Readiness failure prevents consent stage from running.
    let timeline = Arc::new(Mutex::new(Vec::new()));
    let mut failing_readiness = OfflineReadiness::new(timeline.clone());
    failing_readiness.fail_on_call = Some(1);
    let driver = OfflineDriver::new(timeline.clone());
    let subject = consent::build_and_seed_payment(
        fixture.name(),
        &profile_with_signer,
        &policy,
        &fixture.store_path(),
        DEMO_DESTINATION,
        DEMO_AMOUNT_STROOPS,
        DEMO_TTL_MS,
        true,
    )
    .unwrap();
    let cred_id = fixture_authenticator().credential_id_b64url();
    let target = subject.target("", None, &cred_id);
    let err = browser::deliver_consent_for_caller_nonce(
        &ConsentSurface::LocalInbox,
        fixture.name(),
        &profile_with_signer,
        &fixture.store_path(),
        &target,
        None,
        MAINNET_APPROVAL_RP_ID,
        &env_with_tls,
        &context,
        &adapter,
        &failing_readiness,
        &driver,
    )
    .await
    .refusal();
    assert_eq!((err.field, err.category), ("readiness_child", "failed"));
    assert_eq!(timeline.lock().unwrap().len(), 1);

    // Unattested pending record fails witness verification.
    assert_eq!(
        consent::verify_delivered_consent(
            &profile_with_signer,
            fixture.name(),
            &fixture.store_path(),
            &policy,
            &target,
        )
        .refusal(),
        consent::refused("durable", "consent_incomplete")
    );

    // PageConsentObservation rejects idle calls, missing UV, or wrong origin/RP.
    let obs = PageConsentObservation {
        idle_calls_zero: true,
        subject_and_amount_matched: true,
        uv_required_get_invoked: true,
        uv_off_refused_without_consent: true,
        handoff_origin: "https://approve.example.invalid:8443".into(),
        origin_observed: "https://approve.example.invalid:8443".into(),
        rp_id_observed: "approve.example.invalid".into(),
    };
    obs.validate(
        Some("https://approve.example.invalid:8443"),
        "approve.example.invalid",
    )
    .unwrap();
    let mut bad_obs = obs.clone();
    bad_obs.idle_calls_zero = false;
    assert!(
        bad_obs
            .validate(
                Some("https://approve.example.invalid:8443"),
                "approve.example.invalid"
            )
            .is_err()
    );
}

/// Called from a serial test as well, so it carries no serial_test attribute: a
/// `#[parallel]` function called there would let other parallel tests run
/// during the serial test.
fn check_browser_owner_rejection_map_names_existing_tests() {
    assert_eq!(
        OWNER_REJECTION_MAP
            .iter()
            .find(|row| row.case == "key_permissions")
            .unwrap()
            .owner_test,
        "signed_origin_listener::signed_origin_keeps_key_permission_refusal"
    );
    for case in [
        "acquisition_failure",
        "write_failure",
        "anchor_failure",
        "outbox_failure",
        "handoff_failure",
        "commit_failure",
    ] {
        assert!(
            OWNER_REJECTION_MAP
                .iter()
                .any(|row| row.boundary == "publication" && row.case == case),
            "missing publication refusal {case}"
        );
    }
    // Owner rejection map covers all required boundaries with concrete owner tests.
    let boundaries: HashSet<_> = OWNER_REJECTION_MAP.iter().map(|e| e.boundary).collect();
    for required in [
        "enrollment",
        "prebind",
        "transport_session",
        "assertion",
        "policy_changes",
        "user_rejection",
        "publication",
    ] {
        assert!(boundaries.contains(required), "missing boundary {required}");
    }
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    for entry in OWNER_REJECTION_MAP {
        assert!(!entry.owner_crate.is_empty());
        assert!(!entry.owner_file.is_empty());
        assert!(!entry.owner_test.is_empty());
        let expected_prefix = format!("crates/{}/", entry.owner_crate);
        assert!(
            entry.owner_file.starts_with(&expected_prefix),
            "owner file `{}` must live under `{expected_prefix}`",
            entry.owner_file
        );
        let file_path = workspace_root.join(entry.owner_file);
        assert!(
            file_path.is_file(),
            "named owner test file does not exist: {}",
            file_path.display()
        );
        let leaf = entry.owner_test.rsplit("::").next().unwrap();
        let needle = format!("fn {leaf}(");
        let source = std::fs::read_to_string(&file_path).unwrap();
        assert!(
            source.contains(&needle),
            "owner test `{}` ({}) not found in named test file `{}`",
            entry.owner_test,
            entry.boundary,
            entry.owner_file
        );
    }
}

#[test]
#[serial_test::parallel]
fn browser_owner_rejection_map_names_existing_tests() {
    check_browser_owner_rejection_map_names_existing_tests();
}

#[tokio::test]
#[serial_test::serial]
async fn browser_rejections_leave_no_new_authority() {
    check_browser_owner_rejection_map_names_existing_tests();
    assert_eq!(browser::MAX_DIAGNOSTIC_CODE_BYTES, 96);
    // Pin every fixed refusal code and first-false field order across reports.
    macro_rules! check_report {
        ($report:ident, $name:literal, $( $field:ident => $code:literal ),+ $(,)?) => {{
            let good = $report { $( $field: true, )+ };
            good.validate().unwrap();
            let cases: &[(&str, fn(&mut $report))] = &[
                $( ($code, |report| report.$field = false), )+
            ];
            for (index, &(code, set_false)) in cases.iter().enumerate() {
                assert!(code.len() <= browser::MAX_DIAGNOSTIC_CODE_BYTES);
                assert!(code.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'_'));
                let mut bad = good.clone();
                set_false(&mut bad);
                assert_eq!(bad.validate().refusal(), browser::refused($name, code));
                // Later failures must never hide this first false check.
                for &(_, later) in &cases[index + 1..] {
                    later(&mut bad);
                }
                assert_eq!(bad.validate().refusal(), browser::refused($name, code));
            }
        }};
    }
    check_report!(
        EnrollmentFailuresReport, "enrollment_failures",
        cancel_exported_none => "cancel_exported_none",
        wrong_confirmation_refused => "wrong_confirmation_refused",
        reused_bootstrap_refused => "reused_bootstrap_refused",
        expired_bootstrap_refused => "expired_bootstrap_refused",
        exhausted_code_attempts_refused => "exhausted_code_attempts_refused",
        bad_registration_wrong_challenge_refused => "bad_registration_wrong_challenge_refused",
        bad_registration_wrong_origin_refused => "bad_registration_wrong_origin_refused",
        bad_registration_wrong_rp_refused => "bad_registration_wrong_rp_refused",
        bad_registration_missing_uv_refused => "bad_registration_missing_uv_refused",
        no_policy_written => "no_policy_written",
    );
    check_report!(
        TrustAndAdmissionReport, "trust_and_admission",
        positive_trusted_loaded => "positive_trusted_loaded",
        untrusted_chain_with_valid_pin_refused_tls => "untrusted_chain_with_valid_pin_refused_tls",
        pin_mismatch_with_trusted_cert_refused_prebind => "pin_mismatch_with_trusted_cert_refused_prebind",
        prebind_refusal_started_no_browser => "prebind_refusal_started_no_browser",
        independent_backend_port_preserved => "independent_backend_port_preserved",
    );
    check_report!(
        RejectAndCancelReport, "reject_and_cancel",
        cookie_only_reject_refused => "cookie_only_reject_refused",
        authenticated_reject_recorded_no_consent => "authenticated_reject_recorded_no_consent",
        oneshot_cancel_no_fabricated_reject_or_consent => "oneshot_cancel_no_fabricated_reject_or_consent",
        yes_flag_refused_without_consent => "yes_flag_refused_without_consent",
    );
    check_report!(
        StaleListenerReport, "stale_listener",
        same_pin_resign_refused_stale_listener => "same_pin_resign_refused_stale_listener",
        changed_pin_returned_redacted_404 => "changed_pin_returned_redacted_not_found",
        profile_drift_invalidated_listener => "profile_drift_invalidated_listener",
        restarted_listener_succeeded => "restarted_listener_succeeded",
    );
    check_report!(
        AssertionReuseReport, "assertion_reuse",
        replayed_assertion_refused => "replayed_assertion_refused",
        no_duplicate_authority => "no_duplicate_authority",
    );

    // Failing a mandatory rejection stage in run_attempt stops later stages & withholds evidence.
    let tls = generated_tls();
    let leaf = tls.leaf();
    let rpc = mock_rpc().await;
    let home = StateSandbox::temporary().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let _store_guard = DefaultStoreGuard::cleared();
    let store = Arc::new(OfflineStore {
        inner: keyring_core::mock::Store::new().unwrap(),
        delete_events: Arc::new(Mutex::new(Vec::new())),
    });
    let timeline = Arc::new(Mutex::new(Vec::new()));
    let adapter = OfflineWorkerAdapter {
        fail_identities: false,
        approval_pin: tls.pin(),
        store,
        transport: rpc.uri(),
        profiles: RefCell::new(Vec::new()),
        cancelled: Cell::new(false),
    };
    let factory = OfflineFactory {
        transport: Some(rpc.uri()),
        calls: RefCell::new(Vec::new()),
    };
    let host = MockHost::valid(leaf);
    let readiness = OfflineReadiness::new(timeline.clone());
    let mut driver = OfflineDriver::new(timeline.clone());
    driver.fail_stage = Some("assertion_reuse");
    let stripped = FullEnv::new();
    let inputs = Inputs::read_for_browser(&stripped, binary(), true, Some(leaf.pin)).unwrap();
    let route = Route::validate_for_platform(&inputs).unwrap();
    let tls_files = TlsFiles::create(&home.path().join("tls"), &tls).unwrap();
    let err = browser::run_attempt(
        &stripped,
        &factory,
        &adapter,
        &host,
        &readiness,
        &driver,
        binary(),
        true,
        home.path(),
        tls_files,
        Some(leaf.issuer_pem.as_bytes()),
        &route,
    )
    .await
    .unwrap_err();
    assert_eq!(
        (err.field, err.category),
        ("assertion_reuse", "offline_refused")
    );
    assert!(!timeline.lock().unwrap().contains(&"stale_listener".into()));
}

/// The payment is the least amount the policy asks approval for, under a preset
/// with its own threshold and one without. Only an XLM configuration can make it.
#[test]
#[serial_test::serial]
fn payment_policy_asks_approval_of_the_least_amount() {
    for (preset, unlisted_budget) in [("api-day", true), ("shop-day", false)] {
        let mut env = FullEnv::new();
        env.edit(platform::PLATFORM, "api-day", preset);
        env.edit(
            platform::PLATFORM,
            "unlisted_budget = true",
            &format!("unlisted_budget = {unlisted_budget}"),
        );
        let inputs = Inputs::read_for_browser(&env, binary(), true, Some([1; 32])).unwrap();
        let derived = presets::derive(&presets::PresetInput {
            preset: presets::find_preset(preset).unwrap(),
            asset: presets::PresetAsset::Native,
            tolerated_loss_stroops: Some(20_000_000),
            typical_payment_stroops: Some(100_000),
            unlisted_budget,
            total_budget: true,
        })
        .unwrap();
        let least = derived
            .approval_above_stroops
            .map_or(derived.per_tx_cap_stroops, |own| own + 1);
        let amount = inputs.payment_stroops().unwrap();
        assert_eq!(i128::from(amount), least, "{preset}");
        let body = presets::policy_body("p1", Caip2::Testnet, &derived)
            .parse()
            .unwrap();
        let configured = inputs.configure_payment(&body, DEMO_DESTINATION).unwrap();
        assert_eq!(
            pay_limits(
                &toml::from_str(&configured.to_string()).unwrap(),
                DEMO_DESTINATION
            ),
            (true, Some(amount - 1)),
            "{preset}"
        );
    }
    let mut env = FullEnv::new();
    env.edit(
        platform::PLATFORM,
        "asset = 'XLM'\ntolerated_loss = '2'\ntypical_payment = '0.01'",
        "asset = 'USDC'",
    );
    let inputs = Inputs::read_for_browser(&env, binary(), true, Some([1; 32])).unwrap();
    assert_eq!(
        inputs.payment_stroops().unwrap_err(),
        platform::refused("payment", "native_asset_required")
    );
}

/// The driver's own command line reaches the latch of the real binary. The
/// variable opens it only in a build with the acceptance feature.
#[test]
#[serial_test::serial]
fn payment_child_meets_the_latch_of_its_build() {
    let home = StateSandbox::temporary().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let profile = Profile::builder_testnet_named("p1", "s", "a", "n", "a")
        .rpc_url("https://rpc.example.invalid")
        .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
        .with_noop_engine()
        .build();
    loader::save_to_dir("p1", &profile, &home.path().join("profiles")).unwrap();
    let surface = ConsentSurface::pay(&ExpectedPayment {
        business_id: "b1",
        source: &signer_public_strkey(),
        destination: DEMO_DESTINATION,
        amount_stroops: DEMO_AMOUNT_STROOPS,
    });
    let latched = "profile.protected_writes_unavailable";
    let opened = if cfg!(feature = "testnet-acceptance") {
        "profile.mainnet_oracle_required"
    } else {
        latched
    };
    for (variable, expected) in [
        (None, latched),
        (Some("true"), latched),
        (Some(consent::PROTECTED_WRITES.1), opened),
    ] {
        let mut command =
            stellar_agent_test_support::cli_child::cli_command(binary(), home.path()).unwrap();
        command.args(surface.cli_args("p1"));
        if let Some(value) = variable {
            command.env(consent::PROTECTED_WRITES.0, value);
        }
        let output = command.output().unwrap();
        let outcome =
            consent::parse_oneshot_envelope(output.status.success(), &output.stdout).unwrap();
        assert_eq!(
            outcome.error_code.as_deref(),
            Some(expected),
            "{variable:?}"
        );
    }
}

#[test]
#[serial_test::serial]
fn browser_authenticated_reject_and_oneshot_cancel() {
    let fixture = MainnetConsentFixture::on_chain("browser-reject-t5", Caip2::Testnet);
    let mut profile = fixture.profile().clone();
    profile.mcp_signer_default.account = signer_public_strkey();
    let policy = fixture.current_policy();
    put_keyring(
        &profile.audit_log_hash_chain_key_id,
        &URL_SAFE_NO_PAD.encode([0x26; 32]),
    );
    let subject = consent::build_and_seed_payment(
        fixture.name(),
        &profile,
        &policy,
        &fixture.store_path(),
        DEMO_DESTINATION,
        DEMO_AMOUNT_STROOPS,
        DEMO_TTL_MS,
        true,
    )
    .unwrap();
    let pending_path = fixture.store_path();
    let nonce = &subject.entry.approval_nonce;
    let verify_reject = |path: &Path| {
        consent::verify_rejected_without_consent(&profile, fixture.name(), path, nonce)
    };
    let invalid = || consent::refused("rejection", "terminal_state_invalid");
    // Neither an undecided entry nor a missing tombstone proves rejection.
    consent::verify_no_consent_recorded(&profile, fixture.name(), &pending_path, nonce).unwrap();
    assert_eq!(verify_reject(&pending_path).refusal(), invalid());
    assert_eq!(
        verify_reject(&fixture.home().join("empty-pending.toml")).refusal(),
        invalid()
    );

    // Use the same persisting operation as Decision::Reject, then reopen the stores.
    let mut pending = PendingApprovalStore::open(pending_path.clone()).unwrap();
    assert!(
        pending
            .reject(
                nonce,
                stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                DEMO_TTL_MS
            )
            .unwrap()
    );
    drop(pending);
    verify_reject(&pending_path).unwrap();

    // A rejection cannot coexist with an attested audit row.
    let mut writer = approval_fixture::seed_writer(&profile, fixture.name()).unwrap();
    writer
        .write_entry(
            stellar_agent_core::audit_log::AuditEntry::new_approval_attested(
                "PaymentSimulated",
                "stellar_pay_commit",
                None,
                nonce,
                "cli",
                "reject-test",
            ),
        )
        .unwrap();
    drop(writer);
    assert_eq!(
        verify_reject(&pending_path).refusal(),
        consent::refused("rejection", "unexpected_audit_row")
    );

    // Revocation is a different decision, even when a rejection tombstone exists.
    let window = PersistedWindowStore::for_profile(fixture.name());
    let view = ApprovalStatus::new(&window, &profile)
        .find_by_nonce(nonce)
        .unwrap()
        .unwrap();
    let mut writer = approval_fixture::seed_writer(&profile, fixture.name()).unwrap();
    ApprovalRecorder::new(&window, &profile, &mut writer, "reject-t5")
        .revoke(view.record.id)
        .unwrap();
    drop(writer);
    assert_eq!(verify_reject(&pending_path).refusal(), invalid());

    // A real consent must still refuse, including after its inbox proof is removed.
    let consented = consent::build_and_seed_payment(
        fixture.name(),
        &profile,
        &policy,
        &pending_path,
        DEMO_DESTINATION,
        DEMO_AMOUNT_STROOPS,
        DEMO_TTL_MS,
        true,
    )
    .unwrap();
    let origin = MainnetConsentFixture::origin();
    let auth = fixture_authenticator();
    let credential_id = auth.credential_id_b64url();
    let target = consented.target(&origin, None, &credential_id);
    attest_and_commit_offline(
        &profile,
        fixture.name(),
        &pending_path,
        &policy,
        &target,
        &origin,
        &auth,
        1,
        false,
    );
    let verify_consented = || {
        consent::verify_rejected_without_consent(
            &profile,
            fixture.name(),
            &pending_path,
            &consented.entry.approval_nonce,
        )
    };
    assert_eq!(
        verify_consented().refusal(),
        consent::refused("rejection", "unexpected_attestation")
    );
    let mut pending = PendingApprovalStore::open(pending_path.clone()).unwrap();
    assert!(
        pending
            .reject(
                &consented.entry.approval_nonce,
                stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                DEMO_TTL_MS,
            )
            .unwrap()
    );
    drop(pending);
    assert_eq!(verify_consented().refusal(), invalid());

    // One-shot JSON envelope parser distinguishes ok/attested/queued vs presence_required refusal.
    let refused_json = json!({
        "ok": false,
        "error": {"code": "approval.presence_required", "message": "passkey required"}
    })
    .to_string();
    let parsed = consent::parse_oneshot_envelope(false, refused_json.as_bytes()).unwrap();
    assert!(!parsed.ok && !parsed.attested);
    assert_eq!(
        parsed.error_code.as_deref(),
        Some("approval.presence_required")
    );
}

#[tokio::test]
#[serial_test::serial]
async fn browser_stale_listener_requires_restart() {
    // Stale-listener failure prevents post-change readiness and final evidence.
    let tls = generated_tls();
    let leaf = tls.leaf();
    let rpc = mock_rpc().await;
    let home = StateSandbox::temporary().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let _store_guard = DefaultStoreGuard::cleared();
    let store = Arc::new(OfflineStore {
        inner: keyring_core::mock::Store::new().unwrap(),
        delete_events: Arc::new(Mutex::new(Vec::new())),
    });
    let timeline = Arc::new(Mutex::new(Vec::new()));
    let adapter = OfflineWorkerAdapter {
        fail_identities: false,
        approval_pin: tls.pin(),
        store,
        transport: rpc.uri(),
        profiles: RefCell::new(Vec::new()),
        cancelled: Cell::new(false),
    };
    let factory = OfflineFactory {
        transport: Some(rpc.uri()),
        calls: RefCell::new(Vec::new()),
    };
    let host = MockHost::valid(leaf);
    let readiness = OfflineReadiness::new(timeline.clone());
    let mut driver = OfflineDriver::new(timeline.clone());
    driver.fail_stage = Some("stale_listener");
    let stripped = FullEnv::new();
    let inputs = Inputs::read_for_browser(&stripped, binary(), true, Some(leaf.pin)).unwrap();
    let route = Route::validate_for_platform(&inputs).unwrap();
    let tls_files = TlsFiles::create(&home.path().join("tls"), &tls).unwrap();
    let err = browser::run_attempt(
        &stripped,
        &factory,
        &adapter,
        &host,
        &readiness,
        &driver,
        binary(),
        true,
        home.path(),
        tls_files,
        Some(leaf.issuer_pem.as_bytes()),
        &route,
    )
    .await
    .unwrap_err();
    assert_eq!(
        (err.field, err.category),
        ("stale_listener", "offline_refused")
    );
    assert_eq!(
        readiness.calls.get(),
        13,
        "initial readiness and twelve children, including the payment, precede the stale-listener refusal"
    );
    let events = timeline.lock().unwrap();
    for (index, event) in events.iter().enumerate() {
        if event.starts_with("consent_child_start:") {
            assert!(
                index > 0 && events[index - 1].starts_with("readiness_exit:"),
                "{event} must follow its readiness check: {events:?}"
            );
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn browser_delivery_failure_recovers_once() {
    let fixture = MainnetConsentFixture::on_chain("browser-queued-t5", Caip2::Testnet);
    let mut profile = fixture.profile().clone();
    profile.mcp_signer_default.account = signer_public_strkey();
    let policy = fixture.current_policy();
    put_keyring(
        &profile.audit_log_hash_chain_key_id,
        &URL_SAFE_NO_PAD.encode([0x27; 32]),
    );
    let subject = consent::build_and_seed_payment(
        fixture.name(),
        &profile,
        &policy,
        &fixture.store_path(),
        DEMO_DESTINATION,
        DEMO_AMOUNT_STROOPS,
        DEMO_TTL_MS,
        true,
    )
    .unwrap();
    let cred_id = fixture_authenticator().credential_id_b64url();
    let target = subject.target("http://localhost:4100", None, &cred_id);

    // Hold real unregistered keyed draining writer -> one-shot selects outbox ->
    // require_consent_delivery refuses while held -> release -> drains once -> repeat identical.
    let holder = ContentionHolder::acquire(&profile, fixture.name()).unwrap();
    attest_and_commit_offline(
        &profile,
        fixture.name(),
        &fixture.store_path(),
        &policy,
        &target,
        target.expected_origin,
        &fixture_authenticator(),
        1,
        true,
    );
    let recovery = consent::verify_queued_delivery_recovery(
        &profile,
        fixture.name(),
        &fixture.store_path(),
        &policy,
        &target,
        holder,
    )
    .unwrap();
    assert!(recovery.refused_while_held);
    assert!(recovery.partial_queued_state_observed);
    assert!(recovery.recovered.delivered);
    assert!(recovery.recovered.runtime_write_latched);
    assert_eq!(recovery.recovered.audit_row_count, 1);
    assert!(recovery.repeat_matches_identity);
    assert_eq!(
        consent::count_attested_audit_rows(&profile.audit_log_path, &subject.entry.approval_nonce)
            .unwrap(),
        1
    );
    // Keep unused imports referenced for delivery-type verification.
    let _ = (
        std::any::type_name::<ConsentDeliveryV1>(),
        std::any::type_name::<ConsentPayload>(),
        std::any::type_name::<ConsentRow>(),
    );
}

#[tokio::test]
#[serial_test::serial]
async fn browser_policy_expiry_stops_later_stages() {
    let tls = generated_tls();
    let leaf = tls.leaf();
    let rpc = mock_rpc().await;
    let home = StateSandbox::temporary().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let _store_guard = DefaultStoreGuard::cleared();
    let store = Arc::new(OfflineStore {
        inner: keyring_core::mock::Store::new().unwrap(),
        delete_events: Arc::new(Mutex::new(Vec::new())),
    });
    let timeline = Arc::new(Mutex::new(Vec::new()));
    let adapter = OfflineWorkerAdapter {
        fail_identities: false,
        approval_pin: tls.pin(),
        store,
        transport: rpc.uri(),
        profiles: RefCell::new(Vec::new()),
        cancelled: Cell::new(false),
    };
    let factory = OfflineFactory {
        transport: Some(rpc.uri()),
        calls: RefCell::new(Vec::new()),
    };
    let host = MockHost::valid(leaf);
    let readiness = OfflineReadiness::new(timeline.clone());
    let mut driver = OfflineDriver::new(timeline.clone());
    // Expire the policy between completed stages (after signed inbox consent, before one-shot).
    driver.expire_policy_on_check = Some(8);
    let stripped = FullEnv::new();
    let inputs = Inputs::read_for_browser(&stripped, binary(), true, Some(leaf.pin)).unwrap();
    let route = Route::validate_for_platform(&inputs).unwrap();
    let tls_files = TlsFiles::create(&home.path().join("tls"), &tls).unwrap();
    let err = browser::run_attempt(
        &stripped,
        &factory,
        &adapter,
        &host,
        &readiness,
        &driver,
        binary(),
        true,
        home.path(),
        tls_files,
        Some(leaf.issuer_pem.as_bytes()),
        &route,
    )
    .await
    .unwrap_err();
    assert_eq!(
        (err.role, err.field, err.category),
        ("browser", "policy", "expired")
    );
    assert!(!err.cleanup_failed);
    let events = timeline.lock().unwrap();
    assert!(events.contains(&"consent_signed_inbox".into()));
    assert!(!events.contains(&"seed_envelope".into()));
    assert!(!events.contains(&"consent_signed_oneshot".into()));
    assert!(!events.contains(&"queued_recovery".into()));
    assert!(!events.contains(&"reject_and_cancel".into()));
    assert!(!events.contains(&"stale_listener".into()));
    assert!(events.contains(&"driver_cleanup".into()));
}

#[test]
#[serial_test::parallel]
fn browser_driver_and_prebuilt_target_are_mandatory() {
    let root = StateSandbox::new().unwrap();
    let cli = root.path().join(CLI_BINARY);
    let harness = root.path().join(platform::BROWSER_HARNESS);
    std::fs::copy(binary(), &cli).unwrap();
    std::fs::copy(binary(), &harness).unwrap();
    let digest = |p: &Path| hex::encode(Sha256::digest(std::fs::read(p).unwrap()));
    let features = vec![
        "live-platform-keyring".to_owned(),
        "test-helpers".to_owned(),
        "testnet-acceptance".to_owned(),
    ];
    let manifest = json!({
        "schema": 1,
        "revision": "b".repeat(40),
        "mainnet_write": stellar_agent_core::build_info::MAINNET_WRITE,
        "target": format!("{}-unknown-linux-gnu", std::env::consts::ARCH),
        "test_features": features,
        "share": "2/2",
        "filter": "",
        "selected": true,
        "cli": {"path": CLI_BINARY, "sha256": digest(&cli)},
        "harness": {"path": platform::BROWSER_HARNESS, "sha256": digest(&harness)},
    });
    let check = |val: serde_json::Value| {
        let bundle: platform::Bundle = serde_json::from_value(val).unwrap();
        platform::verify_bundle_for(
            root.path(),
            &bundle,
            &"b".repeat(40),
            "2/2",
            "",
            platform::BROWSER_HARNESS,
        )
    };
    assert!(check(manifest.clone()).is_ok());

    // Wrong harness path (e.g. platform harness substituted for browser harness) refuses.
    let mut wrong_harness = manifest.clone();
    wrong_harness["harness"]["path"] = platform::PLATFORM_HARNESS.into();
    assert!(check(wrong_harness).is_err());

    // Feature mismatch, tampered digest, unselected bundle, or wrong share refuses.
    for field in ["mainnet_write", "selected", "share", "revision"] {
        let mut bad = manifest.clone();
        bad[field] = match field {
            "mainnet_write" => json!(!stellar_agent_core::build_info::MAINNET_WRITE),
            "selected" => json!(false),
            _ => json!("wrong"),
        };
        assert!(check(bad).is_err(), "{field}");
    }
    let mut bad_digest = manifest.clone();
    bad_digest["harness"]["sha256"] = "0".repeat(64).into();
    assert!(check(bad_digest).is_err());

    // Complete evidence requires all 18 stages, fixed virtual/runner-local labels, and passed cleanup.
    let valid_evidence = BrowserEvidence {
        evidence: OFFLINE_EVIDENCE.into(),
        revision: "b".repeat(40),
        mainnet_write: stellar_agent_core::build_info::MAINNET_WRITE,
        configuration: "offline-revision-1".into(),
        environment: "offline-maintained".into(),
        attempt_id: "attempt-1".into(),
        chain: "stellar:testnet".into(),
        backend: "platform".into(),
        authenticator_mode: AUTHENTICATOR_MODE.into(),
        route_mode: browser::ROUTE_MODE.into(),
        route_evidence: browser::ROUTE_EVIDENCE.into(),
        enrollment_surface: ENROLLMENT_SURFACE.into(),
        chromium_version: "Chromium 150".into(),
        origin: "https://approve.example.invalid:8443".into(),
        rp_id: "approve.example.invalid".into(),
        cert_spki_sha256: "a".repeat(64),
        credential_fingerprint: credential_fingerprint("cred-1"),
        audit_path_digest: "c".repeat(64),
        audit_anchored_count: 2,
        payment: ProvenPayment {
            tx_hash: "d".repeat(64),
            ledger: 1,
        },
        stages: json!({
            "prerequisites": "passed",
            "local_control": "passed",
            "local_inbox_consent": "passed",
            "local_oneshot_consent": "passed",
            "trust_and_admission": "passed",
            "enrollment_failures": "passed",
            "signed_enrollment": "passed",
            "provisioning": "passed",
            "readiness": "passed",
            "live_header_probes": "passed",
            "isolated_controls": "passed",
            "signed_inbox_consent": "passed",
            "signed_oneshot_consent": "passed",
            "queued_delivery_recovery": "passed",
            "reject_and_cancel": "passed",
            "assertion_reuse": "passed",
            "payment": "passed",
            "stale_listener": "passed",
            "post_change_readiness": "passed",
        }),
        cleanup: "passed".into(),
    };
    valid_evidence.validate_complete().unwrap();
    for bad_case in 0..11 {
        let mut bad = valid_evidence.clone();
        match bad_case {
            0 => bad.authenticator_mode = "physical".into(),
            1 => bad.route_evidence = "public-reachable".into(),
            2 => bad.cleanup = "failed".into(),
            3 => bad.stages["queued_delivery_recovery"] = json!("skipped"),
            4 => bad.chain = "stellar:mainnet".into(),
            5 => bad.stages["local_inbox_consent"] = json!("skipped"),
            6 => bad.stages["local_oneshot_consent"] = json!("skipped"),
            7 => bad.stages["payment"] = json!("skipped"),
            8 => bad.payment.tx_hash.clear(),
            9 => bad.payment.tx_hash = "D".repeat(64),
            10 => bad.payment.ledger = 0,
            _ => unreachable!(),
        }
        assert_eq!(
            bad.validate_complete().refusal(),
            browser::refused("evidence", "incomplete_or_invalid"),
            "case {bad_case}"
        );
    }
}

#[tokio::test]
#[serial_test::serial]
async fn browser_attempt_evidence_and_cleanup_are_owned() {
    let tls = generated_tls();
    let leaf = tls.leaf();
    let rpc = mock_rpc().await;
    let _store_guard = DefaultStoreGuard::cleared();

    // 1. Full happy-path offline attempt: validates evidence, redaction, cleanup ordering,
    //    and survival of preexisting unrelated keyring entries.
    let inner_store = keyring_core::mock::Store::new().unwrap();
    let unrelated = KeyringEntryRef::default_nonce("preexisting-unrelated");
    inner_store
        .build(&unrelated.service, &unrelated.account, None)
        .unwrap()
        .set_password("must-survive")
        .unwrap();
    let delete_events = Arc::new(Mutex::new(Vec::new()));
    let store = Arc::new(OfflineStore {
        inner: inner_store.clone(),
        delete_events: delete_events.clone(),
    });
    let timeline = Arc::new(Mutex::new(Vec::new()));
    let home = StateSandbox::temporary().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let stripped = FullEnv::new();
    let inputs = Inputs::read_for_browser(&stripped, binary(), true, Some(leaf.pin)).unwrap();
    let route = Route::validate_for_platform(&inputs).unwrap();
    let tls_path = home.path().join("tls");
    let tls_files = TlsFiles::create(&tls_path, &tls).unwrap();
    let adapter = OfflineWorkerAdapter {
        fail_identities: false,
        approval_pin: tls.pin(),
        store: store.clone(),
        transport: rpc.uri(),
        profiles: RefCell::new(Vec::new()),
        cancelled: Cell::new(false),
    };
    let factory = OfflineFactory {
        transport: Some(rpc.uri()),
        calls: RefCell::new(Vec::new()),
    };
    let host = MockHost::valid(leaf);
    let readiness = OfflineReadiness::new(timeline.clone());
    let driver = OfflineDriver::new(timeline.clone());

    let evidence = browser::run_attempt(
        &stripped,
        &factory,
        &adapter,
        &host,
        &readiness,
        &driver,
        binary(),
        true,
        home.path(),
        tls_files,
        Some(leaf.issuer_pem.as_bytes()),
        &route,
    )
    .await
    .unwrap();
    evidence.validate_complete().unwrap();
    let mut bad_cleanup = evidence.clone();
    bad_cleanup.cleanup = "failed".into();
    assert_eq!(
        bad_cleanup.validate_complete().refusal(),
        browser::refused("evidence", "incomplete_or_invalid")
    );
    let mut bad_mode = evidence.clone();
    bad_mode.authenticator_mode = "physical".into();
    assert_eq!(
        bad_mode.validate_complete().refusal(),
        browser::refused("evidence", "incomplete_or_invalid")
    );
    assert_eq!(evidence.evidence, OFFLINE_EVIDENCE);
    assert_eq!(evidence.authenticator_mode, AUTHENTICATOR_MODE);
    assert_eq!(evidence.route_evidence, browser::ROUTE_EVIDENCE);
    assert_eq!(evidence.cleanup, "passed");
    assert!(
        !tls_path.exists(),
        "TLS directory must be removed on completion"
    );
    assert!(
        timeline.lock().unwrap().last().map(String::as_str) == Some("driver_cleanup"),
        "driver stop/join runs during teardown"
    );
    assert!(
        !delete_events.lock().unwrap().is_empty(),
        "owned keyring coordinates must be deleted"
    );
    assert_eq!(
        inner_store
            .build(&unrelated.service, &unrelated.account, None)
            .unwrap()
            .get_password()
            .unwrap(),
        "must-survive",
        "preexisting unrelated keyring entry must survive"
    );

    // Sentinel secret redaction across raw, base64, url-safe, hex, and JSON forms.
    let rendered = serde_json::to_string(&evidence).unwrap();
    let identities = fixed_identities();
    let owner_seed = identities.owner;
    let signer_seed = identities.signer;
    let chain = String::from_utf8(tls.leaf().chain_pem().as_bytes().to_vec()).unwrap();
    assert!(!browser::contains_secret_or_encoded(
        &rendered,
        &[&owner_seed, &signer_seed, &leaf.key_pem, &chain],
    ));
    assert!(browser::contains_secret_or_encoded(
        &base64::engine::general_purpose::STANDARD.encode(owner_seed.as_bytes()),
        &[&owner_seed],
    ));

    // 2. Cleanup failure prevents complete evidence even when all stages succeed.
    let home2 = StateSandbox::temporary().unwrap();
    let _home2 = stellar_agent_test_support::StellarAgentHomeGuard::new(home2.path());
    let tls2 = TlsFiles::create(&home2.path().join("tls"), &tls).unwrap();
    let mut driver_fail_cleanup = OfflineDriver::new(Arc::new(Mutex::new(Vec::new())));
    driver_fail_cleanup.fail_cleanup = true;
    let adapter2 = OfflineWorkerAdapter {
        fail_identities: false,
        approval_pin: tls.pin(),
        store: store.clone(),
        transport: rpc.uri(),
        profiles: RefCell::new(Vec::new()),
        cancelled: Cell::new(false),
    };
    let err = browser::run_attempt(
        &stripped,
        &factory,
        &adapter2,
        &host,
        &OfflineReadiness::new(Arc::new(Mutex::new(Vec::new()))),
        &driver_fail_cleanup,
        binary(),
        true,
        home2.path(),
        tls2,
        Some(leaf.issuer_pem.as_bytes()),
        &route,
    )
    .await
    .unwrap_err();
    assert!(err.cleanup_failed);
    assert_eq!(
        (err.field, err.category),
        ("browser_cleanup", "join_failed")
    );
    assert!(
        home2.path().join("tls").exists(),
        "TLS state must not be deleted when driver termination fails"
    );

    // 3. Stage panic/unwind is caught, still stops/cleans up, and returns distinct attempt IDs.
    let home3 = StateSandbox::temporary().unwrap();
    let _home3 = stellar_agent_test_support::StellarAgentHomeGuard::new(home3.path());
    let tls3 = TlsFiles::create(&home3.path().join("tls"), &tls).unwrap();
    let unwind_timeline = Arc::new(Mutex::new(Vec::new()));
    let mut driver_unwind = OfflineDriver::new(unwind_timeline.clone());
    driver_unwind.panic_on_stage = Some("consent_signed_inbox");
    let adapter3 = OfflineWorkerAdapter {
        fail_identities: false,
        approval_pin: tls.pin(),
        store,
        transport: rpc.uri(),
        profiles: RefCell::new(Vec::new()),
        cancelled: Cell::new(false),
    };
    let err = browser::run_attempt(
        &stripped,
        &factory,
        &adapter3,
        &host,
        &OfflineReadiness::new(unwind_timeline.clone()),
        &driver_unwind,
        binary(),
        true,
        home3.path(),
        tls3,
        Some(leaf.issuer_pem.as_bytes()),
        &route,
    )
    .await
    .unwrap_err();
    assert_eq!((err.field, err.category), ("attempt", "unwind"));
    assert!(
        unwind_timeline
            .lock()
            .unwrap()
            .contains(&"driver_cleanup".into())
    );
    assert!(!home3.path().join("tls").exists());
    // Distinct owned namespaces across retries.
    let p1 = adapter.profiles.borrow();
    let p2 = adapter2.profiles.borrow();
    assert_ne!(p1.as_slice(), p2.as_slice());
}

#[test]
#[serial_test::parallel]
fn browser_nss_import_imports_every_certificate_in_combined_ca_pem() {
    let first = signed_origin_test_leaf("control-first.example.invalid");
    let second = signed_origin_test_leaf("control-second.example.invalid");
    let combined = format!("{}{}", first.issuer_pem, second.issuer_pem);
    let root = tempfile::tempdir().unwrap();
    let ca_path = root.path().join("combined-ca.pem");
    std::fs::write(&ca_path, combined.as_bytes()).unwrap();
    let nss_home = root.path().join("nss");
    let tmp_dir = root.path().join("tmp");
    std::fs::create_dir_all(&nss_home).unwrap();
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // First verify real certutil behavior when available on the host.
    if let Some(real_certutil) = browser::SystemHost.find_certutil() {
        browser::initialize_nss_home(&real_certutil, &nss_home, &tmp_dir, Some(&ca_path)).unwrap();
        for rel in [".pki/nssdb", ".local/share/pki/nssdb"] {
            let db = nss_home.join(rel);
            let output = std::process::Command::new(&real_certutil)
                .args(["-L", "-d", &format!("sql:{}", db.display())])
                .output()
                .unwrap();
            assert!(output.status.success());
            let stdout = String::from_utf8_lossy(&output.stdout);
            let imported = stdout.lines().filter(|line| line.contains("C,,")).count();
            assert_eq!(
                imported, 2,
                "every certificate in combined CA PEM must be imported into {rel}; certutil -L:\n{stdout}"
            );
        }
    }

    // Also verify with a deterministic stub certutil that each cert is imported separately.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let stub_dir = root.path().join("stub");
        let stub_nss = root.path().join("stub-nss");
        std::fs::create_dir_all(&stub_dir).unwrap();
        std::fs::create_dir_all(&stub_nss).unwrap();
        let log_path = stub_dir.join("calls.log");
        let stub_path = stub_dir.join("certutil");
        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             db=\"\"\n\
             mode=\"\"\n\
             input=\"\"\n\
             while [ $# -gt 0 ]; do\n\
               case \"$1\" in\n\
                 -N) mode=init ;;\n\
                 -A) mode=add ;;\n\
                 -d) db=\"${{2#sql:}}\"; shift ;;\n\
                 -i) input=\"$2\"; shift ;;\n\
               esac\n\
               shift\n\
             done\n\
             if [ \"$mode\" = init ]; then\n\
               : > \"$db/cert9.db\"\n\
             elif [ \"$mode\" = add ]; then\n\
               cat \"$input\" >> '{}.pem'\n\
               count=$(grep -c 'BEGIN CERTIFICATE' \"$input\")\n\
               printf 'add:%s\\n' \"$count\" >> '{}'\n\
             fi\n",
            log_path.display(),
            log_path.display(),
            log_path.display()
        );
        std::fs::write(&stub_path, script).unwrap();
        std::fs::set_permissions(
            &stub_path,
            std::fs::Permissions::from_mode(PRIVATE_DIR_MODE),
        )
        .unwrap();
        browser::initialize_nss_home(&stub_path, &stub_nss, &tmp_dir, Some(&ca_path)).unwrap();
        let log = std::fs::read_to_string(&log_path).unwrap();
        let add_single_count = log.lines().filter(|line| *line == "add:1").count();
        assert_eq!(
            add_single_count, 4,
            "2 certificates across 2 NSS DBs must produce 4 single-cert -A imports; log:\n{log}"
        );
        assert!(log.contains("-n acceptance-ca-0"));
        assert!(log.contains("-n acceptance-ca-1"));
        assert!(
            std::fs::read_dir(&tmp_dir).unwrap().next().is_none(),
            "split CA temp files must be removed after import"
        );
        let generated = generated_tls();
        assert_ne!(
            generated.leaf().issuer_pem.as_bytes(),
            first.issuer_pem.as_bytes()
        );
        assert_ne!(
            generated.leaf().issuer_pem.as_bytes(),
            second.issuer_pem.as_bytes()
        );
        let imports = log_path.with_extension("log.pem");
        for (name, ca) in [
            ("positive", generated.leaf().issuer_pem.as_bytes()),
            ("control", first.issuer_pem.as_bytes()),
        ] {
            std::fs::write(&imports, b"").unwrap();
            std::fs::write(&ca_path, ca).unwrap();
            let home = root.path().join(name);
            std::fs::create_dir_all(&home).unwrap();
            browser::initialize_nss_home(&stub_path, &home, &tmp_dir, Some(&ca_path)).unwrap();
            assert_eq!(
                std::fs::read(&imports).unwrap(),
                [ca, ca].concat(),
                "each NSS profile imports only its own issuer"
            );
        }
    }
}

#[cfg(unix)]
#[test]
#[serial_test::serial]
fn browser_spawned_executables_receive_cleared_allowlisted_environments() {
    use std::os::unix::fs::PermissionsExt as _;
    use stellar_agent_test_support::env_guard::ScopedEnvVar;

    const CREDENTIAL_SENTINELS: &[(&str, &str)] = &[
        (platform::OWNER_SEED, "sentinel-owner-seed-value"),
        (platform::SIGNER_SEED, "sentinel-signer-seed-value"),
        (ephemeral::RETIRED_SLOTS[0], "sentinel-owner-ref-value"),
        (ephemeral::RETIRED_SLOTS[2], "sentinel-signer-ref-value"),
        (providers::SLOTS[0].1, "sentinel-primary-cred-value"),
        (providers::SLOTS[1].1, "sentinel-secondary-cred-value"),
        (providers::SLOTS[2].1, "sentinel-oracle-cred-value"),
        (ephemeral::RETIRED_SLOTS[4], "sentinel-tls-ref-value"),
        (ephemeral::RETIRED_SLOTS[5], "sentinel-tls-bundle-value"),
        ("AMBIENT_UNALLOWLISTED_SENTINEL", "sentinel-ambient-value"),
        (
            consent::PROTECTED_WRITES.0,
            "sentinel-protected-writes-value",
        ),
    ];

    let _guards: Vec<ScopedEnvVar> = CREDENTIAL_SENTINELS
        .iter()
        .map(|(k, v)| ScopedEnvVar::new(k, Some(std::ffi::OsStr::new(v))))
        .collect();

    let root = tempfile::tempdir().unwrap();
    let assert_clean = |role: &str, captured: &str, allowed: &[&str]| {
        for (key, value) in CREDENTIAL_SENTINELS {
            if allowed.contains(key) {
                continue;
            }
            let prefix = format!("{key}=");
            assert!(
                !captured.lines().any(|line| line.starts_with(&prefix)),
                "{role} inherited forbidden variable {key}:\n{captured}"
            );
            assert!(
                !captured.contains(value),
                "{role} leaked sentinel value for {key}:\n{captured}"
            );
        }
    };

    assert_eq!(
        browser::native_cli_command(
            &std::env::current_exe().unwrap(),
            root.path(),
            "offline-grant",
        )
        .unwrap_err(),
        platform::refused("child", "isolation_failed"),
        "an unmarked home must fail before constructing a runnable CLI child"
    );

    // 1. Chromium --version probe via SystemHost::discover_chromium.
    let probe_env_log = root.path().join("probe.env");
    let fake_chromium = root.path().join("fake-chromium");
    std::fs::write(
        &fake_chromium,
        format!(
            "#!/bin/sh\nenv > '{}'\necho 'Chromium 135.0.0.0'\n",
            probe_env_log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(
        &fake_chromium,
        std::fs::Permissions::from_mode(PRIVATE_DIR_MODE),
    )
    .unwrap();
    struct ProbeEnv(String);
    impl Environment for ProbeEnv {
        fn get(&self, name: &str) -> Result<String, std::env::VarError> {
            if name == "CHROMIUM" {
                Ok(self.0.clone())
            } else {
                Err(std::env::VarError::NotPresent)
            }
        }
        fn present(&self, name: &str) -> bool {
            name == "CHROMIUM"
        }
    }
    let probe_env = ProbeEnv(fake_chromium.to_string_lossy().into_owned());
    let (discovered, version) = browser::SystemHost.discover_chromium(&probe_env).unwrap();
    assert_eq!(discovered, fake_chromium);
    assert_eq!(version, "Chromium 135.0.0.0");
    assert_clean(
        "chromium_version_probe",
        &std::fs::read_to_string(&probe_env_log).unwrap(),
        &[],
    );

    // 2. certutil via browser::initialize_nss_home (-N and -A).
    let certutil_env_log = root.path().join("certutil.env");
    let fake_certutil = root.path().join("fake-certutil");
    std::fs::write(
        &fake_certutil,
        format!(
            "#!/bin/sh\n\
             printf '===CALL===\\n' >> '{}'\n\
             env >> '{}'\n\
             db=\"\"\n\
             mode=\"\"\n\
             while [ $# -gt 0 ]; do\n\
               case \"$1\" in\n\
                 -N) mode=init ;;\n\
                 -d) db=\"${{2#sql:}}\"; shift ;;\n\
               esac\n\
               shift\n\
             done\n\
             if [ \"$mode\" = init ]; then : > \"$db/cert9.db\"; fi\n",
            certutil_env_log.display(),
            certutil_env_log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(
        &fake_certutil,
        std::fs::Permissions::from_mode(PRIVATE_DIR_MODE),
    )
    .unwrap();
    let leaf = signed_origin_test_leaf("env-check.example.invalid");
    let ca_path = root.path().join("ca.pem");
    std::fs::write(&ca_path, leaf.issuer_pem.as_bytes()).unwrap();
    let nss_home = root.path().join("nss-home");
    let tmp_dir = root.path().join("tmp");
    std::fs::create_dir_all(&nss_home).unwrap();
    std::fs::create_dir_all(&tmp_dir).unwrap();
    browser::initialize_nss_home(&fake_certutil, &nss_home, &tmp_dir, Some(&ca_path)).unwrap();
    assert_clean(
        "certutil",
        &std::fs::read_to_string(&certutil_env_log).unwrap(),
        &[],
    );
    assert!(
        std::fs::read_to_string(&certutil_env_log)
            .unwrap()
            .contains(&format!("TMPDIR={}\n", tmp_dir.display()))
    );

    // 3. Readiness child via browser::readiness_child_command.
    let home = StateSandbox::temporary().unwrap();
    let readiness_env_log = root.path().join("readiness.env");
    let fake_readiness = root.path().join("fake-readiness");
    std::fs::write(
        &fake_readiness,
        format!("#!/bin/sh\nenv > '{}'\n", readiness_env_log.display()),
    )
    .unwrap();
    std::fs::set_permissions(
        &fake_readiness,
        std::fs::Permissions::from_mode(PRIVATE_DIR_MODE),
    )
    .unwrap();
    let context = ChildContext {
        binary: &fake_readiness,
        home: home.path(),
        session: "unix:path=/offline/bus",
    };
    let mut ready_cmd =
        browser::readiness_child_command(&fake_readiness, &context, "prof", &FullEnv::new())
            .unwrap();
    assert!(ready_cmd.status().unwrap().success());
    assert_clean(
        "readiness_child",
        &std::fs::read_to_string(&readiness_env_log).unwrap(),
        &[],
    );

    // 4. Consent CLI child via consent::consent_command (all surfaces).
    let consent_env_log = root.path().join("consent.env");
    let fake_cli = root.path().join("fake-cli");
    // Embed isolation literal so cli_command accepts the stub binary.
    std::fs::write(
        &fake_cli,
        format!(
            "#!/bin/sh\n# STELLAR_AGENT_TEST_STORAGE_ISOLATED\nenv > '{}'\n",
            consent_env_log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake_cli, std::fs::Permissions::from_mode(PRIVATE_DIR_MODE)).unwrap();
    let store = Arc::new(OfflineStore {
        inner: keyring_core::mock::Store::new().unwrap(),
        delete_events: Arc::new(Mutex::new(Vec::new())),
    });
    let adapter = OfflineWorkerAdapter {
        fail_identities: false,
        approval_pin: [0; 32],
        store,
        transport: "http://127.0.0.1:1".into(),
        profiles: RefCell::new(Vec::new()),
        cancelled: Cell::new(false),
    };
    let cli_context = ChildContext {
        binary: &fake_cli,
        home: home.path(),
        session: "unix:path=/offline/browser-session",
    };
    for surface in [
        ConsentSurface::LocalInbox,
        ConsentSurface::SignedInbox,
        ConsentSurface::LocalOneShot { nonce: "n1".into() },
        ConsentSurface::SignedOneShot { nonce: "n2".into() },
        ConsentSurface::YesRefusal { nonce: "n3".into() },
        ConsentSurface::Pay { arguments: vec![] },
    ] {
        let mut cmd = consent::consent_command(&adapter, &cli_context, "prof", &surface).unwrap();
        assert!(cmd.status().unwrap().success());
        let captured = std::fs::read_to_string(&consent_env_log).unwrap();
        let pays = matches!(surface, ConsentSurface::Pay { .. });
        assert_clean(
            "consent_cli_child",
            &captured,
            if pays {
                &[consent::PROTECTED_WRITES.0]
            } else {
                &[]
            },
        );
        assert_eq!(
            captured
                .lines()
                .any(|line| line == "STELLAR_AGENT_TEST_PROTECTED_WRITES=1"),
            pays,
            "{surface:?}"
        );
    }

    // The refusal of a `pay` child names its code when the workspace knows it,
    // and no other text of the child.
    let write_cli = |body: &str| {
        let script = format!("#!/bin/sh\n# STELLAR_AGENT_TEST_STORAGE_ISOLATED\n{body}\n");
        std::fs::write(&fake_cli, script).unwrap();
    };
    let refusal = |code: &str| format!(r#"{{"ok":false,"error":{{"code":"{code}"}}}}"#);
    let failing = |output: &str| write_cli(&format!("echo '{output}'\nexit 1"));
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let surface = ConsentSurface::Pay { arguments: vec![] };
    let send =
        |limit| consent::send_payment(&adapter, &cli_context, "prof", &surface, limit).map(drop);
    let ample = std::time::Duration::from_secs(20);
    let attempt = browser::OwnedAttemptRoot::temporary().unwrap();
    let readiness = OfflineReadiness::new(Arc::default());
    let env = FullEnv::new();
    for (output, first, second) in [
        (
            refusal("account.unread"),
            "account.unread",
            "account.unread",
        ),
        (
            refusal("submission.tx_timeout"),
            "submission.tx_timeout",
            "submission.tx_timeout",
        ),
        (
            refusal("policy.deny.sep10.session_missing"),
            "policy.deny.sep10.session_missing",
            "policy.deny.sep10.session_missing",
        ),
        (
            "no envelope".to_owned(),
            "exited_before_ready",
            "ceremony_failed",
        ),
    ]
    .into_iter()
    .chain(
        // Text that the workspace quotes in another place than a code.
        [
            "sentinel.child_text",
            "default.toml",
            "1.0",
            "encoding",
            "payment withheld at payload release",
            "audit writer setup",
        ]
        .map(|text| (refusal(text), "unlisted_code", "unlisted_code")),
    ) {
        failing(&output);
        let (_, permit) = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(browser::acquire_readiness_permit(
                &readiness,
                &cli_context,
                "prof",
                &env,
            ))
            .unwrap();
        let started = consent::RunningOneShotChild::start(
            attempt.paths(),
            permit,
            consent::consent_command(&adapter, &cli_context, "prof", &surface).unwrap(),
            &surface,
            ample,
        );
        let started = started.err().unwrap();
        assert_eq!(started, consent::refused("oneshot_child", first));
        assert!(platform::EntryFailure::from(started).valid());
        assert_eq!(
            send(ample).unwrap_err(),
            platform::refused("payment", second)
        );
    }
    for (role, field, category, valid) in [
        (
            "consent",
            "payment",
            "policy.deny.sep10.session_missing",
            true,
        ),
        ("consent.1", "payment", "failed", false),
        ("consent", "payment.1", "failed", false),
        ("consent", "payment", "Failed", false),
    ] {
        let failure = platform::EntryFailure {
            role: role.into(),
            field: field.into(),
            category: category.into(),
            cleanup_failed: false,
        };
        assert_eq!(failure.valid(), valid, "{role} {field} {category}");
    }
    // The floor wait repeats only `account.unread`, within one limit over the
    // reads and the pauses. `None` is a read that never ends.
    let limit = consent::FLOOR_TIMEOUT;
    let unread = || Err(DenyReason::AccountCoveragePending);
    let denied = || Err(DenyReason::ExplicitRuleDeny);
    for (reads, expected, elapsed) in [
        (vec![Some(unread()), Some(Ok(()))], Ok(()), 5),
        (
            vec![Some(denied())],
            Err("policy.deny.explicit_rule_deny"),
            0,
        ),
        (vec![None], Err("account.unread"), limit.as_secs()),
        (
            vec![Some(unread()); 100],
            Err("account.unread"),
            limit.as_secs(),
        ),
    ] {
        let mut reads = reads.into_iter();
        let (result, waited) = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(async {
                let started = tokio::time::Instant::now();
                let result =
                    consent::wait_for_floor(&adapter, async || match reads.next().unwrap() {
                        Some(read) => {
                            read.map_err(|reason| stellar_agent_core::WalletError::PolicyDenied {
                                reason: Box::new(reason),
                            })
                        }
                        None => std::future::pending().await,
                    })
                    .await;
                (result, started.elapsed().as_secs())
            });
        let expected = expected.map_err(|category| platform::refused("payment", category));
        assert_eq!((result, waited), (expected, elapsed));
    }
    // A success needs the whole envelope.
    for (output, expected) in [
        (r#"{"ok":true,"data":{}}"#, Ok(())),
        (r#"{"ok":true}"#, Err("invalid_response")),
        (r#"{"ok":false}"#, Err("ceremony_refused")),
        ("no envelope", Err("invalid_response")),
    ] {
        write_cli(&format!("echo '{output}'"));
        let expected = expected.map_err(|category| platform::refused("payment", category));
        assert_eq!(send(ample), expected, "{output}");
    }
    let payment = ExpectedPayment {
        business_id: "retry",
        source: "source",
        destination: "owner",
        amount_stroops: 2,
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let calls = Cell::new(0);
    let retries = |change_at| {
        calls.set(0);
        runtime.block_on(consent::settle_and_replay(
            &adapter,
            &cli_context,
            "prof",
            payment,
            &ProvenPayment {
                tx_hash: "hash".into(),
                ledger: 42,
            },
            ample,
            async || {
                calls.set(calls.get() + 1);
                Ok(calls.get() == change_at)
            },
        ))
    };
    let script = r#"
test "$1" = offline-grant || exit 2
shift
case "$*" in
  "tx status hash --profile prof") test -z "$STELLAR_AGENT_TEST_PROTECTED_WRITES" || exit 2
    echo '{"ok":true,"data":{"tx_hash":"hash","chain_status":"SUCCESS","ledger":42}}' ;;
  "pay owner 0.0000002 XLM --source source --business-id retry --profile prof") echo '{"ok":true,"data":{"status":"replayed","business_id":"retry","operation":{"state":"succeeded","tx_hash":"hash","ledger":42}}}' ;;
  "pay owner 0.0000001 XLM --source source --business-id retry --profile prof") echo '{"ok":false,"error":{"code":"operation.business_id_conflict"}}'; exit 1 ;;
  *) exit 2 ;;
esac"#;
    for (old, new, category) in [
        (
            r#""tx_hash":"hash""#,
            r#""tx_hash":"other""#,
            "status_hash_mismatch",
        ),
        ("SUCCESS", "FAILED", "status_mismatch"),
        ("true", "false", "ceremony_refused"),
        ("42", "43", "status_mismatch"),
        (
            r#""hash","ledger":42"#,
            r#""hash","ledger":43"#,
            "replay_mismatch",
        ),
        ("replayed", "submitted", "replay_mismatch"),
        (
            r#""business_id":"retry""#,
            r#""business_id":"other""#,
            "replay_mismatch",
        ),
        ("succeeded", "expired", "replay_mismatch"),
        (
            r#""succeeded","tx_hash":"hash""#,
            r#""succeeded","tx_hash":"other""#,
            "replay_mismatch",
        ),
        ("exit 1", "exit 2", "unexpected_exit"),
        ("exit 1", "exit 0", "ceremony_refused"),
        ("false", "true", "ceremony_failed"),
        ("business_id_conflict", "other", "unlisted_code"),
    ] {
        write_cli(&script.replacen(old, new, 1));
        let error = retries(0).unwrap_err();
        assert_eq!(
            (error.field, error.category),
            ("payment_sent", category),
            "{old}"
        );
    }
    write_cli(&script.replace(
        "shift",
        r#"shift
if [ "$1" = tx ] && [ ! -f "$STELLAR_AGENT_HOME/polled" ]; then
  touch "$STELLAR_AGENT_HOME/polled"
  echo '{"ok":true,"data":{"tx_hash":"hash","chain_status":"UNKNOWN"}}'
  exit 0
fi"#,
    ));
    retries(0).unwrap();
    write_cli(script);
    assert_eq!(calls.get(), 3);
    for step in [2, 3] {
        assert_eq!(
            retries(step),
            Err(platform::refused("payment_sent", "replay_changed_stores"))
        );
        assert_eq!(calls.get(), step);
    }
    write_cli(&script.replace(
        r#"{"ok":false,"error":{"code":"operation.business_id_conflict"}}'; exit 1"#,
        r#"{"ok":true,"data":{}}'"#,
    ));
    assert_eq!(retries(0).unwrap_err().category, "conflict_accepted");
    failing(&refusal("network.rpc_timeout"));
    assert_eq!(retries(0).unwrap_err().field, "payment_sent");
    assert_eq!(calls.get(), 0);

    // Past its limit the child keeps running, and the refusal counts as sent.
    let ended = root.path().join("payment-ended");
    write_cli(&format!("sleep 1\n: > '{}'", ended.display()));
    let outlived = send(std::time::Duration::from_millis(100)).unwrap_err();
    assert_eq!(
        (outlived.field, outlived.category, outlived.cleanup_failed),
        ("payment_sent", "cancelled_or_timed_out", true)
    );
    assert!(!ended.exists());
    let deadline = std::time::Instant::now() + ample;
    while !ended.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(
        ended.exists(),
        "the limit ended a payment that may have left"
    );
    // A cancellation before the start starts none; a later one waits for the end.
    std::fs::remove_file(&ended).unwrap();
    let begun = root.path().join("payment-begun");
    write_cli(&format!(
        ": > '{}'\nsleep 0.5\n: > '{}'\necho '{{\"ok\":true,\"data\":{{}}}}'",
        begun.display(),
        ended.display()
    ));
    adapter.cancelled.set(true);
    assert_eq!(
        send(ample).unwrap_err(),
        platform::refused("payment", "cancelled")
    );
    assert!(!begun.exists(), "a cancelled attempt started a payment");
    let running = CancelledOnce(&adapter, &begun);
    assert_eq!(
        consent::send_payment(&running, &cli_context, "prof", &surface, ample).map(drop),
        Ok(())
    );
    assert!(running.cancelled() && ended.exists());

    let mut profile = Profile::builder_testnet_named("prof", "s", "a", "n", "a").build();
    let seconds = std::time::Duration::from_secs;
    assert_eq!(
        consent::payment_limit(&profile),
        seconds(658),
        "240 of budgets, 118 of witnesses, 180 of reads, 60 of submission, 60 of overhead"
    );
    profile.submit_timeout_seconds = Some(300);
    assert_eq!(consent::payment_limit(&profile), seconds(898));

    // 5. Chromium clean-env exec launcher via browser::write_chromium_clean_env_launcher.
    let chromium_env_log = root.path().join("chromium-launch.env");
    let chromium_args_log = root.path().join("chromium-launch.args");
    let fake_browser_bin = root.path().join("fake-browser-bin");
    std::fs::write(
        &fake_browser_bin,
        format!(
            "#!/bin/sh\nenv > '{}'\nprintf '%s\\n' \"$@\" > '{}'\n",
            chromium_env_log.display(),
            chromium_args_log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(
        &fake_browser_bin,
        std::fs::Permissions::from_mode(PRIVATE_DIR_MODE),
    )
    .unwrap();
    let profile_dir = root.path().join("browser-profile");
    std::fs::create_dir_all(&profile_dir).unwrap();
    let browser_attempt = browser::OwnedAttemptRoot::browser().unwrap();
    let chromium_tmp = browser_attempt.paths().chromium_tmp_dir();
    let launcher_path = tmp_dir.join("launch-chromium");
    let launcher = browser::write_chromium_clean_env_launcher(
        &launcher_path,
        &fake_browser_bin,
        &nss_home,
        &profile_dir,
        &chromium_tmp,
    )
    .unwrap();
    let status = std::process::Command::new(&launcher)
        .args(["--headless=new", "--no-sandbox"])
        .status()
        .unwrap();
    assert!(status.success());
    let chromium_captured = std::fs::read_to_string(&chromium_env_log).unwrap();
    assert_clean("chromium_browser", &chromium_captured, &[]);
    assert!(
        chromium_captured.contains(&format!("HOME={}", nss_home.display())),
        "Chromium must receive attempt-owned NSS HOME:\n{chromium_captured}"
    );
    assert!(
        chromium_captured.contains(&format!("TMPDIR={}", chromium_tmp.display())),
        "Chromium must receive its short attempt-owned TMPDIR:\n{chromium_captured}"
    );
    assert_eq!(
        std::fs::read_to_string(&chromium_args_log).unwrap(),
        "--headless=new\n--no-sandbox\n"
    );

    // 6. Provisioning CLI child command receives cleared env + only the explicit seed for its role.
    let prov_env_log = root.path().join("prov.env");
    let fake_prov = root.path().join("fake-prov-cli");
    std::fs::write(
        &fake_prov,
        format!(
            "#!/bin/sh\n# STELLAR_AGENT_TEST_STORAGE_ISOLATED\nenv > '{}'\nprintf '{{\"ok\":true,\"data\":{{}}}}\\n'\n",
            prov_env_log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(
        &fake_prov,
        std::fs::Permissions::from_mode(PRIVATE_DIR_MODE),
    )
    .unwrap();
    let _bus = ScopedEnvVar::new(
        "DBUS_SESSION_BUS_ADDRESS",
        Some(std::ffi::OsStr::new("unix:path=/offline/bus")),
    );
    let mut prov_cmd =
        browser::native_cli_command(&fake_prov, home.path(), "offline-grant").unwrap();
    assert!(prov_cmd.status().unwrap().success());
    assert_clean(
        "provisioning_cli_without_seed",
        &std::fs::read_to_string(&prov_env_log).unwrap(),
        &[],
    );
    assert!(
        std::fs::read_to_string(&prov_env_log)
            .unwrap()
            .contains(&format!("TMPDIR={}\n", home.path().display()))
    );
    let mut owner_cmd =
        browser::native_cli_command(&fake_prov, home.path(), "offline-grant").unwrap();
    owner_cmd.env(platform::OWNER_SEED, "only-owner-seed");
    assert!(owner_cmd.status().unwrap().success());
    let owner_captured = std::fs::read_to_string(&prov_env_log).unwrap();
    assert!(owner_captured.contains(&format!("{}=only-owner-seed", platform::OWNER_SEED)));
    assert_clean(
        "provisioning_cli_owner_only",
        &owner_captured,
        &[platform::OWNER_SEED],
    );

    // 7. kill helper via browser::kill_command.
    let kill_bin_dir = root.path().join("kill-bin");
    std::fs::create_dir_all(&kill_bin_dir).unwrap();
    let kill_env_log = root.path().join("kill.env");
    let fake_kill = kill_bin_dir.join("kill");
    std::fs::write(
        &fake_kill,
        format!("#!/bin/sh\nenv > '{}'\n", kill_env_log.display()),
    )
    .unwrap();
    std::fs::set_permissions(
        &fake_kill,
        std::fs::Permissions::from_mode(PRIVATE_DIR_MODE),
    )
    .unwrap();
    let old_path = std::env::var_os("PATH").unwrap_or_default();
    let mut kill_path = std::ffi::OsString::from(kill_bin_dir.as_os_str());
    kill_path.push(":");
    kill_path.push(&old_path);
    {
        let _path_guard = ScopedEnvVar::new("PATH", Some(&kill_path));
        let status = browser::kill_command("-INT", 999_999).status().unwrap();
        assert!(status.success());
    }
    assert_clean(
        "kill_helper",
        &std::fs::read_to_string(&kill_env_log).unwrap(),
        &[],
    );

    // 8. Parent -> browser session launcher via browser::browser_session_command.
    let session_env_log = root.path().join("session-launcher.env");
    let fake_session_script = root.path().join("fake-session.sh");
    std::fs::write(
        &fake_session_script,
        format!("#!/bin/sh\nenv > '{}'\n", session_env_log.display()),
    )
    .unwrap();
    std::fs::set_permissions(
        &fake_session_script,
        std::fs::Permissions::from_mode(PRIVATE_DIR_MODE),
    )
    .unwrap();
    let mut session_cmd = browser::browser_session_command(
        &fake_session_script,
        &fake_readiness,
        home.path(),
        &root.path().join("tls"),
        browser_attempt.paths(),
        &[0xab; 32],
        &FullEnv::new(),
    );
    assert!(session_cmd.status().unwrap().success());
    let session_captured = std::fs::read_to_string(&session_env_log).unwrap();
    assert_clean(
        "browser_session_launcher",
        &session_captured,
        &[
            providers::SLOTS[0].1,
            providers::SLOTS[1].1,
            providers::SLOTS[2].1,
        ],
    );
    assert!(
        session_captured.contains(&format!("{}={}\n", ephemeral::PIN_SLOT, "ab".repeat(32))),
        "session launcher must pass the generated pin"
    );
    assert!(
        session_captured.contains(&format!(
            "{}={}",
            browser::ATTEMPT_ROOT,
            browser_attempt.paths().root().display()
        )),
        "session launcher must pass attempt root"
    );
    assert!(
        session_captured.contains(&format!(
            "{}={}\n",
            browser::CHROMIUM_TMP,
            chromium_tmp.display()
        )),
        "session launcher must pass the parent-owned Chromium directory"
    );
    assert!(
        std::fs::read_dir(&chromium_tmp).unwrap().next().is_none(),
        "NSS, launcher and credential material must stay inside the attempt root"
    );
}

#[tokio::test]
#[serial_test::serial]
async fn browser_teardown_failure_retains_state_and_preserves_primary_failure() {
    let tls = generated_tls();
    let leaf = tls.leaf();
    let rpc = mock_rpc().await;
    let factory = OfflineFactory {
        transport: Some(rpc.uri()),
        calls: RefCell::new(Vec::new()),
    };
    let host = MockHost::valid(leaf);
    let stripped = FullEnv::new();
    let inputs = Inputs::read_for_browser(&stripped, binary(), true, Some(leaf.pin)).unwrap();
    let route = Route::validate_for_platform(&inputs).unwrap();

    // Case A: all stages succeed, but driver termination fails -> cleanup_failed=true,
    // teardown error reported, and NO owned state (TLS dir or keyring entries) deleted.
    let home_a = StateSandbox::temporary().unwrap();
    let _guard_a = stellar_agent_test_support::StellarAgentHomeGuard::new(home_a.path());
    let _store_a = DefaultStoreGuard::cleared();
    let delete_events_a = Arc::new(Mutex::new(Vec::new()));
    let store_a = Arc::new(OfflineStore {
        inner: keyring_core::mock::Store::new().unwrap(),
        delete_events: delete_events_a.clone(),
    });
    let tls_a_path = home_a.path().join("tls");
    let tls_a = TlsFiles::create(&tls_a_path, &tls).unwrap();
    let mut driver_a = OfflineDriver::new(Arc::new(Mutex::new(Vec::new())));
    driver_a.fail_cleanup = true;
    let adapter_a = OfflineWorkerAdapter {
        fail_identities: false,
        approval_pin: tls.pin(),
        store: store_a,
        transport: rpc.uri(),
        profiles: RefCell::new(Vec::new()),
        cancelled: Cell::new(false),
    };
    let err_a = browser::run_attempt(
        &stripped,
        &factory,
        &adapter_a,
        &host,
        &OfflineReadiness::new(Arc::new(Mutex::new(Vec::new()))),
        &driver_a,
        binary(),
        true,
        home_a.path(),
        tls_a,
        Some(leaf.issuer_pem.as_bytes()),
        &route,
    )
    .await
    .unwrap_err();
    assert!(err_a.cleanup_failed);
    assert_eq!(
        (err_a.field, err_a.category),
        ("browser_cleanup", "join_failed")
    );
    assert!(
        tls_a_path.exists(),
        "TLS directory must NOT be deleted when termination is unconfirmed"
    );
    // Only the initial roundtrip entry self-deleted; provisioned profile entries must NOT be deleted.
    assert!(
        delete_events_a
            .lock()
            .unwrap()
            .iter()
            .all(|event| event.contains("roundtrip")),
        "provisioned keyring entries must NOT be deleted before termination is confirmed: {:?}",
        *delete_events_a.lock().unwrap()
    );

    // Case B: primary stage fails AND driver termination fails -> primary failure kept,
    // cleanup_failed=true, and NO owned state deleted before termination is confirmed.
    let home_b = StateSandbox::temporary().unwrap();
    let _guard_b = stellar_agent_test_support::StellarAgentHomeGuard::new(home_b.path());
    let _store_b = DefaultStoreGuard::cleared();
    let delete_events_b = Arc::new(Mutex::new(Vec::new()));
    let store_b = Arc::new(OfflineStore {
        inner: keyring_core::mock::Store::new().unwrap(),
        delete_events: delete_events_b.clone(),
    });
    let tls_b_path = home_b.path().join("tls");
    let tls_b = TlsFiles::create(&tls_b_path, &tls).unwrap();
    let mut driver_b = OfflineDriver::new(Arc::new(Mutex::new(Vec::new())));
    driver_b.fail_stage = Some("assertion_reuse");
    driver_b.fail_cleanup = true;
    let adapter_b = OfflineWorkerAdapter {
        fail_identities: false,
        approval_pin: tls.pin(),
        store: store_b,
        transport: rpc.uri(),
        profiles: RefCell::new(Vec::new()),
        cancelled: Cell::new(false),
    };
    let err_b = browser::run_attempt(
        &stripped,
        &factory,
        &adapter_b,
        &host,
        &OfflineReadiness::new(Arc::new(Mutex::new(Vec::new()))),
        &driver_b,
        binary(),
        true,
        home_b.path(),
        tls_b,
        Some(leaf.issuer_pem.as_bytes()),
        &route,
    )
    .await
    .unwrap_err();
    assert!(err_b.cleanup_failed);
    assert_eq!(
        (err_b.field, err_b.category),
        ("assertion_reuse", "offline_refused"),
        "cleanup failure must keep the primary failure"
    );
    assert!(
        tls_b_path.exists(),
        "TLS directory must NOT be deleted when primary and teardown both fail"
    );
    assert!(
        delete_events_b
            .lock()
            .unwrap()
            .iter()
            .all(|event| event.contains("roundtrip")),
        "provisioned keyring entries must NOT be deleted before termination is confirmed"
    );
}

#[test]
#[serial_test::parallel]
fn browser_owned_paths_live_under_attempt_root_and_clean_up() {
    let attempt_root = browser::OwnedAttemptRoot::browser().unwrap();
    let chromium_tmp = attempt_root.paths().chromium_tmp_dir();
    let root_path = attempt_root.paths().root().to_path_buf();
    let home_path = attempt_root.paths().home().to_path_buf();
    let runtime_path = attempt_root.paths().runtime().to_path_buf();
    let tmp_path = attempt_root.paths().tmp_dir();
    let tls_dir = attempt_root.tls_dir();
    let sys_tmp = std::env::temp_dir().canonicalize().unwrap();

    assert!(root_path.starts_with(&sys_tmp));
    assert_ne!(root_path, sys_tmp);
    assert!(home_path.starts_with(&root_path));
    assert_ne!(home_path, root_path);
    assert!(runtime_path.starts_with(&root_path));
    assert!(tmp_path.starts_with(&root_path));
    assert!(tls_dir.starts_with(&root_path));

    let profile_dir = attempt_root
        .paths()
        .create_private_dir("browser-profile-")
        .unwrap();
    let nss_dir = attempt_root
        .paths()
        .create_private_dir("browser-nss-")
        .unwrap();
    let untrusted_dir = attempt_root
        .paths()
        .create_private_dir("untrusted-leaf-")
        .unwrap();
    let control_dir = attempt_root
        .paths()
        .create_private_dir("isolated-control-")
        .unwrap();
    let generated_key = untrusted_dir.path().join("key.pem");
    TlsFiles::write_new(&generated_key, b"generated-test-key").unwrap();
    let control_key = control_dir.path().join("control-key.pem");
    TlsFiles::write_new(&control_key, b"control-test-key").unwrap();

    for path in [
        profile_dir.path(),
        nss_dir.path(),
        untrusted_dir.path(),
        control_dir.path(),
        generated_key.as_path(),
        control_key.as_path(),
    ] {
        assert!(
            path.starts_with(&root_path),
            "owned attempt path must live under attempt root {}: {}",
            root_path.display(),
            path.display()
        );
        assert_ne!(
            path.parent(),
            Some(sys_tmp.as_path()),
            "owned attempt path must never live directly under system temp dir: {}",
            path.display()
        );
    }

    let profile_path = profile_dir.path().to_path_buf();
    let nss_path = nss_dir.path().to_path_buf();
    let untrusted_path = untrusted_dir.path().to_path_buf();
    let control_path = control_dir.path().to_path_buf();
    profile_dir.remove_now().unwrap();
    nss_dir.remove_now().unwrap();
    untrusted_dir.remove_now().unwrap();
    control_dir.remove_now().unwrap();
    attempt_root.paths().cleanup_runtime().unwrap();
    attempt_root.remove_now().unwrap();

    for path in [
        profile_path,
        nss_path,
        untrusted_path,
        control_path,
        runtime_path,
        home_path,
        root_path,
        chromium_tmp.clone(),
    ] {
        let remained = path.exists();
        if remained && path == chromium_tmp {
            std::fs::remove_dir_all(&path).unwrap();
        }
        assert!(
            !remained,
            "owned attempt path must be removed at cleanup: {}",
            path.display()
        );
    }
}

#[cfg(unix)]
#[test]
#[serial_test::serial]
fn browser_chromium_tmp_keeps_singleton_sockets_below_af_unix_limit() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let base = tempfile::tempdir().unwrap();
    let long_base = base.path().join("long-attempt-base-".repeat(10));
    std::fs::create_dir(&long_base).unwrap();
    let generic = browser::OwnedAttemptRoot::temporary().unwrap();
    assert_eq!(
        generic.paths().chromium_tmp_dir(),
        generic.paths().tmp_dir()
    );
    let owner = browser::OwnedAttemptRoot::browser().unwrap();
    let directory = owner.paths().chromium_tmp_dir();
    let root = owner.paths().root().to_path_buf();
    // Project any root-relative path onto a long base without changing process-wide
    // TMPDIR: unrelated tests may create temporary files concurrently.
    let projected_tmp = directory
        .strip_prefix(&root)
        .map(|relative| long_base.join(relative))
        .unwrap_or_else(|_| directory.clone());
    for suffix in [
        "org.chromium.Chromium.XXXXXX/SingletonSocket",
        "com.google.Chrome.XXXXXX/SingletonSocket",
    ] {
        assert!(long_base.join("runtime/tmp").join(suffix).as_os_str().len() > 107);
        assert!(
            projected_tmp.join(suffix).as_os_str().len() < 107,
            "Chromium SingletonSocket must fit AF_UNIX even with a long attempt base"
        );
    }
    assert_eq!(directory.parent(), Some(Path::new("/tmp")));
    assert!(!directory.starts_with(&root));
    let meta = std::fs::symlink_metadata(&directory).unwrap();
    assert_eq!(MODE_BITS_MASK, 0o7777);
    assert_eq!(meta.mode() & MODE_BITS_MASK, 0o700);
    let uid = stellar_agent_core::approval::process_uid_for_attestation().unwrap();
    assert_eq!(meta.uid().to_string(), uid);
    let validate = |directory: &Path| {
        let mut env = FullEnv::new();
        env.put(browser::CHROMIUM_TMP, directory.to_str().unwrap());
        browser::AttemptPaths::chromium_tmp_from_env(&env)
    };
    assert_eq!(validate(&directory).unwrap(), directory);
    assert_eq!(
        browser::AttemptPaths::validate_chromium_tmp(&directory, "foreign-owner").unwrap_err(),
        browser::refused("chromium_tmp", "invalid")
    );
    for mode in [0o755, 0o600, 0o1700] {
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(mode)).unwrap();
        let result = validate(&directory);
        std::fs::set_permissions(
            &directory,
            std::fs::Permissions::from_mode(PRIVATE_DIR_MODE),
        )
        .unwrap();
        assert_eq!(
            result.unwrap_err(),
            browser::refused("chromium_tmp", "invalid")
        );
    }
    std::fs::set_permissions(
        &directory,
        std::fs::Permissions::from_mode(PRIVATE_DIR_MODE),
    )
    .unwrap();
    let id = uuid::Uuid::new_v4().simple().to_string();
    for name in [
        format!("bad-{}", &id[..12]),
        format!("sa-{}", &id[..3]),
        format!("sa-g{}", &id[..11]),
        format!("sa-A{}", &id[..11]),
    ] {
        let invalid = Path::new("/tmp").join(name);
        assert!(!invalid.exists());
        std::fs::rename(&directory, &invalid).unwrap();
        let result = validate(&invalid);
        std::fs::rename(&invalid, &directory).unwrap();
        assert_eq!(
            result.unwrap_err(),
            browser::refused("chromium_tmp", "invalid")
        );
    }
    assert_eq!(
        validate(owner.paths().root()).unwrap_err(),
        browser::refused("chromium_tmp", "invalid")
    );
    let outside = long_base.join(directory.file_name().unwrap());
    std::fs::rename(&directory, &outside).unwrap();
    let result = validate(&outside);
    std::fs::rename(&outside, &directory).unwrap();
    assert_eq!(
        result.unwrap_err(),
        browser::refused("chromium_tmp", "invalid")
    );
    // Keep the original inode so parent cleanup can verify its identity.
    let saved = long_base.join("original-chromium-tmp");
    std::fs::rename(&directory, &saved).unwrap();
    for suffix in ["/", "//", "/.", "/../missing"] {
        let invalid = PathBuf::from(format!("{}{suffix}", directory.display()));
        assert_eq!(
            validate(&invalid).unwrap_err(),
            browser::refused("chromium_tmp", "invalid")
        );
    }
    assert_eq!(
        validate(&directory).unwrap_err(),
        browser::refused("chromium_tmp", "unavailable")
    );
    std::fs::write(&directory, b"not a directory").unwrap();
    std::fs::set_permissions(
        &directory,
        std::fs::Permissions::from_mode(PRIVATE_DIR_MODE),
    )
    .unwrap();
    assert_eq!(
        validate(&directory).unwrap_err(),
        browser::refused("chromium_tmp", "invalid")
    );
    std::fs::remove_file(&directory).unwrap();
    std::os::unix::fs::symlink(&root, &directory).unwrap();
    let mut symlink_results = vec![validate(&directory)];
    for suffix in ["/", "//", "/."] {
        let invalid = PathBuf::from(format!("{}{suffix}", directory.display()));
        symlink_results.push(validate(&invalid));
    }
    std::fs::remove_file(&directory).unwrap();
    std::fs::rename(&saved, &directory).unwrap();
    for result in symlink_results {
        assert_eq!(
            result.unwrap_err(),
            browser::refused("chromium_tmp", "invalid")
        );
    }
    drop(owner);
    let removed = !directory.exists() && !root.exists();
    if directory.exists() {
        std::fs::remove_dir_all(&directory).unwrap();
    }
    if root.exists() {
        std::fs::remove_dir_all(&root).unwrap();
    }
    assert!(removed, "Drop must remove both owned directories");
}

#[tokio::test]
#[serial_test::parallel]
async fn browser_staged_launch_and_teardown_propagate_failures_and_preserve_state_on_unconfirmed_exit()
 {
    #[derive(Clone, Default)]
    struct ScriptedBackend {
        events: Arc<Mutex<Vec<String>>>,
        fail_open_page: bool,
        fail_install_scripts: bool,
        fail_add_auth: bool,
        fail_close: bool,
        fail_kill: bool,
        fail_wait: bool,
        fail_join: bool,
    }

    impl browser::BrowserBackend for ScriptedBackend {
        type Process = u32;
        type Handler = u32;
        type Page = u32;
        type AuthId = String;

        fn prepare_nss(
            &self,
            nss_home: &Path,
            _tmp_dir: &Path,
            _optional_ca_pem: Option<&Path>,
        ) -> Result<(), Refusal> {
            std::fs::write(nss_home.join("marker"), b"nss").unwrap();
            self.events.lock().unwrap().push("prepare_nss".into());
            Ok(())
        }

        fn launch_process<'a>(
            &'a self,
            profile_dir: &'a Path,
            _nss_home: &'a Path,
            _tmp_dir: &'a Path,
            _chromium_tmp_dir: &'a Path,
        ) -> Pin<Box<dyn Future<Output = Result<(Self::Process, Self::Handler), Refusal>> + 'a>>
        {
            Box::pin(async move {
                #[cfg(unix)]
                assert_eq!(_chromium_tmp_dir.parent(), Some(Path::new("/tmp")));
                std::fs::write(profile_dir.join("marker"), b"profile").unwrap();
                self.events.lock().unwrap().push("launch_process".into());
                Ok((1, 2))
            })
        }

        fn open_page<'a>(
            &'a self,
            _process: &'a Self::Process,
        ) -> Pin<Box<dyn Future<Output = Result<Self::Page, Refusal>> + 'a>> {
            Box::pin(async move {
                self.events.lock().unwrap().push("open_page".into());
                if self.fail_open_page {
                    Err(browser::refused("browser", "page_failed"))
                } else {
                    Ok(3)
                }
            })
        }

        fn install_scripts<'a>(
            &'a self,
            _page: &'a Self::Page,
        ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>> {
            Box::pin(async move {
                self.events.lock().unwrap().push("install_scripts".into());
                if self.fail_install_scripts {
                    Err(browser::refused("browser", "script_install_failed"))
                } else {
                    Ok(())
                }
            })
        }

        fn add_authenticator<'a>(
            &'a self,
            _page: &'a Self::Page,
        ) -> Pin<Box<dyn Future<Output = Result<Self::AuthId, Refusal>> + 'a>> {
            Box::pin(async move {
                self.events.lock().unwrap().push("add_authenticator".into());
                if self.fail_add_auth {
                    Err(browser::refused("browser", "authenticator_add_failed"))
                } else {
                    Ok("auth-1".into())
                }
            })
        }

        fn close_process<'a>(
            &'a self,
            _process: &'a mut Self::Process,
        ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>> {
            Box::pin(async move {
                self.events.lock().unwrap().push("close_process".into());
                if self.fail_close {
                    Err(browser::refused("browser", "close_failed"))
                } else {
                    Ok(())
                }
            })
        }

        fn kill_process<'a>(
            &'a self,
            _process: &'a mut Self::Process,
        ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>> {
            Box::pin(async move {
                self.events.lock().unwrap().push("kill_process".into());
                if self.fail_kill {
                    Err(browser::refused("browser", "kill_failed"))
                } else {
                    Ok(())
                }
            })
        }

        fn wait_process<'a>(
            &'a self,
            _process: &'a mut Self::Process,
        ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>> {
            Box::pin(async move {
                self.events.lock().unwrap().push("wait_process".into());
                if self.fail_wait {
                    Err(browser::refused("browser", "wait_failed"))
                } else {
                    Ok(())
                }
            })
        }

        fn join_handler<'a>(
            &'a self,
            _handler: Self::Handler,
        ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>> {
            Box::pin(async move {
                self.events.lock().unwrap().push("join_handler".into());
                if self.fail_join {
                    Err(browser::refused("browser", "handler_join_failed"))
                } else {
                    Ok(())
                }
            })
        }

        fn drop_terminate(
            &self,
            _process: Option<Self::Process>,
            _handler: Option<Self::Handler>,
        ) -> bool {
            self.events.lock().unwrap().push("drop_terminate".into());
            !self.fail_kill && !self.fail_wait && !self.fail_join
        }
    }

    // 1. Failing launch step AFTER launch_process (open_page fails) terminates process & handler
    //    before removing profile/NSS dirs, and reports primary failure with cleanup_failed=false.
    let attempt = browser::OwnedAttemptRoot::browser().unwrap();
    let backend = ScriptedBackend {
        fail_open_page: true,
        ..Default::default()
    };
    let err = browser::ManagedBrowser::launch(backend.clone(), attempt.paths(), None)
        .await
        .err()
        .unwrap();
    assert_eq!(err.primary, browser::refused("browser", "page_failed"));
    assert!(!err.cleanup_failed);
    assert_eq!(
        *backend.events.lock().unwrap(),
        vec![
            "prepare_nss",
            "launch_process",
            "open_page",
            "close_process",
            "wait_process",
            "join_handler",
        ]
    );
    // Only tmp remains in runtime; profile & NSS dirs were deleted after termination.
    let entries: Vec<_> = std::fs::read_dir(attempt.paths().runtime())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["tmp"]);
    attempt.remove_now().unwrap();

    // 2. Failing launch step (install_scripts fails) + failing wait_process during rollback:
    //    primary failure preserved, cleanup_failed=true, and profile/NSS dirs NOT deleted!
    let attempt2 = browser::OwnedAttemptRoot::browser().unwrap();
    let backend2 = ScriptedBackend {
        fail_install_scripts: true,
        fail_wait: true,
        ..Default::default()
    };
    let err2 = browser::ManagedBrowser::launch(backend2.clone(), attempt2.paths(), None)
        .await
        .err()
        .unwrap();
    assert_eq!(
        err2.primary,
        browser::refused("browser", "script_install_failed")
    );
    assert!(err2.cleanup_failed);
    let entries2: Vec<_> = std::fs::read_dir(attempt2.paths().runtime())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        entries2
            .iter()
            .any(|name| name.starts_with("browser-profile-")),
        "profile dir must NOT be deleted when rollback wait fails: {entries2:?}"
    );
    assert!(
        entries2.iter().any(|name| name.starts_with("browser-nss-")),
        "NSS dir must NOT be deleted when rollback wait fails: {entries2:?}"
    );
    let root2 = attempt2.paths().root().to_path_buf();
    let short2 = attempt2.paths().chromium_tmp_dir();
    assert!(attempt2.remove_now().unwrap_err().cleanup_failed);
    assert!(root2.exists());
    assert!(
        short2.exists(),
        "Chromium directory must survive failed teardown"
    );
    #[cfg(unix)]
    std::fs::remove_dir_all(short2).unwrap();
    std::fs::remove_dir_all(root2).unwrap();

    // A close failure retains state even when fallback termination succeeds.
    let attempt3 = browser::OwnedAttemptRoot::browser().unwrap();
    let backend3 = ScriptedBackend {
        fail_close: true,
        ..Default::default()
    };
    let managed3 = browser::ManagedBrowser::launch(backend3.clone(), attempt3.paths(), None)
        .await
        .ok()
        .unwrap();
    let profile3 = managed3.profile_dir_path().unwrap().to_path_buf();
    let nss3 = managed3.nss_home_path().unwrap().to_path_buf();
    assert!(profile3.starts_with(attempt3.paths().root()));
    assert!(nss3.starts_with(attempt3.paths().root()));
    let mut slot3 = Some(managed3);
    let close_err = browser::reset_browser_for_enrollment(&mut slot3)
        .await
        .unwrap_err();
    assert!(
        slot3.is_none(),
        "failed reset must not reuse the old browser"
    );
    assert_eq!(
        close_err,
        browser::refused("browser", "close_failed").teardown()
    );
    assert!(profile3.exists());
    assert!(nss3.exists());
    assert!(
        backend3
            .events
            .lock()
            .unwrap()
            .contains(&"kill_process".into())
    );
    let root3 = attempt3.paths().root().to_path_buf();
    let short3 = attempt3.paths().chromium_tmp_dir();
    assert!(attempt3.remove_now().unwrap_err().cleanup_failed);
    assert!(root3.exists());
    assert!(
        short3.exists(),
        "Chromium directory must survive failed teardown"
    );
    #[cfg(unix)]
    std::fs::remove_dir_all(short3).unwrap();
    std::fs::remove_dir_all(root3).unwrap();

    // 4. Successful launch, then join_handler fails -> error propagates AND state is NOT deleted!
    let attempt4 = browser::OwnedAttemptRoot::browser().unwrap();
    let backend4 = ScriptedBackend {
        fail_join: true,
        ..Default::default()
    };
    let managed4 = browser::ManagedBrowser::launch(backend4, attempt4.paths(), None)
        .await
        .ok()
        .unwrap();
    let profile4 = managed4.profile_dir_path().unwrap().to_path_buf();
    let nss4 = managed4.nss_home_path().unwrap().to_path_buf();
    let join_err = managed4.close_and_join().await.unwrap_err();
    assert_eq!(
        join_err,
        browser::refused("browser", "handler_join_failed").teardown()
    );
    assert!(
        profile4.exists(),
        "profile dir must NOT be deleted when handler join fails"
    );
    assert!(
        nss4.exists(),
        "NSS dir must NOT be deleted when handler join fails"
    );
    let root4 = attempt4.paths().root().to_path_buf();
    let short4 = attempt4.paths().chromium_tmp_dir();
    assert!(attempt4.remove_now().unwrap_err().cleanup_failed);
    assert!(root4.exists());
    assert!(
        short4.exists(),
        "Chromium directory must survive failed teardown"
    );
    #[cfg(unix)]
    std::fs::remove_dir_all(short4).unwrap();
    std::fs::remove_dir_all(root4).unwrap();

    // 5. Successful launch, then close fails AND kill fails -> error propagates AND state is NOT deleted!
    let attempt5 = browser::OwnedAttemptRoot::browser().unwrap();
    let backend5 = ScriptedBackend {
        fail_close: true,
        fail_kill: true,
        ..Default::default()
    };
    let managed5 = browser::ManagedBrowser::launch(backend5, attempt5.paths(), None)
        .await
        .ok()
        .unwrap();
    let profile5 = managed5.profile_dir_path().unwrap().to_path_buf();
    let nss5 = managed5.nss_home_path().unwrap().to_path_buf();
    let teardown_err = managed5.close_and_join().await.unwrap_err();
    assert_eq!(
        teardown_err,
        browser::refused("browser", "close_failed").teardown()
    );
    assert!(
        profile5.exists(),
        "profile dir must NOT be deleted when kill fails"
    );
    assert!(nss5.exists(), "NSS dir must NOT be deleted when kill fails");
    let root5 = attempt5.paths().root().to_path_buf();
    let short5 = attempt5.paths().chromium_tmp_dir();
    assert!(attempt5.remove_now().unwrap_err().cleanup_failed);
    assert!(root5.exists());
    assert!(
        short5.exists(),
        "Chromium directory must survive failed teardown"
    );
    #[cfg(unix)]
    std::fs::remove_dir_all(short5).unwrap();
    std::fs::remove_dir_all(root5).unwrap();

    // Positive enrollment discards all negative-control state before a fresh launch.
    let attempt6 = browser::OwnedAttemptRoot::browser().unwrap();
    let backend6 = ScriptedBackend::default();
    let mut slot6 = None;
    browser::reset_browser_for_enrollment::<ScriptedBackend>(&mut slot6)
        .await
        .unwrap();
    assert!(backend6.events.lock().unwrap().is_empty());
    slot6 = Some(
        browser::ManagedBrowser::launch(backend6.clone(), attempt6.paths(), None)
            .await
            .ok()
            .unwrap(),
    );
    let previous = slot6.as_ref().unwrap();
    let profile6 = previous.profile_dir_path().unwrap().to_path_buf();
    let nss6 = previous.nss_home_path().unwrap().to_path_buf();
    backend6.events.lock().unwrap().clear();
    browser::reset_browser_for_enrollment(&mut slot6)
        .await
        .unwrap();
    assert!(
        slot6.is_none(),
        "reset must discard the previous page and authenticator"
    );
    assert!(!profile6.exists(), "reset must remove cookies and storage");
    assert!(!nss6.exists());
    assert_eq!(
        *backend6.events.lock().unwrap(),
        vec!["close_process", "wait_process", "join_handler"]
    );
    let fresh = browser::ManagedBrowser::launch(backend6.clone(), attempt6.paths(), None)
        .await
        .ok()
        .unwrap();
    assert_ne!(fresh.profile_dir_path().unwrap(), profile6);
    assert_ne!(fresh.nss_home_path().unwrap(), nss6);
    assert_eq!(
        *backend6.events.lock().unwrap(),
        vec![
            "close_process",
            "wait_process",
            "join_handler",
            "prepare_nss",
            "launch_process",
            "open_page",
            "install_scripts",
            "add_authenticator",
        ]
    );
    fresh.close_and_join().await.unwrap();
    attempt6.remove_now().unwrap();
}

#[test]
#[serial_test::parallel]
fn browser_cleanup_failure_survives_launch_and_primary_error_conversion() {
    for path in [
        "launch",
        "isolated_controls",
        "uv_off",
        "uv_on",
        "queued",
        "cancel",
        "session",
    ] {
        let primary = browser::refused(path, "primary_failure");
        let failure = if path == "launch" {
            browser::LaunchFailure {
                primary,
                cleanup_failed: true,
            }
            .into_refusal()
        } else {
            platform::finish_cleanup::<(), ()>(
                Err(primary),
                Err(browser::refused("cleanup", "wait_failed")),
            )
            .unwrap_err()
        };
        assert_eq!((failure.field, failure.category), (path, "primary_failure"));
        assert!(
            failure.cleanup_failed,
            "{path}: teardown information was lost"
        );
        let attempt = platform::AttemptFailure::from(failure);
        assert!(attempt.cleanup_failed);
        let entry = platform::EntryFailure::from(attempt);
        assert!(entry.cleanup_failed);
        assert_eq!(entry.field, path);
        assert_eq!(entry.category, "primary_failure");
    }
    let primary = browser::refused("attempt", "primary_failure");
    let preserved = platform::finish_cleanup::<(), ()>(Err(primary), Ok(())).unwrap_err();
    assert!(!preserved.cleanup_failed);
    let cleanup = platform::finish_cleanup(
        Ok(()),
        Err::<(), _>(browser::refused("cleanup", "join_failed")),
    )
    .unwrap_err();
    assert_eq!(cleanup.category, "join_failed");
    assert!(cleanup.cleanup_failed);
    assert!(platform::EntryFailure::from(cleanup).cleanup_failed);
}

#[test]
#[serial_test::parallel]
fn browser_chromium_connection_keeps_certificate_errors_fatal() {
    assert!(
        !browser::chromium_handler_config().ignore_https_errors,
        "the Chromium CDP connection must not ignore HTTPS certificate errors"
    );
}

#[tokio::test]
#[serial_test::parallel]
async fn browser_wait_reports_the_call_site_code() {
    use std::time::Duration;

    let mut seen = std::collections::BTreeSet::new();
    for step in browser::BrowserWaitStep::ALL {
        let code = step.code();
        assert!(seen.insert(code), "wait codes must be distinct: {code}");
        assert!(!code.is_empty() && code.len() <= browser::MAX_DIAGNOSTIC_CODE_BYTES);
        assert!(code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        for value in [
            Ok(serde_json::json!("private page contents")),
            Ok(serde_json::Value::Null),
            Err(browser::refused("browser", "eval_failed")),
        ] {
            let mut value = Some(value);
            let err = browser::wait_for_browser_str(
                || std::future::ready(value.take().unwrap()),
                "ready",
                Duration::ZERO,
                code,
            )
            .await
            .unwrap_err();
            assert_eq!(err, browser::refused("browser", code));
        }
    }
    browser::wait_for_browser_str(
        || std::future::ready(Ok(serde_json::json!("ready"))),
        "ready",
        Duration::ZERO,
        "wait_already_ready",
    )
    .await
    .unwrap();
    let mut observations = [
        Err(browser::refused("browser", "eval_failed")),
        Ok(serde_json::json!("loading")),
        Ok(serde_json::json!("ready")),
    ]
    .into_iter();
    browser::wait_for_browser_str(
        || std::future::ready(observations.next().unwrap()),
        "ready",
        Duration::from_secs(5),
        "wait_eventually_ready",
    )
    .await
    .unwrap();
    assert!(observations.next().is_none());
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn browser_launch_timeout_terminates_and_reaps_started_process() {
    use std::os::unix::fs::PermissionsExt as _;
    let attempt = browser::OwnedAttemptRoot::temporary().unwrap();
    let pid_path = attempt.paths().root().join("launch.pid");
    let executable = attempt.paths().root().join("chromium-stalled");
    std::fs::write(
        &executable,
        format!(
            "#!/bin/sh\nprintf '%s' $$ > '{}'\nexec sleep 30\n",
            pid_path.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(
        &executable,
        std::fs::Permissions::from_mode(PRIVATE_DIR_MODE),
    )
    .unwrap();
    let result = browser::launch_chromium(
        &executable,
        attempt.paths().home(),
        &attempt.paths().tmp_dir(),
        None,
        std::time::Duration::from_secs(1),
    )
    .await;
    let pid: u32 = std::fs::read_to_string(pid_path).unwrap().parse().unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let survived = browser::kill_command("-0", pid).status().unwrap().success();
    if survived {
        assert!(
            browser::kill_command("-KILL", pid)
                .status()
                .unwrap()
                .success()
        );
        for _ in 0..100 {
            if !browser::kill_command("-0", pid).status().unwrap().success() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
    assert!(
        !browser::kill_command("-0", pid).status().unwrap().success(),
        "fixture process must be reaped even after a red probe"
    );
    assert!(matches!(result, Err(error) if error.category == "step_timeout"));
    assert!(!survived, "launch timeout left its started process alive");
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn browser_launch_failures_reap_children_and_validate_debug_handoff() {
    use std::os::unix::fs::PermissionsExt as _;
    let attempt = browser::OwnedAttemptRoot::browser().unwrap();
    let executable = attempt.paths().root().join("chromium-fixture");
    let rules = "MAP control.invalid 127.0.0.1";
    let args_file = attempt.paths().root().join("arguments");
    let handoff = attempt.paths().home().join("DevToolsActivePort");
    let staged = attempt.paths().root().join("staged-handoff");
    let source = format!(
        "#!/bin/sh\n[ \"$TMPDIR\" = '{}' ] || exit 31\nprintf '%s\\n' \"$@\" > '{}'\n[ ! -e '{staged}' ] || mv '{staged}' '{handoff}'\nexec sleep 30\n",
        attempt.paths().chromium_tmp_dir().display(),
        args_file.display(),
        staged = staged.display(),
        handoff = handoff.display()
    );
    std::fs::write(&executable, source).unwrap();
    std::fs::set_permissions(
        &executable,
        std::fs::Permissions::from_mode(PRIVATE_DIR_MODE),
    )
    .unwrap();
    // The fixture records TMPDIR and its arguments before it publishes the staged handoff, as
    // Chromium writes DevToolsActivePort after start-up, so this launch cannot reap it first.
    // The 100 ms launches below can reap it before its first line: macOS can delay the first
    // exec of a new script past 100 ms.
    std::fs::write(&staged, "1234\n/wrong/path").unwrap();
    let recorded = browser::launch_chromium_in_attempt(
        &executable,
        attempt.paths().home(),
        attempt.paths().home(),
        &attempt.paths().tmp_dir(),
        &attempt.paths().chromium_tmp_dir(),
        Some(rules),
        std::time::Duration::from_secs(30),
    )
    .await;
    assert!(
        matches!(recorded, Err(error) if error.category == "debug_port_invalid" && !error.cleanup_failed)
    );
    for (contents, expected) in [
        ("not-a-port\n/devtools/browser/id", "debug_port_invalid"),
        ("0\n/devtools/browser/id", "debug_port_invalid"),
        ("1234\n/wrong/path", "debug_port_invalid"),
        ("1234\n", "step_timeout"),
    ] {
        std::fs::write(&handoff, contents).unwrap();
        let result = browser::launch_chromium(
            &executable,
            attempt.paths().home(),
            &attempt.paths().chromium_tmp_dir(),
            Some(rules),
            std::time::Duration::from_millis(100),
        )
        .await;
        assert!(
            matches!(result, Err(error) if error.category == expected && !error.cleanup_failed),
            "{contents}"
        );
    }
    let args = std::fs::read_to_string(args_file).unwrap();
    assert!(
        args.lines()
            .any(|arg| arg == format!("--host-resolver-rules={rules}"))
    );
    assert!(
        args.lines()
            .any(|arg| arg == format!("--user-data-dir={}", attempt.paths().home().display()))
    );
    assert!(args.lines().any(|arg| arg == "--remote-debugging-port=0"));
    assert!(
        std::fs::read_dir(attempt.paths().chromium_tmp_dir())
            .unwrap()
            .next()
            .is_none(),
        "launcher scripts must remain in runtime/tmp"
    );
    std::fs::remove_file(handoff).unwrap();
    std::fs::write(&executable, "#!/bin/sh\nexit 0\n").unwrap();
    let exited = browser::launch_chromium(
        &executable,
        attempt.paths().home(),
        &attempt.paths().tmp_dir(),
        None,
        std::time::Duration::from_secs(1),
    )
    .await;
    assert!(
        matches!(exited, Err(error) if error.category == "exited_before_ready" && !error.cleanup_failed)
    );
    let missing = browser::launch_chromium(
        &attempt.paths().root().join("missing"),
        attempt.paths().home(),
        &attempt.paths().tmp_dir(),
        None,
        std::time::Duration::from_secs(1),
    )
    .await;
    assert!(
        matches!(missing, Err(error) if error.category == "launch_failed" && !error.cleanup_failed)
    );
}

#[test]
#[serial_test::parallel]
fn browser_cleanup_failure_retains_sibling_directories_and_root() {
    // A post-mkdir metadata fault must preserve the primary refusal and expose
    // cleanup failure. If the short directory has disappeared, cleanup can succeed.
    #[cfg(unix)]
    for remove_before_capture in [false, true] {
        let attempt = browser::OwnedAttemptRoot::temporary().unwrap();
        let paths = attempt.paths().clone();
        let mut captured = None;
        let result = attempt.with_chromium_tmp(|directory| {
            assert!(directory.is_dir(), "inject only after exclusive creation");
            captured = Some(directory.to_path_buf());
            if remove_before_capture {
                std::fs::remove_dir(directory).unwrap();
            }
            Err(std::io::Error::other("injected metadata fault"))
        });
        let short = captured.expect("metadata capture must run");
        let retained = (short.exists(), paths.root().exists());
        // Remove retained test state before checking the result, including under probes.
        if short.exists() {
            std::fs::remove_dir_all(&short).unwrap();
        }
        if paths.root().exists() {
            std::fs::remove_dir_all(paths.root()).unwrap();
        }
        let error = result
            .err()
            .expect("metadata fault must refuse the attempt");
        let mut expected = browser::refused("chromium_tmp", "unavailable");
        expected.cleanup_failed = !remove_before_capture;
        assert_eq!(
            error, expected,
            "caller must see primary and cleanup status"
        );
        assert_eq!(paths.cleanup_failed(), !remove_before_capture);
        assert_eq!(retained, (!remove_before_capture, !remove_before_capture));
    }

    let attempt = browser::OwnedAttemptRoot::browser().unwrap();
    let chromium_tmp = attempt.paths().chromium_tmp_dir();
    let paths = attempt.paths().clone();
    let first = paths.create_private_dir("first-").unwrap();
    let second = paths.create_private_dir("second-").unwrap();
    let first_path = first.path().to_path_buf();
    let second_path = second.path().to_path_buf();
    std::fs::remove_dir(&first_path).unwrap();
    std::fs::write(&first_path, b"refuse recursive directory removal").unwrap();
    let error = first.remove_now().unwrap_err();
    assert_eq!(
        (error.field, error.category),
        ("attempt_dir", "remove_failed")
    );
    assert!(error.cleanup_failed && paths.cleanup_failed());
    assert!(paths.cleanup_runtime().unwrap_err().cleanup_failed);
    drop(second);
    assert!(second_path.exists(), "sibling Drop deleted retained state");
    drop(attempt);
    assert!(paths.root().exists(), "root Drop deleted retained state");
    assert!(first_path.exists());
    assert!(
        chromium_tmp.exists(),
        "Chromium state must survive cleanup failure"
    );
    #[cfg(unix)]
    std::fs::remove_dir_all(chromium_tmp).unwrap();
    std::fs::remove_dir_all(paths.root()).unwrap();

    #[cfg(unix)]
    for failure in [
        "termination",
        "chromium-removal",
        "root-removal",
        "flag",
        "absent",
        "symlink",
        "replacement",
        "permissions",
        "drop",
    ] {
        let mut attempt = browser::OwnedAttemptRoot::browser().unwrap();
        let paths = attempt.paths().clone();
        let short = paths.chromium_tmp_dir();
        match failure {
            "termination" => {
                attempt.retain_on_failed_termination();
                drop(attempt);
                assert!(short.exists() && paths.root().exists());
            }
            "chromium-removal" => {
                std::fs::remove_dir(&short).unwrap();
                std::fs::write(&short, b"block directory removal").unwrap();
                let result = attempt.remove_now();
                let root_remains = paths.root().exists();
                std::fs::remove_file(&short).unwrap();
                let error = result.unwrap_err();
                assert_eq!(error.category, "chromium_tmp_remove_failed");
                assert!(error.cleanup_failed && root_remains);
                assert!(paths.cleanup_failed());
            }
            "absent" => {
                std::fs::remove_dir(&short).unwrap();
                attempt.remove_now().unwrap();
                assert!(!paths.cleanup_failed());
                assert!(!paths.root().exists());
            }
            "permissions" => {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&short, std::fs::Permissions::from_mode(0o755)).unwrap();
                let result = attempt.remove_now();
                let retained = short.exists() && paths.root().exists();
                std::fs::set_permissions(&short, std::fs::Permissions::from_mode(PRIVATE_DIR_MODE))
                    .unwrap();
                assert_eq!(result.unwrap_err().category, "chromium_tmp_remove_failed");
                assert!(retained && paths.cleanup_failed());
            }
            "symlink" | "replacement" | "drop" => {
                use std::os::unix::fs::PermissionsExt as _;
                let saved = paths.root().join("original-short");
                std::fs::rename(&short, &saved).unwrap();
                if failure == "symlink" {
                    std::os::unix::fs::symlink(&saved, &short).unwrap();
                } else {
                    std::fs::create_dir(&short).unwrap();
                    std::fs::set_permissions(
                        &short,
                        std::fs::Permissions::from_mode(PRIVATE_DIR_MODE),
                    )
                    .unwrap();
                }
                let result = if failure == "drop" {
                    drop(attempt);
                    None
                } else {
                    Some(attempt.remove_now())
                };
                let retained =
                    short.symlink_metadata().is_ok() && saved.is_dir() && paths.root().exists();
                if failure == "symlink" && short.symlink_metadata().is_ok() {
                    std::fs::remove_file(&short).unwrap();
                } else if short.exists() {
                    std::fs::remove_dir(&short).unwrap();
                }
                if let Some(result) = result {
                    assert_eq!(result.unwrap_err().category, "chromium_tmp_remove_failed");
                }
                assert!(
                    retained,
                    "cleanup must retain a replaced directory and the attempt"
                );
                assert!(
                    paths.cleanup_failed(),
                    "cleanup failure must reach shared state"
                );
            }
            "root-removal" => {
                std::fs::remove_dir_all(paths.root()).unwrap();
                std::fs::write(paths.root(), b"block root removal").unwrap();
                let error = attempt.remove_now().unwrap_err();
                assert_eq!(error.category, "attempt_root_remove_failed");
                assert!(error.cleanup_failed && paths.cleanup_failed());
                std::fs::remove_file(paths.root()).unwrap();
            }
            _ => {
                paths.record_cleanup_failure();
                assert_eq!(
                    attempt.remove_now().unwrap_err().category,
                    "termination_unconfirmed"
                );
                assert!(short.exists() && paths.root().exists());
            }
        }
        if short.exists() {
            std::fs::remove_dir_all(short).unwrap();
        }
        if paths.root().exists() {
            std::fs::remove_dir_all(paths.root()).unwrap();
        }
    }
}

#[test]
#[serial_test::serial]
fn browser_isolated_control_preserves_worker_native_keyring_and_storage_path() {
    let attempt = browser::OwnedAttemptRoot::temporary().unwrap();
    let _home_guard =
        stellar_agent_test_support::StellarAgentHomeGuard::new(attempt.paths().home());
    let _store_guard = DefaultStoreGuard::cleared();
    let worker_store = Arc::new(OfflineStore {
        inner: keyring_core::mock::Store::new().unwrap(),
        delete_events: Arc::new(Mutex::new(Vec::new())),
    });
    keyring_core::set_default_store(worker_store.clone());
    // Seed an unrelated preexisting entry that must survive control setup and cleanup.
    let unrelated = KeyringEntryRef::new("unrelated-worker-service", "unrelated-account");
    keyring_core::Entry::new(&unrelated.service, &unrelated.account)
        .unwrap()
        .set_password("worker-secret-must-survive")
        .unwrap();

    let store_before = keyring_core::get_default_store().unwrap();
    let backend_before = stellar_agent_network::keyring::active_keyring_backend();
    let home_before = std::env::var_os("STELLAR_AGENT_HOME").unwrap();

    let control_dir = attempt
        .paths()
        .create_private_dir("isolated-control-")
        .unwrap();
    let leaf = signed_origin_test_leaf("control.example.invalid");
    let cert_path = control_dir.path().join("control-chain.pem");
    let key_path = control_dir.path().join("control-key.pem");
    TlsFiles::write_new(&cert_path, leaf.chain_pem().as_bytes()).unwrap();
    TlsFiles::write_new(&key_path, leaf.key_pem.as_bytes()).unwrap();
    let origin_str = "https://control.example.invalid:9443";

    // Negative red-check proof: MainnetConsentFixture::with_profile would replace store & home.
    // Exercise the actual IsolatedControlProfile helper used by the live worker.
    let mut control = browser::IsolatedControlProfile::create(
        attempt.paths().home(),
        9443,
        "control.example.invalid",
        &cert_path,
        &key_path,
        origin_str,
        &leaf.pin,
    )
    .unwrap();

    // During control lifetime: process store, backend, and STELLAR_AGENT_HOME are untouched.
    let store_during = keyring_core::get_default_store().unwrap();
    assert!(
        Arc::ptr_eq(&store_before, &store_during),
        "isolated control must never replace the worker's process keyring store"
    );
    assert_eq!(
        stellar_agent_network::keyring::active_keyring_backend(),
        backend_before
    );
    assert_eq!(std::env::var_os("STELLAR_AGENT_HOME").unwrap(), home_before);

    // Control files all live under the owned attempt root.
    let profile_path = attempt
        .paths()
        .home()
        .join("profiles")
        .join(format!("{}.toml", control.name()));
    let policy_path = control.policy_path();
    let store_path = control.store_path();
    assert!(profile_path.starts_with(attempt.paths().root()));
    assert!(policy_path.starts_with(attempt.paths().root()));
    assert!(store_path.starts_with(attempt.paths().root()));

    // Enroll a distinct control credential and verify policy readback on protected Testnet.
    let control_auth = TestAuthenticator::from_seed([0x99; 32], vec![0x88; 16]);
    let control_cred = MainnetApprovalCredential::from_raw(
        control_auth.credential_id(),
        &control_auth.public_key_sec1(),
    )
    .unwrap();
    control
        .sign_with_credential(&control_cred, origin_str, &leaf.pin)
        .unwrap();
    let verified = control.current_policy().unwrap();
    assert_eq!(control.profile().chain_id, Caip2::Testnet);
    assert!(verified.mainnet().is_some_and(|m| {
        m.approval_credentials
            .iter()
            .any(|c| c.credential_id_b64url() == control_cred.credential_id_b64url())
    }));

    // Cleanup removes control keyring entries and files without disturbing worker state.
    let owner_ref = control.profile().policy_owner_key_id.clone();
    control.cleanup().unwrap();
    assert!(!profile_path.exists());
    assert!(!policy_path.exists());
    assert!(matches!(
        keyring_core::Entry::new(&owner_ref.service, &owner_ref.account)
            .unwrap()
            .get_password(),
        Err(keyring_core::Error::NoEntry)
    ));

    // After control cleanup: worker store, backend, STELLAR_AGENT_HOME, and unrelated entry intact.
    let store_after = keyring_core::get_default_store().unwrap();
    assert!(
        Arc::ptr_eq(&store_before, &store_after),
        "worker keyring store must remain identical after isolated control cleanup"
    );
    assert_eq!(
        stellar_agent_network::keyring::active_keyring_backend(),
        backend_before
    );
    assert_eq!(std::env::var_os("STELLAR_AGENT_HOME").unwrap(), home_before);
    assert_eq!(
        keyring_core::Entry::new(&unrelated.service, &unrelated.account)
            .unwrap()
            .get_password()
            .unwrap(),
        "worker-secret-must-survive"
    );
    control_dir.remove_now().unwrap();
    attempt.remove_now().unwrap();
}

fn extract_json_island(html: &str, id: &str) -> serde_json::Value {
    let open = format!(r#"id="{id}""#);
    let tag = html
        .find(&open)
        .unwrap_or_else(|| panic!("missing JSON data island `{id}`"));
    let start = tag
        + html[tag..]
            .find('>')
            .unwrap_or_else(|| panic!("unterminated script tag for `{id}`"))
        + 1;
    let body = html[start..]
        .split_once("</script>")
        .map(|(content, _)| content)
        .unwrap_or_else(|| panic!("unterminated JSON data island `{id}`"));
    serde_json::from_str(body).unwrap()
}

fn strip_html_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

#[tokio::test]
#[serial_test::serial]
async fn browser_oneshot_uv_off_cancel_closes_ceremony_and_requires_fresh_ceremony() {
    use stellar_agent_approval_ui::{
        PageIdentity,
        presence::{MainnetPresenceConfig, MainnetPresenceHandle, start_mainnet_presence},
    };
    use stellar_agent_core::approval::MainnetApprovalAuthority;

    let fixture = MainnetConsentFixture::on_chain("browser-oneshot-cancel", Caip2::Testnet);
    let mut profile = fixture.profile().clone();
    profile.mcp_signer_default.account = signer_public_strkey();
    let policy = fixture.current_policy();
    put_keyring(
        &profile.audit_log_hash_chain_key_id,
        &URL_SAFE_NO_PAD.encode([0x28; 32]),
    );
    let subject = consent::build_and_seed_payment(
        fixture.name(),
        &profile,
        &policy,
        &fixture.store_path(),
        DEMO_DESTINATION,
        DEMO_AMOUNT_STROOPS,
        DEMO_TTL_MS,
        true,
    )
    .unwrap();
    let cred_id = fixture_authenticator().credential_id_b64url();
    let target = subject.target("", None, &cred_id);

    struct LoopbackOneShotHost<'a> {
        profile_name: &'a str,
        profile: &'a Profile,
        policy: &'a VerifiedPolicy,
        store_path: PathBuf,
        subject: &'a SeededSubject,
        target: &'a ConsentTarget<'a>,
        ports_seen: Mutex<Vec<u16>>,
        ceremonies_seen: Mutex<Vec<String>>,
        client: reqwest::Client,
    }

    impl<'a> LoopbackOneShotHost<'a> {
        async fn bootstrap_and_load_detail(
            &self,
            bootstrap_url: &str,
        ) -> (String, String, String, String, String, String) {
            let parsed = url::Url::parse(bootstrap_url).unwrap();
            let origin = format!(
                "{}://{}:{}",
                parsed.scheme(),
                parsed.host_str().unwrap(),
                parsed.port().unwrap()
            );
            let boot = self.client.get(bootstrap_url).send().await.unwrap();
            assert_eq!(boot.status().as_u16(), 200);
            let cookie = boot
                .headers()
                .get(reqwest::header::SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            let boot_html = boot.text().await.unwrap();
            let boot_data = extract_json_island(&boot_html, "session-bootstrap-data");
            let proof = boot_data["proof"].as_str().unwrap().to_owned();
            let next_path = boot_data["next"].as_str().unwrap().to_owned();
            let detail = self
                .client
                .get(format!("{origin}{next_path}"))
                .header(reqwest::header::COOKIE, &cookie)
                .send()
                .await
                .unwrap();
            assert_eq!(detail.status().as_u16(), 200);
            let detail_html = detail.text().await.unwrap();
            let presence_data = extract_json_island(&detail_html, "presence-data");
            let csrf = presence_data["csrf"].as_str().unwrap().to_owned();
            let digest = presence_data["consent_view_digest"]
                .as_str()
                .unwrap()
                .to_owned();
            (origin, cookie, proof, csrf, digest, detail_html)
        }
    }

    impl<'a> browser::OneShotCeremonyHost for LoopbackOneShotHost<'a> {
        type Ceremony = MainnetPresenceHandle;

        fn start_ceremony<'b>(
            &'b self,
            permit: browser::ReadinessPermit,
        ) -> Pin<Box<dyn Future<Output = Result<(Self::Ceremony, String), Refusal>> + 'b>> {
            Box::pin(async move {
                let _ = permit;
                let config = MainnetPresenceConfig {
                    entry: self.subject.entry.clone(),
                    intent: self.subject.intent.clone(),
                    context: ApprovalContext::from_profile(self.profile_name, self.profile),
                    authority: MainnetApprovalAuthority::for_profile(self.profile_name).unwrap(),
                    store_path: self.store_path.clone(),
                    page_identity: PageIdentity::neutral(),
                };
                let handle = start_mainnet_presence(config).await.unwrap();
                let url = handle.bootstrap_url().to_owned();
                let port = url::Url::parse(&url).unwrap().port().unwrap();
                self.ports_seen.lock().unwrap().push(port);
                self.ceremonies_seen
                    .lock()
                    .unwrap()
                    .push(url::Url::parse(&url).unwrap().path().to_owned());
                Ok((handle, url))
            })
        }

        fn inspect_and_cancel_uv_off<'b>(
            &'b self,
            mut ceremony: Self::Ceremony,
        ) -> Pin<Box<dyn Future<Output = Result<browser::OneShotUvOffOutcome, Refusal>> + 'b>>
        {
            Box::pin(async move {
                let bootstrap_url = ceremony.bootstrap_url().to_owned();
                let (origin, cookie, proof, csrf, digest, detail_html) =
                    self.bootstrap_and_load_detail(&bootstrap_url).await;
                let body_text = strip_html_tags(&detail_html);
                let subject_and_amount_matched = consent::rendered_page_matches_pending(
                    &body_text,
                    &self.store_path,
                    self.target,
                )?;
                let nonce = self.target.approval_nonce;
                // Request a challenge just like the browser click does, then post UV-off cancel.
                let chal_resp = self
                    .client
                    .post(format!("{origin}/approval/{nonce}/challenge"))
                    .header(reqwest::header::ORIGIN, &origin)
                    .header(reqwest::header::COOKIE, &cookie)
                    .header("x-session-proof", &proof)
                    .header("x-stellar-approval-csrf", &csrf)
                    .json(&json!({ "consent_view_digest": digest }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(chal_resp.status().as_u16(), 200);
                let cancel_resp = self
                    .client
                    .post(format!("{origin}/approval/{nonce}/cancel"))
                    .header(reqwest::header::ORIGIN, &origin)
                    .header(reqwest::header::COOKIE, &cookie)
                    .header("x-session-proof", &proof)
                    .header("x-stellar-approval-csrf", &csrf)
                    .json(&json!({ "reason": "authenticator_canceled" }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(cancel_resp.status().as_u16(), 200);
                let completion = ceremony
                    .await_presence(std::time::Instant::now() + std::time::Duration::from_secs(5))
                    .await;
                let err = completion.unwrap_err();
                let error_code = Some(err.code().to_owned());

                // Prove the cancelled ceremony CANNOT later yield consent even with a valid UV-on assertion.
                let retry_chal = self
                    .client
                    .post(format!("{origin}/approval/{nonce}/challenge"))
                    .header(reqwest::header::ORIGIN, &origin)
                    .header(reqwest::header::COOKIE, &cookie)
                    .header("x-session-proof", &proof)
                    .header("x-stellar-approval-csrf", &csrf)
                    .json(&json!({ "consent_view_digest": digest }))
                    .send()
                    .await
                    .unwrap();
                let closed_cannot_yield_consent = if retry_chal.status().as_u16() == 200 {
                    let retry_body: serde_json::Value = retry_chal.json().await.unwrap();
                    let req_id = retry_body["request_id"].as_str().unwrap();
                    let chal_bytes: [u8; 32] = URL_SAFE_NO_PAD
                        .decode(retry_body["challenge"].as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap();
                    let raw = fixture_authenticator().assert(
                        chal_bytes,
                        &origin,
                        MAINNET_APPROVAL_RP_ID,
                        0x05,
                        1,
                    );
                    let assert_resp = self
                        .client
                        .post(format!("{origin}/approval/{nonce}/assertion"))
                        .header(reqwest::header::ORIGIN, &origin)
                        .header(reqwest::header::COOKIE, &cookie)
                        .header("x-session-proof", &proof)
                        .header("x-stellar-approval-csrf", &csrf)
                        .json(&json!({
                            "request_id": req_id,
                            "credential_id_b64url": URL_SAFE_NO_PAD.encode(&raw.credential_id),
                            "authenticator_data_b64url": URL_SAFE_NO_PAD.encode(&raw.authenticator_data),
                            "client_data_json_b64url": URL_SAFE_NO_PAD.encode(&raw.client_data_json),
                            "signature_der_b64url": URL_SAFE_NO_PAD.encode(&raw.signature_der),
                        }))
                        .send()
                        .await
                        .unwrap();
                    let assert_status = assert_resp.status().as_u16();
                    let assert_body: serde_json::Value = assert_resp.json().await.unwrap();
                    assert_status != 200 && assert_body["status"] != "approved"
                } else {
                    true
                };
                // A second await on the cancelled ceremony also refuses.
                assert!(
                    ceremony
                        .await_presence(
                            std::time::Instant::now() + std::time::Duration::from_secs(1)
                        )
                        .await
                        .is_err()
                );
                ceremony.shutdown().await.unwrap();
                Ok(browser::OneShotUvOffOutcome {
                    idle_calls_zero: true,
                    subject_and_amount_matched,
                    exit_success: false,
                    ok: false,
                    attested: false,
                    error_code,
                    closed_cannot_yield_consent,
                })
            })
        }

        fn inspect_and_approve_uv_on<'b>(
            &'b self,
            mut ceremony: Self::Ceremony,
            handoff_origin: &'b str,
        ) -> Pin<Box<dyn Future<Output = Result<browser::OneShotUvOnOutcome, Refusal>> + 'b>>
        {
            Box::pin(async move {
                let bootstrap_url = ceremony.bootstrap_url().to_owned();
                let (origin, cookie, proof, csrf, digest, detail_html) =
                    self.bootstrap_and_load_detail(&bootstrap_url).await;
                assert_eq!(origin, handoff_origin);
                let body_text = strip_html_tags(&detail_html);
                let subject_and_amount_matched = consent::rendered_page_matches_pending(
                    &body_text,
                    &self.store_path,
                    self.target,
                )?;
                let nonce = self.target.approval_nonce;
                let chal_resp = self
                    .client
                    .post(format!("{origin}/approval/{nonce}/challenge"))
                    .header(reqwest::header::ORIGIN, &origin)
                    .header(reqwest::header::COOKIE, &cookie)
                    .header("x-session-proof", &proof)
                    .header("x-stellar-approval-csrf", &csrf)
                    .json(&json!({ "consent_view_digest": digest }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(chal_resp.status().as_u16(), 200);
                let chal_body: serde_json::Value = chal_resp.json().await.unwrap();
                let req_id = chal_body["request_id"].as_str().unwrap();
                let chal_bytes: [u8; 32] = URL_SAFE_NO_PAD
                    .decode(chal_body["challenge"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                let raw = fixture_authenticator().assert(
                    chal_bytes,
                    &origin,
                    MAINNET_APPROVAL_RP_ID,
                    0x05,
                    2,
                );
                let assert_resp = self
                    .client
                    .post(format!("{origin}/approval/{nonce}/assertion"))
                    .header(reqwest::header::ORIGIN, &origin)
                    .header(reqwest::header::COOKIE, &cookie)
                    .header("x-session-proof", &proof)
                    .header("x-stellar-approval-csrf", &csrf)
                    .json(&json!({
                        "request_id": req_id,
                        "credential_id_b64url": URL_SAFE_NO_PAD.encode(&raw.credential_id),
                        "authenticator_data_b64url": URL_SAFE_NO_PAD.encode(&raw.authenticator_data),
                        "client_data_json_b64url": URL_SAFE_NO_PAD.encode(&raw.client_data_json),
                        "signature_der_b64url": URL_SAFE_NO_PAD.encode(&raw.signature_der),
                    }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(assert_resp.status().as_u16(), 200);
                let presence = ceremony
                    .await_presence(std::time::Instant::now() + std::time::Duration::from_secs(5))
                    .await
                    .unwrap();
                ceremony.shutdown().await.unwrap();

                // Persist the real VerifiedMainnetPresence through the durable consent pipeline.
                let mut pending = PendingApprovalStore::open(self.store_path.clone()).unwrap();
                let entry = pending.get(nonce).unwrap().clone();
                let binding = stellar_agent_core::approval::AttestationBinding::new(
                    self.profile_name,
                    Caip2::Testnet.caip2_str(),
                );
                let mut writer =
                    approval_fixture::seed_writer(self.profile, self.profile_name).unwrap();
                attest_and_persist_with_row(
                    &mut pending,
                    &entry,
                    &ATTESTATION_KEY,
                    &binding,
                    Surface::Cli,
                    ConsentAudit::Writer(&mut writer),
                    ConsentAuthorization::Mainnet {
                        presence,
                        policy: self.policy,
                    },
                    |_, _| unreachable!(),
                )
                .unwrap();
                drop(writer);
                let window = PersistedWindowStore::for_profile(self.profile_name);
                let authority = MainnetApprovalAuthority::for_profile(self.profile_name).unwrap();
                let admission = authority.admit().unwrap();
                let completion = publication_completion_admitted(
                    &pending,
                    &window,
                    self.profile,
                    self.profile_name,
                    nonce,
                    self.policy,
                    &admission,
                )
                .unwrap();
                drop(pending);
                drop(admission);
                commit_consent(&window, self.profile, &completion).unwrap();

                Ok(browser::OneShotUvOnOutcome {
                    idle_calls_zero: true,
                    subject_and_amount_matched,
                    uv_required_get_invoked: true,
                    origin_observed: origin,
                    rp_id_observed: MAINNET_APPROVAL_RP_ID.into(),
                    exit_success: true,
                    ok: true,
                    attested: true,
                })
            })
        }
    }

    let host = LoopbackOneShotHost {
        profile_name: fixture.name(),
        profile: &profile,
        policy: &policy,
        store_path: fixture.store_path(),
        subject: &subject,
        target: &target,
        ports_seen: Mutex::new(Vec::new()),
        ceremonies_seen: Mutex::new(Vec::new()),
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
    };
    let timeline = Arc::new(Mutex::new(Vec::new()));
    let readiness = OfflineReadiness::new(timeline.clone());
    let env = FullEnv::new();
    let home = StateSandbox::temporary().unwrap();
    let context = ChildContext {
        binary: &binary(),
        home: home.path(),
        session: "unix:path=/offline/oneshot",
    };

    let (_, initial_permit) =
        browser::acquire_readiness_permit(&readiness, &context, fixture.name(), &env)
            .await
            .unwrap();
    let observed = browser::execute_oneshot_uv_off_then_fresh_ceremony(
        &host,
        initial_permit,
        None,
        &profile,
        fixture.name(),
        &fixture.store_path(),
        target.approval_nonce,
        &context,
        &readiness,
        &env,
    )
    .await
    .unwrap();

    let ports = host.ports_seen.lock().unwrap().clone();
    assert_eq!(
        ports.len(),
        2,
        "must start two distinct one-shot ceremonies"
    );
    let ceremonies = host.ceremonies_seen.lock().unwrap().clone();
    assert_eq!(ceremonies.len(), 2);
    assert!(ceremonies.iter().all(
        |identity| identity.starts_with("/bootstrap/") && identity.len() > "/bootstrap/".len()
    ));
    assert_ne!(
        ceremonies[0], ceremonies[1],
        "fresh consent requires a new bootstrap identity even when a port is reused"
    );
    assert_eq!(
        readiness.calls.get(),
        2,
        "fresh ceremony after UV-off cancellation must run its own readiness check"
    );
    let expected_fresh_origin = format!("http://localhost:{}", ports[1]);
    assert_eq!(observed.handoff_origin, expected_fresh_origin);
    observed.validate(None, MAINNET_APPROVAL_RP_ID).unwrap();
    let bound_target = ConsentTarget {
        expected_origin: &observed.handoff_origin,
        ..target
    };
    let verified = consent::verify_delivered_consent(
        &profile,
        fixture.name(),
        &fixture.store_path(),
        &policy,
        &bound_target,
    )
    .unwrap();
    assert_eq!(verified.origin, expected_fresh_origin);

    // Negative check: execute_oneshot_uv_off_then_fresh_ceremony refuses any cancelled ceremony
    // that exits cleanly, omits approval.presence_canceled, or can still yield consent.
    struct BadCancelHost {
        case: usize,
        starts: Cell<usize>,
    }
    impl browser::OneShotCeremonyHost for BadCancelHost {
        type Ceremony = ();
        fn start_ceremony<'b>(
            &'b self,
            permit: browser::ReadinessPermit,
        ) -> Pin<Box<dyn Future<Output = Result<(Self::Ceremony, String), Refusal>> + 'b>> {
            Box::pin(async move {
                let _ = permit;
                self.starts.set(self.starts.get() + 1);
                Ok(((), "http://localhost:54321/bootstrap/tok".into()))
            })
        }
        fn inspect_and_cancel_uv_off<'b>(
            &'b self,
            _: Self::Ceremony,
        ) -> Pin<Box<dyn Future<Output = Result<browser::OneShotUvOffOutcome, Refusal>> + 'b>>
        {
            Box::pin(async move {
                Ok(browser::OneShotUvOffOutcome {
                    idle_calls_zero: true,
                    subject_and_amount_matched: true,
                    exit_success: self.case == 0,
                    ok: self.case == 1,
                    attested: false,
                    error_code: if self.case == 2 {
                        Some("approval.presence_invalid".into())
                    } else {
                        Some("approval.presence_canceled".into())
                    },
                    closed_cannot_yield_consent: self.case != 3,
                })
            })
        }
        fn inspect_and_approve_uv_on<'b>(
            &'b self,
            _: Self::Ceremony,
            _: &'b str,
        ) -> Pin<Box<dyn Future<Output = Result<browser::OneShotUvOnOutcome, Refusal>> + 'b>>
        {
            Box::pin(async move { unreachable!("phase 2 must not run after invalid cancellation") })
        }
    }
    for case in 0..4 {
        let bad_host = BadCancelHost {
            case,
            starts: Cell::new(0),
        };
        let (_, permit) =
            browser::acquire_readiness_permit(&readiness, &context, fixture.name(), &env)
                .await
                .unwrap();
        let err = browser::execute_oneshot_uv_off_then_fresh_ceremony(
            &bad_host,
            permit,
            None,
            &profile,
            fixture.name(),
            &fixture.store_path(),
            target.approval_nonce,
            &context,
            &readiness,
            &env,
        )
        .await
        .refusal();
        assert_eq!(
            err,
            browser::refused("oneshot_cancel", "ceremony_not_terminated_cleanly"),
            "case {case}"
        );
        assert_eq!(bad_host.starts.get(), 1);
    }
}

#[tokio::test]
#[serial_test::serial]
async fn browser_consent_origin_binds_to_handoff_not_enrollment_port() {
    // 1. resolve_consent_handoff_origin validates local and signed handoffs strictly.
    assert_eq!(
        browser::resolve_consent_handoff_origin("http://localhost:54321/bootstrap/abc", None)
            .unwrap(),
        "http://localhost:54321"
    );
    assert_eq!(
        browser::resolve_consent_handoff_origin(
            "https://approve.example.invalid:8443/approvals/n1",
            Some("https://approve.example.invalid:8443"),
        )
        .unwrap(),
        "https://approve.example.invalid:8443"
    );
    for (url, expected_signed, category) in [
        ("not-a-url", None, "handoff_invalid"),
        (
            "http://localhost/bootstrap/abc",
            None,
            "handoff_port_missing",
        ),
        (
            "https://localhost:54321/bootstrap/abc",
            None,
            "local_handoff_origin_invalid",
        ),
        (
            "http://127.0.0.1:54321/bootstrap/abc",
            None,
            "local_handoff_origin_invalid",
        ),
        (
            "https://approve.example.invalid:9443/approvals/n1",
            Some("https://approve.example.invalid:8443"),
            "signed_handoff_origin_mismatch",
        ),
        (
            "http://approve.example.invalid:8443/approvals/n1",
            Some("https://approve.example.invalid:8443"),
            "signed_handoff_origin_mismatch",
        ),
    ] {
        assert_eq!(
            browser::resolve_consent_handoff_origin(url, expected_signed).refusal(),
            browser::refused("consent", category),
            "{url}"
        );
    }

    // 2. PageConsentObservation refuses mismatch between handoff_origin and origin_observed.
    let valid_local = PageConsentObservation {
        idle_calls_zero: true,
        subject_and_amount_matched: true,
        uv_required_get_invoked: true,
        uv_off_refused_without_consent: true,
        handoff_origin: "http://localhost:54321".into(),
        origin_observed: "http://localhost:54321".into(),
        rp_id_observed: MAINNET_APPROVAL_RP_ID.into(),
    };
    valid_local.validate(None, MAINNET_APPROVAL_RP_ID).unwrap();
    let mut wrong_origin = valid_local.clone();
    wrong_origin.origin_observed = "http://localhost:4100".into();
    assert_eq!(
        wrong_origin
            .validate(None, MAINNET_APPROVAL_RP_ID)
            .refusal(),
        browser::refused("page_consent", "observation_invalid")
    );

    // 3. Local inbox and local one-shot bind verification to each consent child's own handoff port,
    //    never to the enrollment port (4100) or to each other.
    let fixture = MainnetConsentFixture::on_chain("browser-origin-bind", Caip2::Testnet);
    let mut profile = fixture.profile().clone();
    profile.mcp_signer_default.account = signer_public_strkey();
    let policy = fixture.current_policy();
    put_keyring(
        &profile.audit_log_hash_chain_key_id,
        &URL_SAFE_NO_PAD.encode([0x29; 32]),
    );
    let timeline = Arc::new(Mutex::new(Vec::new()));
    let readiness = OfflineReadiness::new(timeline.clone());
    let mut driver = OfflineDriver::new(timeline.clone());
    driver.local_auth = fixture_authenticator();
    let enrolled = driver.enroll_local_control(fixture.name()).await.unwrap();
    assert_eq!(enrolled.origin, "http://localhost:4100");

    let home = StateSandbox::temporary().unwrap();
    let context = ChildContext {
        binary: &binary(),
        home: home.path(),
        session: "unix:path=/offline/browser-session",
    };
    let store = Arc::new(OfflineStore {
        inner: keyring_core::mock::Store::new().unwrap(),
        delete_events: Arc::new(Mutex::new(Vec::new())),
    });
    let adapter = OfflineWorkerAdapter {
        fail_identities: false,
        approval_pin: [0; 32],
        store,
        transport: "http://127.0.0.1:9".into(),
        profiles: RefCell::new(Vec::new()),
        cancelled: Cell::new(false),
    };
    let env = FullEnv::new();
    let cred_id = fixture_authenticator().credential_id_b64url();

    let inbox_subject = consent::build_and_seed_payment(
        fixture.name(),
        &profile,
        &policy,
        &fixture.store_path(),
        DEMO_DESTINATION,
        DEMO_AMOUNT_STROOPS,
        DEMO_TTL_MS,
        true,
    )
    .unwrap();
    let inbox_target = inbox_subject.target("", None, &cred_id);
    let (_, inbox_obs, inbox_verified) = browser::deliver_consent_for_caller_nonce(
        &ConsentSurface::LocalInbox,
        fixture.name(),
        &profile,
        &fixture.store_path(),
        &inbox_target,
        None,
        MAINNET_APPROVAL_RP_ID,
        &env,
        &context,
        &adapter,
        &readiness,
        &driver,
    )
    .await
    .unwrap();
    assert_ne!(inbox_obs.handoff_origin, enrolled.origin);
    assert_eq!(inbox_verified.origin, inbox_obs.handoff_origin);

    let oneshot_subject = consent::build_and_seed_payment(
        fixture.name(),
        &profile,
        &policy,
        &fixture.store_path(),
        DEMO_DESTINATION,
        DEMO_AMOUNT_STROOPS,
        DEMO_TTL_MS,
        true,
    )
    .unwrap();
    let oneshot_target = oneshot_subject.target("", None, &cred_id);
    let (_, oneshot_obs, oneshot_verified) = browser::deliver_consent_for_caller_nonce(
        &ConsentSurface::LocalOneShot {
            nonce: oneshot_subject.entry.approval_nonce.clone(),
        },
        fixture.name(),
        &profile,
        &fixture.store_path(),
        &oneshot_target,
        None,
        MAINNET_APPROVAL_RP_ID,
        &env,
        &context,
        &adapter,
        &readiness,
        &driver,
    )
    .await
    .unwrap();
    assert_ne!(oneshot_obs.handoff_origin, enrolled.origin);
    assert_ne!(oneshot_obs.handoff_origin, inbox_obs.handoff_origin);
    assert_eq!(oneshot_verified.origin, oneshot_obs.handoff_origin);
}

#[tokio::test]
#[serial_test::serial]
async fn browser_registration_rejection_authenticates_and_asserts_exact_error() {
    use stellar_agent_approval_remote::enroll_listener::{
        SignedEnrollmentConfig, start_signed_enrollment,
    };
    use stellar_agent_approval_ui::operator_enroll::{
        OperatorEnrollAwaitError,
        test_support::{EnrollmentClient, SoftwareRegistrar, signed_origin_request},
    };

    let attempt = browser::OwnedAttemptRoot::temporary().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(attempt.paths().home());
    let tls = generated_tls();
    let leaf = tls.leaf();
    let cert_path = attempt.paths().runtime().join("enroll-chain.pem");
    let key_path = attempt.paths().runtime().join("enroll-key.pem");
    TlsFiles::write_new(&cert_path, leaf.chain_pem().as_bytes()).unwrap();
    TlsFiles::write_new(&key_path, leaf.key_pem.as_bytes()).unwrap();

    let origin = Route::validate(&browser_manifest(), leaf.pin)
        .unwrap()
        .origin;
    let mut profile = Profile::builder_testnet_named(
        "enroll-reject-test",
        "stellar-agent-signer-enroll-reject-test",
        "default",
        "stellar-agent-nonce-enroll-reject-test",
        "default",
    )
    .protections(stellar_agent_core::profile::protections::ProtectionSetting::MainnetEquivalent)
    .build();
    profile.remote_approval = Some(
        serde_json::from_value(json!({
            "enabled": true,
            "bind": "127.0.0.1:0",
            "rp_id": "approve.example.invalid",
            "cert_path": cert_path,
            "key_path": key_path,
        }))
        .unwrap(),
    );

    // 1. Expired bootstrap code returns exact HTTP 410 {"error":"code_expired"}.
    let expired_code = Arc::new(Mutex::new(None::<String>));
    let expired_sink = Arc::clone(&expired_code);
    let mut expired_handle = start_signed_enrollment(
        SignedEnrollmentConfig::new(
            "enroll-reject-test",
            profile.clone(),
            origin.clone(),
            leaf.pin,
            std::time::Duration::from_millis(80),
        ),
        move |code| {
            *expired_sink.lock().unwrap() = Some(code.to_owned());
        },
    )
    .await
    .unwrap();
    let exp_code = expired_code.lock().unwrap().take().unwrap();
    let exp_addr = expired_handle.local_addr();
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let exp_reply = signed_origin_request(
        exp_addr,
        origin.as_str(),
        &leaf.cert_pem,
        "POST",
        "/enroll/code",
        &[
            ("origin", origin.as_str()),
            ("content-type", "application/json"),
        ],
        Some(&json!({ "code": exp_code }).to_string()),
    )
    .await
    .unwrap();
    assert!(
        browser::check_expired_bootstrap_reply(exp_reply.status, &exp_reply.json()),
        "expired bootstrap must return exact 410 code_expired, got {} {}",
        exp_reply.status,
        exp_reply.body
    );
    assert!(matches!(
        expired_handle
            .await_completion_until(std::time::Instant::now() + std::time::Duration::from_secs(2))
            .await,
        Err(OperatorEnrollAwaitError::Timeout)
    ));
    expired_handle.shutdown().await.unwrap();

    // 2. Live enrollment session: check exact sessionStorage key, reused code (403 code_invalid),
    //    wrong session proof rejected by check_registration_rejection_reply, and all 4 valid-schema
    //    registration mutations rejected with exact 400 {"error":"registration_invalid"}.
    let captured = Arc::new(Mutex::new(None::<String>));
    let sink = Arc::clone(&captured);
    let handle = start_signed_enrollment(
        SignedEnrollmentConfig::new(
            "enroll-reject-test",
            profile.clone(),
            origin.clone(),
            leaf.pin,
            std::time::Duration::from_secs(60),
        ),
        move |code| {
            *sink.lock().unwrap() = Some(code.to_owned());
        },
    )
    .await
    .unwrap();
    let code = captured.lock().unwrap().take().unwrap();
    let addr = handle.local_addr();

    // Exchange code directly first to confirm the server's real session-bootstrap storageKey matches
    // browser::ENROLL_SESSION_PROOF_KEY.
    let exchange = signed_origin_request(
        addr,
        origin.as_str(),
        &leaf.cert_pem,
        "POST",
        "/enroll/code",
        &[
            ("origin", origin.as_str()),
            ("content-type", "application/json"),
        ],
        Some(&json!({ "code": code }).to_string()),
    )
    .await
    .unwrap();
    assert_eq!(exchange.status, 200);
    let boot_island = extract_json_island(&exchange.body, "session-bootstrap-data");
    assert_eq!(
        boot_island["storageKey"].as_str(),
        Some(browser::ENROLL_SESSION_PROOF_KEY),
        "ENROLL_SESSION_PROOF_KEY must match the real enrollment bootstrap storageKey"
    );
    let cookie = exchange
        .set_cookie
        .as_deref()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let proof = boot_island["proof"].as_str().unwrap().to_owned();

    // Reusing the already-consumed bootstrap code yields exact 403 {"error":"code_invalid"}.
    let reuse = signed_origin_request(
        addr,
        origin.as_str(),
        &leaf.cert_pem,
        "POST",
        "/enroll/code",
        &[
            ("origin", origin.as_str()),
            ("content-type", "application/json"),
        ],
        Some(&json!({ "code": code }).to_string()),
    )
    .await
    .unwrap();
    assert!(
        browser::check_reused_bootstrap_reply(reuse.status, &reuse.json()),
        "reused bootstrap must return exact 403 code_invalid, got {} {}",
        reuse.status,
        reuse.body
    );

    // Fetch /enroll to get CSRF, then fetch /enroll/challenge with valid session proof.
    let page = signed_origin_request(
        addr,
        origin.as_str(),
        &leaf.cert_pem,
        "GET",
        "/enroll",
        &[("cookie", cookie.as_str())],
        None,
    )
    .await
    .unwrap();
    assert_eq!(page.status, 200);
    let enroll_island = extract_json_island(&page.body, "enroll-data");
    let csrf = enroll_island["csrfToken"].as_str().unwrap().to_owned();
    let chal = signed_origin_request(
        addr,
        origin.as_str(),
        &leaf.cert_pem,
        "POST",
        "/enroll/challenge",
        &[
            ("cookie", cookie.as_str()),
            ("origin", origin.as_str()),
            ("x-stellar-approval-csrf", csrf.as_str()),
            ("x-session-proof", proof.as_str()),
            ("content-type", "application/json"),
        ],
        Some("{}"),
    )
    .await
    .unwrap();
    assert_eq!(chal.status, 200);
    let challenge_b64url = chal.json()["challenge"].as_str().unwrap().to_owned();

    // Proof that unauthenticated/wrong-storage-key empty proof returns 403 session_proof_invalid
    // and is REJECTED by browser::check_registration_rejection_reply.
    let valid_payload = browser::build_mutated_registration_payload(
        &challenge_b64url,
        origin.as_str(),
        origin.rp_id(),
        browser::RegistrationMutation::WrongChallenge,
    )
    .unwrap();
    let bad_proof_reply = signed_origin_request(
        addr,
        origin.as_str(),
        &leaf.cert_pem,
        "POST",
        "/enroll/credential",
        &[
            ("cookie", cookie.as_str()),
            ("origin", origin.as_str()),
            ("x-stellar-approval-csrf", csrf.as_str()),
            ("x-session-proof", ""),
            ("content-type", "application/json"),
        ],
        Some(&valid_payload.to_string()),
    )
    .await
    .unwrap();
    assert_eq!(bad_proof_reply.status, 403);
    assert_eq!(bad_proof_reply.json()["error"], "session_proof_invalid");
    assert!(
        !browser::check_registration_rejection_reply(
            bad_proof_reply.status,
            &bad_proof_reply.json()
        ),
        "403 session_proof_invalid must NOT pass check_registration_rejection_reply"
    );

    // Every single RegistrationMutation variant uses valid authentication + valid schema and
    // hits the exact registration verifier -> 400 {"error":"registration_invalid"}.
    for mutation in [
        browser::RegistrationMutation::WrongChallenge,
        browser::RegistrationMutation::WrongOrigin,
        browser::RegistrationMutation::WrongRp,
        browser::RegistrationMutation::MissingUv,
    ] {
        let payload = browser::build_mutated_registration_payload(
            &challenge_b64url,
            origin.as_str(),
            origin.rp_id(),
            mutation,
        )
        .unwrap();
        let reply = signed_origin_request(
            addr,
            origin.as_str(),
            &leaf.cert_pem,
            "POST",
            "/enroll/credential",
            &[
                ("cookie", cookie.as_str()),
                ("origin", origin.as_str()),
                ("x-stellar-approval-csrf", csrf.as_str()),
                ("x-session-proof", proof.as_str()),
                ("content-type", "application/json"),
            ],
            Some(&payload.to_string()),
        )
        .await
        .unwrap();
        assert!(
            browser::check_registration_rejection_reply(reply.status, &reply.json()),
            "mutation {mutation:?} must return exact 400 registration_invalid, got {} {}",
            reply.status,
            reply.body
        );
    }

    // Finally prove that an unmutated payload from the same SoftwareRegistrar succeeds (200),
    // confirming the 4 rejections above were caused strictly by each mutated registration field.
    let chal_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&challenge_b64url)
        .unwrap()
        .try_into()
        .unwrap();
    let good_payload = SoftwareRegistrar::new([0x21; 32], vec![0x55; 16])
        .with_rp_id(origin.rp_id())
        .builder(&chal_bytes, origin.as_str())
        .json();
    let ok_reply = signed_origin_request(
        addr,
        origin.as_str(),
        &leaf.cert_pem,
        "POST",
        "/enroll/credential",
        &[
            ("cookie", cookie.as_str()),
            ("origin", origin.as_str()),
            ("x-stellar-approval-csrf", csrf.as_str()),
            ("x-session-proof", proof.as_str()),
            ("content-type", "application/json"),
        ],
        Some(&good_payload.to_string()),
    )
    .await
    .unwrap();
    assert_eq!(
        ok_reply.status, 200,
        "unmutated registration must succeed: {}",
        ok_reply.body
    );
    assert!(
        !browser::check_registration_rejection_reply(ok_reply.status, &ok_reply.json()),
        "200 reply must not pass check_registration_rejection_reply"
    );
    let _ = std::any::type_name::<EnrollmentClient>();
    handle.shutdown().await.unwrap();
    attempt.remove_now().unwrap();
}

#[tokio::test]
#[serial_test::serial]
async fn browser_rendered_page_matches_authoritative_pending_state_and_readiness_precedes_every_child()
 {
    use stellar_agent_approval_ui::{
        PageIdentity,
        presence::{MainnetPresenceConfig, start_mainnet_presence},
    };
    use stellar_agent_core::approval::MainnetApprovalAuthority;

    // Part A: rendered_page_matches_pending compares rendered subject & amount against the
    // authoritative pending store (and optional canonical intent) for custom non-demo values.
    const CUSTOM_DEST: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    const CUSTOM_AMOUNT: i64 = 34_567_890;
    let fixture = MainnetConsentFixture::on_chain("browser-rendered-check", Caip2::Testnet);
    let mut profile = fixture.profile().clone();
    profile.mcp_signer_default.account = signer_public_strkey();
    let policy = fixture.current_policy();
    put_keyring(
        &profile.audit_log_hash_chain_key_id,
        &URL_SAFE_NO_PAD.encode([0x2a; 32]),
    );
    let cred_id = fixture_authenticator().credential_id_b64url();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    for canonical_intent in [true, false] {
        let subject = consent::build_and_seed_payment(
            fixture.name(),
            &profile,
            &policy,
            &fixture.store_path(),
            CUSTOM_DEST,
            CUSTOM_AMOUNT,
            DEMO_TTL_MS,
            canonical_intent,
        )
        .unwrap();
        let target = subject.target("", None, &cred_id);
        let mut handle = start_mainnet_presence(MainnetPresenceConfig {
            entry: subject.entry.clone(),
            intent: subject.intent.clone(),
            context: ApprovalContext::from_profile(fixture.name(), &profile),
            authority: MainnetApprovalAuthority::for_profile(fixture.name()).unwrap(),
            store_path: fixture.store_path(),
            page_identity: PageIdentity::neutral(),
        })
        .await
        .unwrap();
        let boot_url = handle.bootstrap_url().to_owned();
        let parsed = url::Url::parse(&boot_url).unwrap();
        let origin = format!(
            "{}://{}:{}",
            parsed.scheme(),
            parsed.host_str().unwrap(),
            parsed.port().unwrap()
        );
        let boot = client.get(&boot_url).send().await.unwrap();
        let cookie = boot
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let boot_island =
            extract_json_island(&boot.text().await.unwrap(), "session-bootstrap-data");
        let next_path = boot_island["next"].as_str().unwrap().to_owned();
        let html = client
            .get(format!("{origin}{next_path}"))
            .header(reqwest::header::COOKIE, &cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        handle.shutdown().await.unwrap();
        let rendered_text = strip_html_tags(&html);

        assert!(
            consent::rendered_page_matches_pending(&rendered_text, &fixture.store_path(), &target)
                .unwrap(),
            "real rendered page must match authoritative pending state (canonical={canonical_intent})"
        );
        // Mutating any single authoritative field must return false.
        assert!(rendered_text.contains("3.4567890 XLM"));
        assert!(
            !consent::rendered_page_matches_pending(
                &rendered_text.replace("3.4567890 XLM", "9.9999990 XLM"),
                &fixture.store_path(),
                &target,
            )
            .unwrap()
        );
        assert!(rendered_text.contains("34567890 stroops"));
        assert!(
            !consent::rendered_page_matches_pending(
                &rendered_text.replace("34567890 stroops", "10000000 stroops"),
                &fixture.store_path(),
                &target,
            )
            .unwrap()
        );
        assert!(
            !consent::rendered_page_matches_pending(
                &rendered_text.replace(CUSTOM_DEST, DEMO_DESTINATION),
                &fixture.store_path(),
                &target,
            )
            .unwrap()
        );
        assert!(
            !consent::rendered_page_matches_pending(
                &rendered_text.replace(&signer_public_strkey(), DEMO_DESTINATION),
                &fixture.store_path(),
                &target,
            )
            .unwrap()
        );
        assert!(
            !consent::rendered_page_matches_pending(
                &rendered_text.replace(&subject.entry.approval_nonce, "wrong-nonce"),
                &fixture.store_path(),
                &target,
            )
            .unwrap()
        );
    }

    // Part B: full run_attempt exercises local inbox consent AND requires a fresh readiness check
    // immediately before EVERY consent child (including fresh one-shot and restarted stale listener).
    let tls = generated_tls();
    let leaf = tls.leaf();
    let rpc = mock_rpc().await;
    let _store_guard = DefaultStoreGuard::cleared();
    let store = Arc::new(OfflineStore {
        inner: keyring_core::mock::Store::new().unwrap(),
        delete_events: Arc::new(Mutex::new(Vec::new())),
    });
    let timeline = Arc::new(Mutex::new(Vec::new()));
    let home = StateSandbox::temporary().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let stripped = FullEnv::new();
    let inputs = Inputs::read_for_browser(&stripped, binary(), true, Some(leaf.pin)).unwrap();
    let route = Route::validate_for_platform(&inputs).unwrap();
    let tls_files = TlsFiles::create(&home.path().join("tls"), &tls).unwrap();
    let adapter = OfflineWorkerAdapter {
        fail_identities: false,
        approval_pin: tls.pin(),
        store,
        transport: rpc.uri(),
        profiles: RefCell::new(Vec::new()),
        cancelled: Cell::new(false),
    };
    let factory = OfflineFactory {
        transport: Some(rpc.uri()),
        calls: RefCell::new(Vec::new()),
    };
    let host = MockHost::valid(leaf);
    let readiness = OfflineReadiness::new(timeline.clone());
    let driver = OfflineDriver::new(timeline.clone());

    let evidence = browser::run_attempt(
        &stripped,
        &factory,
        &adapter,
        &host,
        &readiness,
        &driver,
        binary(),
        true,
        home.path(),
        tls_files,
        Some(leaf.issuer_pem.as_bytes()),
        &route,
    )
    .await
    .unwrap();
    evidence.validate_complete().unwrap();
    assert_eq!(evidence.stages["local_inbox_consent"], "passed");
    assert_eq!(evidence.stages["local_oneshot_consent"], "passed");

    let events = timeline.lock().unwrap().clone();
    let started_children: Vec<(usize, &str)> = events
        .iter()
        .enumerate()
        .filter_map(|(idx, ev)| {
            ev.strip_prefix("consent_child_start:")
                .map(|name| (idx, name))
        })
        .collect();
    for required_child in [
        "consent_local_inbox",
        "consent_local_oneshot",
        "consent_local_oneshot_fresh",
        "live_header_probes",
        "consent_signed_inbox",
        "consent_signed_oneshot",
        "consent_signed_oneshot_fresh",
        "queued_recovery",
        "reject_inbox",
        "cancel_oneshot",
        "consent_yes",
        "assertion_reuse",
        "payment",
        "stale_initial",
        "stale_restarted",
    ] {
        assert!(
            started_children
                .iter()
                .any(|(_, name)| *name == required_child),
            "missing expected consent child start `{required_child}` in timeline: {events:?}"
        );
    }
    for (idx, child_name) in &started_children {
        assert!(
            *idx > 0 && events[*idx - 1].starts_with("readiness_exit:"),
            "consent child `{child_name}` started without an immediately preceding readiness check: prev={:?}",
            idx.checked_sub(1).and_then(|p| events.get(p))
        );
    }
}
