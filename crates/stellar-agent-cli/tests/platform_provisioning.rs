//! Offline composition assertions. No fixture result is live readiness evidence.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

mod acceptance;

use acceptance::{
    ephemeral::{self, Identities},
    platform::{self, Adapter, ChildContext, Inputs, OwnedEntries},
    providers::{self, ClientFactory, Environment, Refusal},
};
use serde_json::json;
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, HashMap},
    ffi::OsString,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
};
use stellar_agent_core::{
    approval::protected_fixtures::ProtectedConsentFixture,
    error::{NetworkError, WalletError},
    profile::{
        caip2::Caip2,
        loader,
        schema::{KeyringEntryRef, Profile, ProviderRole, RpcCredentialPlacement, provider_host},
    },
};
use stellar_agent_network::{NetworkContext, StellarRpcClient};
use stellar_agent_test_support::{
    keyring_mock::{self, DefaultStoreGuard},
    sandbox::StateSandbox,
    webauthn::fixture_authenticator,
};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};
use zeroize::Zeroizing;

/// The CLI executable's file name.
const CLI_BINARY: &str = "stellar-agent";

#[derive(Debug, Default)]
struct Fault {
    operation: &'static str,
    occurrence: usize,
    calls: Vec<&'static str>,
}
impl Fault {
    fn refuses(&mut self, operation: &'static str) -> bool {
        self.calls.push(operation);
        self.operation == operation
            && self.calls.iter().filter(|&&call| call == operation).count() == self.occurrence
    }
}
#[derive(Debug)]
struct OfflineStore {
    inner: Arc<keyring_core::CredentialStore>,
    fault: Arc<Mutex<Fault>>,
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
        if self.fault.lock().unwrap().refuses("build") {
            return Err(keyring_core::Error::NoEntry);
        }
        let entry = self.inner.build(service, user, modifiers)?;
        Ok(keyring_core::Entry::new_with_credential(Arc::new(
            OfflineEntry {
                entry,
                fault: self.fault.clone(),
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
    fault: Arc<Mutex<Fault>>,
}
impl keyring_core::api::CredentialApi for OfflineEntry {
    fn set_secret(&self, value: &[u8]) -> keyring_core::Result<()> {
        if self.fault.lock().unwrap().refuses("write") {
            return Err(keyring_core::Error::NoEntry);
        }
        self.entry.set_secret(value)
    }
    fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
        let read_error = {
            let mut fault = self.fault.lock().unwrap();
            fault.operation == "read-error" && fault.refuses("read-error")
        };
        if read_error {
            return Err(keyring_core::Error::Invalid(
                "offline".into(),
                "refused".into(),
            ));
        }
        if self.fault.lock().unwrap().refuses("read") {
            return Err(keyring_core::Error::NoEntry);
        }
        if self.fault.lock().unwrap().operation == "wrong-value" && self.entry.get_secret().is_ok()
        {
            return Ok(b"different".to_vec());
        }
        self.entry.get_secret()
    }
    fn delete_credential(&self) -> keyring_core::Result<()> {
        if self.fault.lock().unwrap().refuses("delete") {
            return Err(keyring_core::Error::Invalid(
                "offline".into(),
                "refused".into(),
            ));
        }
        if self.fault.lock().unwrap().operation == "retain" {
            return Ok(());
        }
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
fn offline_store(
    operation: &'static str,
    occurrence: usize,
) -> (DefaultStoreGuard, Arc<Mutex<Fault>>) {
    let fault = Arc::new(Mutex::new(Fault {
        operation,
        occurrence,
        ..Fault::default()
    }));
    let store = Arc::new(OfflineStore {
        inner: keyring_core::mock::Store::new().unwrap(),
        fault: fault.clone(),
    });
    (DefaultStoreGuard::install(store), fault)
}

struct RpcReply {
    failure: &'static str,
}
impl Respond for RpcReply {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        if self.failure == "401" {
            return ResponseTemplate::new(401);
        }
        if self.failure == "403" {
            return ResponseTemplate::new(403);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let method = body["method"].as_str().unwrap();
        let result = match method {
            "getNetwork" => {
                json!({"passphrase":if self.failure=="chain" {Caip2::Mainnet.network_passphrase()}else{Caip2::Testnet.network_passphrase()},"protocolVersion":if self.failure=="protocol" {28}else{29},"friendbotUrl":""})
            }
            "getHealth" => {
                json!({"status":if self.failure=="health" {"unhealthy"}else{"healthy"},"latestLedger":100,"oldestLedger":1,"ledgerRetentionWindow":99})
            }
            "getLedgers" => {
                json!({"latestLedger":100,"latestLedgerCloseTime":match self.failure {"stale"=>now-3600,"future"=>now+3600,_=>now}.to_string(),"oldestLedger":1,"oldestLedgerCloseTime":1,"cursor":"100","ledgers":[]})
            }
            other => panic!("unexpected RPC method {other}"),
        };
        let response = ResponseTemplate::new(200)
            .set_body_json(json!({"jsonrpc":"2.0","id":body["id"],"result":result}));
        if self.failure == "timeout"
            || (self.failure == "ledgers_timeout" && method == "getLedgers")
        {
            response.set_delay(std::time::Duration::from_secs(30))
        } else {
            response
        }
    }
}
async fn rpc(failure: &'static str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::method("POST"))
        .respond_with(RpcReply { failure })
        .mount(&server)
        .await;
    server
}

const NAMES: [&str; 3] = ["primary", "secondary", "oracle"];
fn manifest() -> String {
    let mut result = format!(
        "schema = 1\nenvironment = 'offline-maintained'\nconfiguration = 'offline-revision-1'\nchain = 'stellar:testnet'\npairwise_independent = true\n[platform]\nreference = '{}'\nno_secret = true\nsecret_refs = []\n[remote]\norigin = 'https://approve.example.invalid'\nrp = 'approve.example.invalid'\nreference = 'offline-origin'\n[remote.tls]\nreference = 'offline-tls'\nno_secret = false\nsecret_refs = ['OFFLINE_TLS']\n",
        platform::SETUP
    );
    for (index, role) in NAMES.iter().enumerate() {
        result.push_str(&format!("[{role}]\nurl = 'https://{role}.example.invalid/rpc'\nhost = '{role}.example.invalid'\noperator = 'Fictitious {role}'\n"));
        if index != 0 {
            result.push_str("independent_of_primary = true\n");
        }
        result.push_str(&format!("[{role}.authentication]\nmode = 'public'\n"));
    }
    result
}
fn configuration() -> String {
    let authenticator = fixture_authenticator();
    let credential = stellar_agent_core::approval::PresenceApprovalCredential::from_encoded(
        &authenticator.credential_id_b64url(),
        &authenticator.public_key_sec1_b64url(),
    )
    .unwrap();
    let export = json!({"ok": true, "request_id": "offline", "data": {
        "profile": "informational-other-profile", "rp_id": "untrusted-export.invalid",
        "credential_id_b64url": credential.credential_id_b64url(),
        "public_key_sec1_b64url": credential.public_key_sec1_b64url(),
        "credential_fingerprint": credential.fingerprint(),
        "policy_entry_toml": credential.policy_entry_toml(),
        "policy_path": "policies/main.toml", "credential_count": 1,
        "classic_max_fee_per_op_stroops": 10000, "signature_voided": false,
        "next_steps": ["Run profile sign-policy."]
    }});
    format!(
        "schema = 2\nenvironment = 'offline-maintained'\nconfiguration = 'offline-revision-1'\nsetup = '{}'\nno_unlock_secret = true\nprefix = 'acceptance-offline'\napproval_export = '{}'\nrp_id = 'localhost'\norigin_mode = 'local'\npreset = 'api-day'\nasset = 'XLM'\ntolerated_loss = '2'\ntypical_payment = '0.01'\nunlisted_budget = true\ntotal_budget = true\nclassic_max_fee_per_op_stroops = 1000\ncontract_transfer_max_fee_stroops = 1000000\n",
        platform::SETUP,
        export
    )
}
struct Env {
    values: BTreeMap<String, OsString>,
    secrets: Cell<usize>,
}
impl Env {
    fn new() -> Self {
        let values = [
            (providers::MANIFEST, manifest()),
            (providers::ENVIRONMENT, "offline-maintained".into()),
            (platform::PLATFORM, configuration()),
            ("STELLAR_AGENT_TEST_KEYRING", "platform".into()),
            (
                "STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING",
                "real-platform-keyring".into(),
            ),
            (
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/offline/session".into(),
            ),
            ("EXPECTED_REVISION", "a".repeat(40)),
        ]
        .into_iter()
        .map(|(key, value)| (key.into(), value.into()))
        .collect();
        Self {
            values,
            secrets: Cell::new(0),
        }
    }
    fn put(&mut self, name: &str, value: &str) {
        self.values.insert(name.into(), value.into());
    }
    fn edit(&mut self, slot: &str, old: &str, new: &str) {
        let text = self.get(slot).unwrap().replace(old, new);
        self.put(slot, &text);
    }
    fn inputs(&self) -> Result<Inputs, Refusal> {
        Inputs::read(self, binary(), true, None)
    }
}

/// The fixed identities offline ceremonies record; [11; 32] owns, [12; 32] signs.
fn fixed_identities() -> Identities {
    Identities::from_bytes([11; 32], [12; 32])
}

fn fixed_secrets(inputs: &Inputs, env: &Env) -> platform::Secrets {
    platform::Secrets::new(
        fixed_identities(),
        platform::ProviderCredentials::read(inputs, env).unwrap(),
    )
    .unwrap()
}
impl Environment for Env {
    fn get(&self, name: &str) -> Result<String, std::env::VarError> {
        if name.ends_with("_SEED") || name.ends_with("_CREDENTIAL") {
            self.secrets.set(self.secrets.get() + 1);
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
fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_stellar-agent"))
}

fn filtered_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    stellar_agent_test_support::cli_child::filter_wallet_environment(&mut command);
    command
}

fn clear_ambient_wallet_vars() -> Vec<stellar_agent_test_support::env_guard::ScopedEnvVar> {
    std::env::vars_os()
        .filter(|(key, _)| {
            key.to_string_lossy()
                .trim()
                .to_ascii_uppercase()
                .starts_with("STELLAR_AGENT_")
        })
        .map(|(key, _)| stellar_agent_test_support::env_guard::ScopedEnvVar::set_os(key, None))
        .collect()
}

#[derive(Default)]
struct Factory {
    calls: RefCell<Vec<String>>,
    transport: Option<String>,
}
impl ClientFactory for Factory {
    fn create(
        &self,
        role: ProviderRole,
        url: &str,
        credential: Option<(&RpcCredentialPlacement, Zeroizing<String>)>,
    ) -> Result<StellarRpcClient, WalletError> {
        self.calls.borrow_mut().push(role.as_str().into());
        assert!(credential.is_none());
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
#[derive(Default)]
struct RefusingAdapter {
    initializations: Cell<usize>,
    commands: Cell<usize>,
    generations: Cell<usize>,
    identities: Option<[u8; 2]>,
    panics: bool,
}
impl Adapter for RefusingAdapter {
    fn initialize(&self) -> Result<(), Refusal> {
        self.initializations.set(self.initializations.get() + 1);
        if self.identities.is_some() {
            keyring_core::set_default_store(Arc::new(OfflineStore {
                inner: keyring_core::mock::Store::new().unwrap(),
                fault: Arc::new(Mutex::new(Fault::default())),
            }));
            Ok(())
        } else {
            Err(platform::refused("native", "offline_refusal"))
        }
    }
    fn generate_identities(&self) -> Result<Identities, Refusal> {
        self.generations.set(self.generations.get() + 1);
        let [owner, signer] = self.identities.unwrap_or([11, 12]);
        Ok(Identities::from_bytes([owner; 32], [signer; 32]))
    }
    fn invoke(
        &self,
        _: &ChildContext<'_>,
        stage: &'static str,
        _: &[String],
        _: Option<(&str, &str)>,
        _: Option<&str>,
    ) -> Result<serde_json::Value, Refusal> {
        assert!(
            self.identities.is_some(),
            "no ceremony after refused initialization"
        );
        match stage {
            "child_build" => Ok(serde_json::Value::Null),
            "init" if self.panics => panic!("offline stage unwind"),
            _ => Err(platform::refused(stage, "offline_refused")),
        }
    }
    fn command(&self, _: &Path, _: &Path) -> Result<Command, Refusal> {
        self.commands.set(self.commands.get() + 1);
        Err(platform::refused("child", "offline_refusal"))
    }
    fn primary(&self, _: &Profile) -> Result<StellarRpcClient, Refusal> {
        panic!("no client after refused initialization")
    }
    fn grant(&self) -> &str {
        "offline-grant"
    }
}

#[test]
#[serial_test::serial]
fn platform_child_strips_ambient_wallet_environment() {
    const PRINT_ENV_CHILD: &str = "OFFLINE_PRINT_ENV_CHILD";
    if std::env::var_os(PRINT_ENV_CHILD).is_some() {
        use std::io::Write as _;
        let mut stdout = std::io::stdout().lock();
        for (key, value) in std::env::vars_os() {
            let _ = writeln!(
                stdout,
                "{}={}",
                key.to_string_lossy(),
                value.to_string_lossy()
            );
        }
        let _ = stdout.flush();
        std::process::exit(0);
    }
    let _shell = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
        "STELLAR_AGENT_AMBIENT_SHELL_VAR",
        Some(std::ffi::OsStr::new("ambient")),
    );
    let mut command = filtered_command(std::env::current_exe().unwrap());
    command
        .args([
            "platform_child_strips_ambient_wallet_environment",
            "--exact",
            "--nocapture",
        ])
        .env(PRINT_ENV_CHILD, "1");
    let child = command.output().unwrap();
    assert!(child.status.success());
    let stdout = String::from_utf8(child.stdout).unwrap();
    assert!(
        stdout
            .lines()
            .any(|line| line == "OFFLINE_PRINT_ENV_CHILD=1"),
        "child mode must emit its environment"
    );
    assert!(
        !stdout
            .lines()
            .any(|line| line.starts_with("STELLAR_AGENT_AMBIENT_SHELL_VAR=")),
        "child command must strip ambient STELLAR_AGENT_* variables"
    );
    assert_eq!(
        std::env::var_os("STELLAR_AGENT_AMBIENT_SHELL_VAR"),
        Some(OsString::from("ambient")),
        "filtering a child must preserve the parent's environment"
    );
    let pin = [0xab; 32];
    // Ambient retired slots never reach the session.
    let _ambient: Vec<_> = ephemeral::RETIRED_SLOTS
        .iter()
        .map(|slot| {
            stellar_agent_test_support::env_guard::ScopedEnvVar::new(
                slot,
                Some(std::ffi::OsStr::new("ambient-sentinel")),
            )
        })
        .collect();
    let command = platform::platform_session_command(
        Path::new("/offline/script"),
        Path::new("/offline/harness"),
        Path::new("/offline/home"),
        Some(pin),
    );
    assert!(
        command
            .get_envs()
            .any(|(key, value)| key == ephemeral::PIN_SLOT
                && value == Some(std::ffi::OsStr::new(&hex::encode(pin))))
    );
    for slot in ephemeral::RETIRED_SLOTS {
        assert!(
            !command
                .get_envs()
                .any(|(key, value)| key == slot && value.is_some()),
            "{slot} reaches the session"
        );
    }
    assert!(
        command
            .get_envs()
            .filter_map(|(_, value)| value)
            .all(|value| !value.to_string_lossy().contains("ambient-sentinel"))
    );
}

#[tokio::test]
#[serial_test::serial]
async fn platform_inputs_and_preflight_precede_effects() {
    let roots = tempfile::tempdir().unwrap();
    let _roots = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
        "TMPDIR",
        Some(roots.path().as_os_str()),
    );
    for slot in ephemeral::RETIRED_SLOTS {
        let mut env = Env::new();
        env.put(slot, "stored-sentinel");
        let factory = Factory::default();
        let error = platform::stage_attempt(&env, &factory, binary(), true)
            .await
            .err()
            .unwrap();
        assert_eq!(error, ephemeral::refused("retired_slot", "present"));
        assert_eq!(env.secrets.get(), 0);
        assert!(factory.calls.borrow().is_empty());
        assert!(std::fs::read_dir(roots.path()).unwrap().next().is_none());
    }
    let mut env = Env::new();
    env.put(ephemeral::PIN_SLOT, &"ab".repeat(32));
    assert_eq!(
        platform::stage_attempt(&env, &Factory::default(), binary(), true)
            .await
            .err()
            .unwrap(),
        ephemeral::refused("approval_pin", "internal_slot_present")
    );
    let env = Env::new();
    env.inputs()
        .unwrap_or_else(|error| panic!("complete public inputs refused: {error:?}"));
    assert_eq!(env.secrets.get(), 0);
    for slot in [
        providers::MANIFEST,
        providers::ENVIRONMENT,
        platform::PLATFORM,
    ] {
        for value in [None, Some(OsString::new())] {
            let mut env = Env::new();
            if let Some(value) = value {
                env.values.insert(slot.into(), value);
            } else {
                env.values.remove(slot);
            }
            let adapter = RefusingAdapter::default();
            assert!(
                platform::run(
                    &env,
                    &Factory::default(),
                    &adapter,
                    binary(),
                    true,
                    Path::new("/offline-unused")
                )
                .await
                .is_err(),
                "{slot}"
            );
            assert_eq!(
                env.secrets.get(),
                0,
                "public validation before secrets: {slot}"
            );
            assert_eq!(
                (adapter.initializations.get(), adapter.commands.get()),
                (0, 0)
            );
        }
    }
    for (old, new) in [
        ("schema = 2", "schema = 1"),
        ("schema = 2", "schema = 3"),
        (
            "schema = 2",
            "schema = 2\nowner_secret_ref = 'OFFLINE_OWNER'",
        ),
        (
            "schema = 2",
            "schema = 2\nsigner_secret_ref = 'OFFLINE_SIGNER'",
        ),
        ("schema = 2", "schema = 2\nschema = 2"),
        ("schema = 2", "schema = 2\nseed = 'SENTINEL'"),
        ("offline-revision-1", "different-revision"),
        (platform::SETUP, "arbitrary-command"),
        ("no_unlock_secret = true", "no_unlock_secret = false"),
        ("acceptance-offline", "default"),
        ("rp_id = 'localhost'", "rp_id = 'wrong.invalid'"),
        ("origin_mode = 'local'", "origin_mode = 'signed'"),
        ("approval_export = '", "approval_export = 'malformed"),
        ("asset = 'XLM'", "asset = 'INVALID'"),
        (
            "classic_max_fee_per_op_stroops = 1000",
            "classic_max_fee_per_op_stroops = 0",
        ),
    ] {
        let mut env = Env::new();
        env.edit(platform::PLATFORM, old, new);
        assert!(env.inputs().is_err(), "refused {old}");
        assert_eq!(env.secrets.get(), 0);
    }
    let adapter = RefusingAdapter::default();
    let factory = Factory::default();
    let error = platform::run(
        &env,
        &factory,
        &adapter,
        binary(),
        true,
        Path::new("/offline-unused"),
    )
    .await
    .unwrap_err();
    assert_eq!(error.role, "primary");
    assert_eq!(factory.calls.borrow().as_slice(), ["primary"]);
    assert_eq!(
        (adapter.initializations.get(), adapter.commands.get()),
        (0, 0)
    );
    let mut changed = Env::new();
    changed.edit(platform::PLATFORM, "offline-revision-1", "changed");
    assert_eq!(
        platform::run(
            &changed,
            &factory,
            &adapter,
            binary(),
            true,
            Path::new("/offline-unused")
        )
        .await
        .unwrap_err()
        .field,
        "configuration"
    );
    assert_eq!(adapter.initializations.get(), 0);
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        for slot in [
            platform::PLATFORM,
            ephemeral::RETIRED_SLOTS[0],
            ephemeral::RETIRED_SLOTS[1],
        ] {
            let mut env = Env::new();
            env.values
                .insert(slot.into(), OsString::from_vec(vec![255]));
            assert!(
                platform::run(
                    &env,
                    &factory,
                    &adapter,
                    binary(),
                    true,
                    Path::new("/offline-unused")
                )
                .await
                .is_err()
            );
            assert_eq!(adapter.initializations.get(), 0);
        }
    }
    // The real preflight probes every role, then refuses the injected native adapter.
    let _shell = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
        "STELLAR_AGENT_AMBIENT_SHELL_VAR",
        Some(std::ffi::OsStr::new("ambient")),
    );
    let _clean = clear_ambient_wallet_vars();
    assert_eq!(std::env::var_os("STELLAR_AGENT_AMBIENT_SHELL_VAR"), None);
    let server = rpc("").await;
    let factory = Factory {
        transport: Some(server.uri()),
        ..Factory::default()
    };
    for env in [Env::new(), signed_env()] {
        let (root, pin) = platform::stage_attempt(&env, &factory, binary(), true)
            .await
            .unwrap();
        assert_eq!(
            pin.is_some(),
            env.get(platform::PLATFORM)
                .unwrap()
                .contains("origin_mode = 'signed'")
        );
        let inputs = Inputs::read(&env, binary(), true, pin).unwrap();
        assert_eq!(inputs.approval_pin(), pin);
        assert!(
            !root.tls_dir().exists(),
            "platform staging keeps only the pin"
        );
        drop(root);
    }
    for origin in ["not-an-origin", "file:///offline"] {
        let mut invalid = signed_env();
        invalid.edit(
            platform::PLATFORM,
            "https://approve.example.invalid",
            origin,
        );
        assert_eq!(
            platform::stage_attempt(&invalid, &factory, binary(), true)
                .await
                .err()
                .unwrap(),
            ephemeral::refused("origin", "invalid")
        );
    }
    assert!(std::fs::read_dir(roots.path()).unwrap().next().is_none());
    factory.calls.borrow_mut().clear();
    let home = StateSandbox::temporary().unwrap();
    let other_home = StateSandbox::temporary().unwrap();
    {
        let _wrong = stellar_agent_test_support::StellarAgentHomeGuard::new(other_home.path());
        let error = platform::run(&env, &factory, &adapter, binary(), true, home.path())
            .await
            .unwrap_err();
        assert_eq!(
            (error.field, error.category),
            ("home", "isolated_environment_required")
        );
        assert_eq!(adapter.initializations.get(), 0);
    }
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    {
        let _ambient = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
            "STELLAR_AGENT_PROFILE",
            Some(std::ffi::OsStr::new("ambient")),
        );
        let error = platform::run(&env, &factory, &adapter, binary(), true, home.path())
            .await
            .unwrap_err();
        assert_eq!(
            (error.field, error.category),
            ("home", "isolated_environment_required")
        );
        assert_eq!(adapter.initializations.get(), 0);
    }
    factory.calls.borrow_mut().clear();
    let error = platform::run(&env, &factory, &adapter, binary(), true, home.path())
        .await
        .unwrap_err();
    assert_eq!(error.category, "offline_refusal");
    assert_eq!(factory.calls.borrow().as_slice(), NAMES);
    assert_eq!(
        (adapter.initializations.get(), adapter.commands.get()),
        (1, 0)
    );
}

#[test]
#[serial_test::serial]
fn platform_requires_native_parent_and_children() {
    let env = Env::new();
    assert!(platform::validate_selection(&env, true).is_ok());
    assert!(platform::validate_selection(&env, false).is_err());
    for (key, value) in [
        ("STELLAR_AGENT_TEST_KEYRING", "headless"),
        ("STELLAR_AGENT_TEST_KEYRING", "unknown"),
        ("STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING", "wrong"),
        ("STELLAR_AGENT_KEYRING_BACKEND", "headless"),
        ("STELLAR_AGENT_HEADLESS_KEYRING_KEY", "ambient"),
    ] {
        let mut env = Env::new();
        env.put(key, value);
        assert!(platform::validate_selection(&env, true).is_err());
    }
    let _store = DefaultStoreGuard::cleared();
    assert_eq!(
        platform::roundtrip(&mut OwnedEntries::new(), "acceptance-empty")
            .unwrap_err()
            .category,
        "store_missing"
    );
    keyring_mock::install().unwrap();
    assert_eq!(
        platform::roundtrip(&mut OwnedEntries::new(), "acceptance-mock")
            .unwrap_err()
            .category,
        "wrong_backend"
    );
    for (operation, occurrence, expected) in [
        ("", 0, None),
        ("build", 1, Some("entry_failed")),
        ("write", 1, Some("write_failed")),
        ("read", 2, Some("read_failed")),
        ("delete", 1, Some("delete_failed")),
        ("wrong-value", 0, Some("read_mismatch")),
        ("retain", 0, Some("absence_unproven")),
    ] {
        let (_guard, trace) = offline_store(operation, occurrence);
        let mut owned = OwnedEntries::new();
        let result = platform::roundtrip(&mut owned, "acceptance-roundtrip-offline");
        if let Some(expected) = expected {
            assert_eq!(result.unwrap_err().category, expected);
        } else {
            result.unwrap();
            assert_eq!(
                trace.lock().unwrap().calls,
                ["build", "read", "build", "write", "read", "delete", "read"]
            );
        }
        trace.lock().unwrap().operation = "";
        owned.cleanup().unwrap();
    }
    let home = StateSandbox::temporary().unwrap();
    let executable = binary();
    let context = ChildContext {
        binary: &executable,
        home: home.path(),
        session: "offline-bus",
    };
    let make = || {
        let mut command = Command::new(&executable);
        command
            .arg("offline-grant")
            .env("STELLAR_AGENT_HOME", home.path())
            .env("DBUS_SESSION_BUS_ADDRESS", "offline-bus")
            .env("STELLAR_AGENT_TEST_KEYRING", "platform")
            .env(
                "STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING",
                "real-platform-keyring",
            );
        command
    };
    platform::validate_child(&make(), &context, "offline-grant").unwrap();
    for key in [
        "STELLAR_AGENT_HOME",
        "DBUS_SESSION_BUS_ADDRESS",
        "STELLAR_AGENT_TEST_KEYRING",
        "STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING",
    ] {
        let mut command = make();
        command.env_remove(key);
        assert!(
            platform::validate_child(&command, &context, "offline-grant").is_err(),
            "{key}"
        );
    }
    let mut command = make();
    command.env("STELLAR_AGENT_SIGNER_SEED", "sentinel");
    assert!(platform::validate_child(&command, &context, "offline-grant").is_err());
    assert!(platform::validate_child(&make(), &context, "wrong-grant").is_err());
}

#[test]
#[serial_test::serial]
fn platform_provisions_and_verifies_signed_installation() {
    let first = Identities::generate().unwrap();
    let second = Identities::generate().unwrap();
    let keys = [
        first.owner.to_string(),
        first.signer.to_string(),
        second.owner.to_string(),
        second.signer.to_string(),
    ];
    for (index, key) in keys.iter().enumerate() {
        assert!(key.starts_with('S'));
        assert!(keys[index + 1..].iter().all(|other| other != key));
    }

    let _store = DefaultStoreGuard::cleared();
    let env = Env::new();
    let inputs = env.inputs().unwrap();
    let fixture = ProtectedConsentFixture::with_profile("acceptance-signed", |profile| {
        use stellar_agent_core::profile::{
            ProtectionSetting,
            schema::{PrimaryProviderRecord, ProviderRecord, Providers},
        };
        *profile = Profile::builder_testnet_named(
            "acceptance-signed",
            &profile.mcp_signer_default.service,
            &profile.mcp_signer_default.account,
            &profile.mcp_nonce_key_alias.service,
            &profile.mcp_nonce_key_alias.account,
        )
        .protections(ProtectionSetting::MainnetEquivalent)
        .audit_log_path(profile.audit_log_path.clone())
        .build();
        profile.rpc_url = inputs.providers.primary.url.clone();
        profile.secondary_rpc_url = Some(inputs.providers.secondary.url.clone());
        profile.oracle_provider_url = Some(inputs.providers.oracle.url.parse().unwrap());
        let mut providers = Providers::default();
        providers.primary = Some(PrimaryProviderRecord::new(
            &inputs.providers.primary.operator,
            &inputs.providers.primary.host,
        ));
        providers.secondary = Some(ProviderRecord::new(
            &inputs.providers.secondary.operator,
            &inputs.providers.secondary.host,
            true,
        ));
        providers.oracle = Some(ProviderRecord::new(
            &inputs.providers.oracle.operator,
            &inputs.providers.oracle.host,
            true,
        ));
        profile.providers = Some(providers);
    });
    let body = fixture.policy_body(2, &[&fixture_authenticator()]).replace(
        stellar_agent_core::approval::protected_fixtures::ENDPOINT_HOST,
        &inputs.providers.primary.host,
    );
    let mut body: toml_edit::DocumentMut = body.parse().unwrap();
    body["protections"] = body.remove("mainnet").unwrap();
    body["protections"]
        .as_table_like_mut()
        .unwrap()
        .remove("approval_credentials");
    inputs.configure_policy(&mut body).unwrap();
    let credentials =
        stellar_agent_core::policy::v1::approval_credentials::parse_approval_credentials(
            body.get("protections")
                .and_then(|table| table.get("approval_credentials")),
        )
        .unwrap();
    assert_eq!(credentials.len(), 1);
    assert_eq!(
        credentials[0].credential_id_b64url(),
        fixture_authenticator().credential_id_b64url()
    );
    assert_eq!(
        credentials[0].public_key_sec1_b64url(),
        fixture_authenticator().public_key_sec1_b64url()
    );
    let body = body.to_string();
    assert!(
        !body.contains("informational-other-profile"),
        "export label supplies no policy binding"
    );
    assert!(
        !body.contains("untrusted-export.invalid"),
        "inline local RP governs"
    );
    fixture.write_signed(&body);
    platform::verified_installation(fixture.profile(), fixture.name()).unwrap();
    let report = passed_check();
    struct Ceremonies {
        stages: RefCell<Vec<&'static str>>,
        fail: Option<usize>,
        report: serde_json::Value,
        mutate: Option<usize>,
    }
    impl Adapter for Ceremonies {
        fn initialize(&self) -> Result<(), Refusal> {
            panic!("fixture composition does not initialize native storage")
        }
        fn command(&self, _: &Path, _: &Path) -> Result<Command, Refusal> {
            panic!("injected offline ceremonies")
        }
        fn primary(&self, _: &Profile) -> Result<StellarRpcClient, Refusal> {
            panic!("no readiness from ceremony fixture")
        }
        fn grant(&self) -> &str {
            "offline-grant"
        }
        fn invoke(
            &self,
            context: &ChildContext<'_>,
            stage: &'static str,
            args: &[String],
            seed: Option<(&str, &str)>,
            input: Option<&str>,
        ) -> Result<serde_json::Value, Refusal> {
            let mut stages = self.stages.borrow_mut();
            stages.push(stage);
            assert_eq!(args[0], "profile");
            let identities = fixed_identities();
            assert_eq!(
                seed,
                match stage {
                    "owner" | "binding" | "enable" =>
                        Some((platform::OWNER_SEED, identities.owner.as_str())),
                    "signer" => Some((platform::SIGNER_SEED, identities.signer.as_str())),
                    _ => None,
                }
            );
            if stage == "enable" {
                assert_eq!(args[1], "enable-protections");
                assert!(args.iter().any(|arg| arg == "--yes"));
                assert!(
                    args.windows(2)
                        .any(|pair| pair == ["--secret-env", platform::OWNER_SEED])
                );
            }
            if let Some((slot, value)) = seed {
                assert!(args.iter().any(|arg| arg == slot));
                assert!(
                    args.iter().all(|arg| arg != value),
                    "seed never appears in argv"
                );
            }
            if stage == "provider_enrollment" {
                assert_eq!(input, Some("offline-credential-sentinel"));
                assert!(args.iter().all(|arg| arg != "offline-credential-sentinel"));
                let role = args.windows(2).find(|pair| pair[0] == "--role").unwrap()[1].as_str();
                match role {
                    "primary" => assert!(
                        args.windows(2)
                            .any(|pair| pair == ["--header", "X-Offline-Token"])
                    ),
                    "secondary" => {
                        assert!(args.windows(2).any(|pair| pair == ["--query", "token"]))
                    }
                    "oracle" => assert!(args.iter().any(|arg| arg == "--path")),
                    _ => panic!("unexpected role"),
                }
            } else {
                assert!(
                    input.is_none(),
                    "only provider enrollment receives stdin credentials"
                );
            }
            if self.fail == Some(stages.len() - 1) {
                return Err(platform::refused(stage, "offline_ceremony_refused"));
            }
            if stage == "check" {
                if self.mutate == Some(stages.iter().filter(|&&stage| stage == "check").count()) {
                    std::fs::write(context.home.join("check-write"), b"unexpected mutation")
                        .unwrap();
                }
                Ok(self.report.clone())
            } else {
                Ok(serde_json::Value::Null)
            }
        }
    }
    let expected = [
        "audit_key",
        "owner",
        "signer",
        "binding",
        "nonce_key",
        "attestation_key",
        "window_key",
        "enable",
        "check",
        "check",
    ];
    let executable = binary();
    let context = ChildContext {
        binary: &executable,
        home: fixture.home(),
        session: "offline-bus",
    };
    let secrets = fixed_secrets(&inputs, &env);
    let adapter = Ceremonies {
        stages: RefCell::new(Vec::new()),
        fail: None,
        report: report.clone(),
        mutate: None,
    };
    let unchanged_policy = std::fs::read(fixture.policy_path()).unwrap();
    let unchanged_profile = std::fs::read(
        loader::default_profile_dir()
            .unwrap()
            .join(format!("{}.toml", fixture.name())),
    )
    .unwrap();
    platform::provision(&inputs, &secrets, fixture.name(), &context, &adapter).unwrap();
    assert_eq!(adapter.stages.borrow().as_slice(), expected);
    assert_eq!(
        std::fs::read(fixture.policy_path()).unwrap(),
        unchanged_policy
    );
    assert_eq!(
        std::fs::read(
            loader::default_profile_dir()
                .unwrap()
                .join(format!("{}.toml", fixture.name()))
        )
        .unwrap(),
        unchanged_profile
    );
    for check in [1, 2] {
        let adapter = Ceremonies {
            stages: RefCell::new(Vec::new()),
            fail: None,
            report: report.clone(),
            mutate: Some(check),
        };
        let error =
            platform::provision(&inputs, &secrets, fixture.name(), &context, &adapter).unwrap_err();
        assert_eq!((error.field, error.category), ("check", "state_changed"));
        assert_eq!(
            adapter
                .stages
                .borrow()
                .iter()
                .filter(|&&stage| stage == "check")
                .count(),
            check
        );
        std::fs::remove_file(fixture.home().join("check-write")).unwrap();
    }
    for stop in 0..expected.len() {
        let adapter = Ceremonies {
            stages: RefCell::new(Vec::new()),
            fail: Some(stop),
            report: report.clone(),
            mutate: None,
        };
        let error =
            platform::provision(&inputs, &secrets, fixture.name(), &context, &adapter).unwrap_err();
        assert_eq!(error.field, expected[stop]);
        assert_eq!(adapter.stages.borrow().as_slice(), &expected[..=stop]);
    }
    for (index, role) in NAMES.iter().enumerate() {
        let mut credential_env = Env::new();
        let placement = match index {
            0 => "kind = 'header'\nname = 'X-Offline-Token'",
            1 => "kind = 'query'\nname = 'token'",
            _ => "kind = 'path'",
        };
        credential_env.edit(
            providers::MANIFEST,
            &format!("[{role}.authentication]\nmode = 'public'"),
            &format!("[{role}.authentication]\nmode = 'credential'\nsecret_ref = 'OFFLINE_RPC'\n[{role}.authentication.placement]\n{placement}"),
        );
        credential_env.put(providers::SLOTS[index].0, "OFFLINE_RPC");
        credential_env.put(providers::SLOTS[index].1, "offline-credential-sentinel");
        let inputs = credential_env.inputs().unwrap();
        let secrets = fixed_secrets(&inputs, &credential_env);
        let adapter = Ceremonies {
            stages: RefCell::new(Vec::new()),
            fail: Some(7),
            report: report.clone(),
            mutate: None,
        };
        let error =
            platform::provision(&inputs, &secrets, fixture.name(), &context, &adapter).unwrap_err();
        assert_eq!(error.field, "provider_enrollment");
        assert_eq!(&adapter.stages.borrow()[..7], &expected[..7]);
        assert_eq!(
            adapter.stages.borrow().len(),
            8,
            "credential failure stops signing"
        );
    }
    let invalid = Ceremonies {
        stages: RefCell::new(Vec::new()),
        fail: None,
        report: json!({"enabled":true}),
        mutate: None,
    };
    assert_eq!(
        platform::provision(&inputs, &secrets, fixture.name(), &context, &invalid)
            .unwrap_err()
            .field,
        "check"
    );
    assert_eq!(
        invalid.stages.borrow().as_slice(),
        expected.strip_suffix(&["check"]).unwrap(),
        "failed full verification stops the second check"
    );
    let original = std::fs::read_to_string(fixture.policy_path()).unwrap();
    std::fs::write(
        fixture.policy_path(),
        original.replace("stellar:testnet", "stellar:mainnet"),
    )
    .unwrap();
    assert!(platform::verified_installation(fixture.profile(), fixture.name()).is_err());
    std::fs::write(fixture.policy_path(), &original).unwrap();
    fixture.write_signed_by(&body, &ed25519_dalek::SigningKey::from_bytes(&[37; 32]));
    assert!(
        platform::verified_installation(fixture.profile(), fixture.name()).is_err(),
        "wrong owner refuses"
    );
    let mut malformed: toml_edit::DocumentMut = original.parse().unwrap();
    malformed["signature"]["sig"] = toml_edit::value("malformed");
    std::fs::write(fixture.policy_path(), malformed.to_string()).unwrap();
    assert!(
        platform::verified_installation(fixture.profile(), fixture.name()).is_err(),
        "malformed signature refuses"
    );
    fixture.write_signed(&body.replace("sequence = 2", "sequence = 1"));
    assert!(
        platform::verified_installation(fixture.profile(), fixture.name()).is_err(),
        "stale sequence refuses"
    );
    std::fs::write(fixture.policy_path(), &original).unwrap();
    let entry = stellar_agent_core::profile::schema::protections_enablement_entry_ref(
        &fixture.profile().policy_window_state_key_id,
    );
    keyring_core::Entry::new(&entry.service, &entry.account)
        .unwrap()
        .delete_credential()
        .unwrap();
    assert!(
        platform::verified_installation(fixture.profile(), fixture.name()).is_err(),
        "nonce absence must refuse"
    );
    let adapter = Ceremonies {
        stages: RefCell::new(Vec::new()),
        fail: None,
        report: report.clone(),
        mutate: None,
    };
    assert_eq!(
        platform::provision(&inputs, &secrets, fixture.name(), &context, &adapter)
            .unwrap_err()
            .field,
        "verification"
    );
    assert_eq!(
        adapter.stages.borrow().as_slice(),
        expected.strip_suffix(&["check", "check"]).unwrap(),
        "production verified load must run before checks"
    );
    let items = [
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
        "audit_log",
    ];
    let rows: Vec<_> = items
        .iter()
        .map(|item| json!({"item":item,"status":"passed"}))
        .collect();
    let report = json!({"valid":true,"checks":rows});
    platform::check_report(&report).unwrap();
    for index in 0..items.len() {
        let mut report = report.clone();
        report["checks"][index]["status"] = "not_evaluated".into();
        assert!(
            platform::check_report(&report).is_err(),
            "{} must pass",
            items[index]
        );
    }
    assert!(
        platform::check_report(&json!({"enabled":true})).is_err(),
        "state is not full verification"
    );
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
        "audit_log",
    ]
    .map(|item| json!({"item":item,"status":"passed"}))
    .into();
    json!({"valid":true,"checks":checks})
}

fn initialized(
    inputs: &Inputs,
    name: &str,
) -> (
    StateSandbox,
    stellar_agent_test_support::StellarAgentHomeGuard,
    PathBuf,
) {
    let home = StateSandbox::temporary().unwrap();
    let guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let args = [
        "profile",
        "init",
        "--profile",
        name,
        "--network",
        "testnet",
        "--protections",
        "mainnet-equivalent",
        "--engine",
        "v1",
        "--rpc-url",
        &inputs.providers.primary.url,
        "--preset",
        "api-day",
        "--asset",
        "XLM",
        "--tolerated-loss",
        "2",
        "--typical-payment",
        "0.01",
        "--unlisted-budget",
        "yes",
        "--total-budget",
        "yes",
    ]
    .map(str::to_owned);
    let context = ChildContext {
        binary: &binary(),
        home: home.path(),
        session: "offline-bus",
    };
    platform::execute_offline_stage(&context, "init", &args, None).unwrap();
    let path = home.path().join("profiles").join(format!("{name}.toml"));
    let mut bytes = std::fs::read_to_string(&path).unwrap();
    bytes.insert_str(
        0,
        &format!("oracle_provider_url = '{}'\n", inputs.providers.oracle.url),
    );
    std::fs::write(&path, bytes).unwrap();
    (home, guard, path)
}

#[test]
#[serial_test::serial]
fn platform_secondary_merge_refuses_invalid_or_missing_entries_before_ceremonies() {
    let inputs = Env::new().inputs().unwrap();
    let (_home, _guard, path) = initialized(&inputs, "acceptance-merge");
    platform::merge_and_load(&path, "acceptance-merge", &inputs).unwrap();
    let original = std::fs::read_to_string(&path).unwrap();
    for (field, edit) in [
        ("secondary_rpc_url", 0),
        ("secondary", 1),
        ("secondary_rpc_url", 2),
        ("secondary_rpc_url", 3),
        ("secondary_rpc_url", 4),
        ("host", 5),
        ("operator", 6),
        ("independent_of_primary", 7),
        ("both", 8),
    ] {
        let mut doc = original.parse::<toml_edit::DocumentMut>().unwrap();
        match edit {
            0 => {
                doc.remove(field);
            }
            1 => {
                doc["providers"].as_table_mut().unwrap().remove(field);
            }
            2 => doc[field] = toml_edit::value("http://secondary.example.invalid/rpc"),
            3 => doc[field] = toml_edit::value("https://user@secondary.example.invalid/rpc"),
            4 => doc[field] = toml_edit::value("not-a-url"),
            5 => doc["providers"]["secondary"][field] = toml_edit::value("wrong.example.invalid"),
            6 => doc["providers"]["secondary"][field] = toml_edit::value("Fictitious primary"),
            7 => doc["providers"]["secondary"][field] = toml_edit::value(false),
            8 => {
                doc.remove("secondary_rpc_url");
                doc["providers"].as_table_mut().unwrap().remove("secondary");
            }
            _ => unreachable!(),
        }
        std::fs::write(&path, doc.to_string()).unwrap();
        let loaded = loader::load("acceptance-merge", None);
        if edit == 8 {
            assert!(
                loaded.is_ok(),
                "optional pair is permitted by ordinary loader"
            );
        }
        let mut post_init_ceremonies = 0;
        let checked = platform::load_configured("acceptance-merge", &inputs, false).map(|_| {
            post_init_ceremonies += 1;
        });
        assert!(
            checked.is_err(),
            "invalid persisted {field} must stop ceremonies"
        );
        assert_eq!(
            post_init_ceremonies, 0,
            "no ceremony after a refused profile"
        );
    }
    std::fs::write(&path, "duplicate = 1\nduplicate = 2").unwrap();
    assert!(platform::merge_and_load(&path, "acceptance-merge", &inputs).is_err());
}

#[test]
#[serial_test::parallel]
fn platform_secondary_merge_preserves_unrelated_bytes() {
    let inputs = Env::new().inputs().unwrap();
    let absent = "[providers.primary] # keep header\n# keep body\nother = 'unchanged'\n[providers.secondary]\n# second\n[providers.oracle]\n# third\n";
    let inserted = platform::merge_providers(absent, &inputs).unwrap();
    for line in absent.lines() {
        assert!(inserted.contains(line), "insertion retains {line}");
    }
    assert_eq!(
        platform::merge_providers(&inserted, &inputs).unwrap(),
        inserted
    );
    for newline in ["\n", "\r\n"] {
        let raw="# root comment\nname  =  'unchanged' # inline\n\n[providers.primary] # table comment\noperator = 'old' # operator\nhost = 'primary.example.invalid' # host\nother = 'unchanged'\n\n[unrelated]\nquoted = \"keep spacing\"\n".replace('\n',newline);
        let merged = platform::merge_providers(&raw, &inputs).unwrap();
        for expected in [
            "# root comment",
            "name  =  'unchanged' # inline",
            "[providers.primary] # table comment",
            " # operator",
            " # host",
            "other = 'unchanged'",
            "[unrelated]",
            "quoted = \"keep spacing\"",
        ] {
            assert!(merged.contains(expected), "preserve {expected}");
        }
        let permitted = raw.replace("'old'", "\"Fictitious primary\"");
        let root =
            format!("secondary_rpc_url = \"https://secondary.example.invalid/rpc\"{newline}");
        let without_root = merged.replacen(&root, "", 1);
        assert!(
            without_root.starts_with(&permitted),
            "every unrelated byte including line endings survives"
        );
        assert_eq!(
            platform::merge_providers(&merged, &inputs).unwrap(),
            merged,
            "repeat merge unchanged"
        );
        let requoted = merged.replace("\"Fictitious primary\"", "'Fictitious primary'");
        assert_eq!(
            platform::merge_providers(&requoted, &inputs).unwrap(),
            requoted
        );
        let changed = merged.replace("\"Fictitious primary\"", "'different operator'");
        assert_eq!(
            platform::merge_providers(&changed, &inputs).unwrap(),
            merged
        );
        let update = merged.replace(
            "https://secondary.example.invalid/rpc",
            "https://old.invalid/rpc",
        );
        assert_eq!(platform::merge_providers(&update, &inputs).unwrap(), merged);
    }
}

/// The signed-mode record: an approval origin and no pin.
fn signed_env() -> Env {
    let mut env = Env::new();
    env.edit(
        platform::PLATFORM,
        "rp_id = 'localhost'",
        "rp_id = 'approve.example.invalid'",
    );
    env.edit(
        platform::PLATFORM,
        "origin_mode = 'local'",
        "origin_mode = 'signed'\napproval_origin = 'https://approve.example.invalid'",
    );
    env
}

#[tokio::test]
#[serial_test::serial]
async fn platform_signed_origin_and_duplicate_seed_refuse_before_effects() {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut pins: Vec<(Option<OsString>, &str)> = vec![
        (None, "missing"),
        (Some("BAD-PIN".into()), "invalid"),
        (Some("ab".repeat(31).into()), "invalid"),
        (Some("AB".repeat(32).into()), "invalid"),
    ];
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        pins.push((Some(OsString::from_vec(vec![255])), "invalid"));
    }
    for (value, category) in pins {
        let mut env = signed_env();
        if let Some(value) = value {
            env.values.insert(ephemeral::PIN_SLOT.into(), value);
        }
        let adapter = RefusingAdapter::default();
        let error = platform::run(
            &env,
            &Factory::default(),
            &adapter,
            binary(),
            true,
            Path::new("/offline-unused"),
        )
        .await
        .unwrap_err();
        assert_eq!((error.field, error.category), ("approval_pin", category));
        assert_eq!(adapter.initializations.get(), 0);
    }
    let mut env = signed_env();
    let pin = [0xab; 32];
    env.put(ephemeral::PIN_SLOT, &hex::encode(pin));
    assert_eq!(ephemeral::handed_pin(&env).unwrap(), Some(pin));
    Inputs::read(&env, binary(), true, Some(pin)).unwrap();
    assert_eq!(env.secrets.get(), 0);
    let signed = env.get(platform::PLATFORM).unwrap();
    for (old, new, expected) in [
        (
            "https://approve.example.invalid",
            "http://approve.example.invalid",
            ("approval_origin", "invalid"),
        ),
        (
            "rp_id = 'approve.example.invalid'",
            "rp_id = 'other.example.invalid'",
            ("rp_id", "mode_mismatch"),
        ),
        (
            "origin_mode = 'signed'",
            "origin_mode = 'local'",
            ("rp_id", "mode_mismatch"),
        ),
        (
            "\napproval_origin = 'https://approve.example.invalid'",
            "",
            ("approval_origin", "missing"),
        ),
        (
            "\napproval_origin = 'https://approve.example.invalid'",
            &format!(
                "\napproval_origin = 'https://approve.example.invalid'\napproval_cert_spki_sha256 = '{}'",
                hex::encode(pin)
            ),
            ("configuration", "invalid_schema"),
        ),
    ] {
        let mutated = signed.replace(old, new);
        assert_ne!(mutated, signed, "fixture line must exist: {old}");
        env.put(platform::PLATFORM, &mutated);
        let error = Inputs::read(&env, binary(), true, Some(pin))
            .err()
            .unwrap_or_else(|| panic!("accepted {old}"));
        assert_eq!((error.field, error.category), expected, "{old}");
        assert_eq!(env.secrets.get(), 0);
    }
    env.put(platform::PLATFORM, &signed);
    let error = Inputs::read(&Env::new(), binary(), true, Some(pin))
        .err()
        .unwrap();
    assert_eq!(
        (error.field, error.category),
        ("approval_pin", "unexpected")
    );

    // An injected generator that returns equal seeds meets the distinct-identity check.
    let _clean = clear_ambient_wallet_vars();
    let server = rpc("").await;
    let factory = Factory {
        transport: Some(server.uri()),
        ..Factory::default()
    };
    let home = StateSandbox::temporary().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let adapter = RefusingAdapter {
        identities: Some([11, 11]),
        ..RefusingAdapter::default()
    };
    let error = platform::run(&Env::new(), &factory, &adapter, binary(), true, home.path())
        .await
        .unwrap_err();
    assert_eq!(
        (error.field, error.category),
        ("seed", "distinct_identities_required")
    );
    assert_eq!(adapter.generations.get(), 1);
    assert_eq!(adapter.initializations.get(), 0);
}

#[test]
#[cfg(unix)]
#[serial_test::serial]
fn platform_child_build_requires_the_matching_marker() {
    struct Child {
        output: String,
        session: String,
    }
    impl Adapter for Child {
        fn initialize(&self) -> Result<(), Refusal> {
            unreachable!()
        }
        fn primary(&self, _: &Profile) -> Result<StellarRpcClient, Refusal> {
            unreachable!()
        }
        fn grant(&self) -> &str {
            "offline-grant"
        }
        fn command(&self, binary: &Path, home: &Path) -> Result<Command, Refusal> {
            let mut command = filtered_command(binary);
            command
                .arg(self.grant())
                .env("STELLAR_AGENT_HOME", home)
                .env("DBUS_SESSION_BUS_ADDRESS", &self.session)
                .env("STELLAR_AGENT_TEST_KEYRING", "platform")
                .env(
                    "STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING",
                    "real-platform-keyring",
                )
                .env("OFFLINE_OUTPUT", &self.output);
            Ok(command)
        }
    }
    let home = StateSandbox::new().unwrap();
    let executable = home.path().join("child-stub");
    std::fs::write(
        &executable,
        "#!/usr/bin/env python3\nimport os\nprint(os.environ['OFFLINE_OUTPUT'])\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let context = ChildContext {
        binary: &executable,
        home: home.path(),
        session: "offline-bus",
    };
    for (output, accepted) in [
        (
            stellar_agent_core::build_info::MAINNET_WRITE_MARKER.to_owned(),
            true,
        ),
        (
            format!(
                "{}-wrong",
                stellar_agent_core::build_info::MAINNET_WRITE_MARKER
            ),
            false,
        ),
        (String::new(), false),
    ] {
        let adapter = Child {
            output,
            session: context.session.into(),
        };
        let result = adapter.invoke(&context, "child_build", &["--version".into()], None, None);
        if accepted {
            assert_eq!(result.unwrap(), serde_json::Value::Null);
        } else {
            assert_eq!(result.unwrap_err().category, "build_mismatch");
        }
    }
}

#[test]
#[cfg(unix)]
#[serial_test::parallel]
fn platform_worker_refuses_cancellation_after_exit() {
    let home = StateSandbox::new().unwrap();
    let pid_path = home.path().join("worker-pid");
    let mut command = filtered_command("python3");
    command
        .args([
            "-c",
            "import os,pathlib,sys; target=pathlib.Path(sys.argv[1]); staging=target.with_suffix('.tmp'); staging.write_text(str(os.getpid())); os.replace(staging,target); print('complete')",
        ])
        .arg(&pid_path);
    let error = platform::execute_worker(&mut command, home.path(), || {
        std::fs::read_to_string(&pid_path).is_ok_and(|pid| {
            let pid = pid.trim();
            pid.parse::<u32>().is_ok()
                && !filtered_command("kill")
                    .args(["-0", pid])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .is_ok_and(|status| status.success())
        })
    })
    .unwrap_err();
    assert_eq!((error.field, error.category), ("attempt", "cancelled"));
    assert!(
        !home.path().join("cancel-request").exists(),
        "cancellation is first observed after reaping"
    );
    let value = json!({"cleanup": "passed"});
    assert_eq!(
        platform::check_worker_result(Ok(value.clone()), false)
            .unwrap_or_else(|_| panic!("uncancelled success refused")),
        value
    );
    let error = platform::check_worker_result(Ok(value), true).unwrap_err();
    assert_eq!(
        (error.field.as_str(), error.category.as_str()),
        ("attempt", "cancelled")
    );
    for cancelled in [false, true] {
        let failure = platform::EntryFailure {
            role: "platform".into(),
            field: "check".into(),
            category: "failed".into(),
            cleanup_failed: true,
        };
        let error = platform::check_worker_result(Err(failure), cancelled).unwrap_err();
        assert_eq!(
            (error.field.as_str(), error.category.as_str()),
            ("check", "failed")
        );
        assert!(error.cleanup_failed);
    }
}

#[test]
#[cfg(unix)]
#[serial_test::parallel]
fn platform_worker_sends_sigterm_once_and_waits() {
    let home = StateSandbox::new().unwrap();
    let ready = home.path().join("ready");
    let signals = home.path().join("signals");
    let mut command = filtered_command("python3");
    command.args(["-c", "import pathlib,signal,sys,time\nready,events=map(pathlib.Path,sys.argv[1:])\ndef stop(signum,frame):\n with events.open('a') as output: output.write('term\\n')\n time.sleep(0.1)\n sys.exit(0)\nsignal.signal(signal.SIGTERM,stop)\nready.touch()\ntime.sleep(10)\n"]).arg(&ready).arg(&signals);
    let error = platform::execute_worker(&mut command, home.path(), || ready.exists()).unwrap_err();
    assert_eq!(error.category, "cancelled");
    assert_eq!(std::fs::read_to_string(signals).unwrap(), "term\n");
    assert!(home.path().join("cancel-request").exists());
}

#[tokio::test]
#[serial_test::serial]
async fn platform_readiness_requires_audit_and_live_operational_checks() {
    let fixture = ProtectedConsentFixture::on_chain("acceptance-readiness", Caip2::Testnet);
    let client = NetworkContext::new(Caip2::Testnet, fixture.profile().rpc_url.clone())
        .with_test_transport_routes(&[(
            provider_host(&fixture.profile().rpc_url).unwrap().as_str(),
            "http://127.0.0.1:9",
        )])
        .primary_client()
        .unwrap();
    let error = platform::readiness(fixture.profile(), fixture.name(), &client)
        .await
        .unwrap_err();
    assert_eq!(
        (error.field, error.category),
        ("readiness", "audit_unavailable")
    );
    let wrong = NetworkContext::new(Caip2::Testnet, "https://different.example.invalid".into())
        .with_test_transport_routes(&[("different.example.invalid", "http://127.0.0.1:9")])
        .primary_client()
        .unwrap();
    assert_eq!(
        platform::readiness(fixture.profile(), fixture.name(), &wrong)
            .await
            .unwrap_err()
            .category,
        "endpoint_mismatch"
    );
    let coordinate = &fixture.profile().audit_log_hash_chain_key_id;
    stellar_agent_network::keyring::rotate_keyring_secret_32(
        &coordinate.service,
        &coordinate.account,
    )
    .unwrap();
    let audit = stellar_agent_network::checked::audit_readiness::audit_readiness(
        fixture.profile(),
        fixture.name(),
    )
    .unwrap();
    assert!(audit.fresh_facts().is_ok());
    for failure in [
        "", "chain", "protocol", "health", "401", "403", "stale", "future", "timeout",
    ] {
        let server = rpc(failure).await;
        let client = NetworkContext::new(Caip2::Testnet, fixture.profile().rpc_url.clone())
            .with_test_transport_routes(&[(
                provider_host(&fixture.profile().rpc_url).unwrap().as_str(),
                &server.uri(),
            )])
            .primary_client()
            .unwrap();
        let result = platform::readiness(fixture.profile(), fixture.name(), &client).await;
        if failure.is_empty() {
            let report = result.unwrap();
            assert_eq!(report["readiness"], "passed");
            assert_eq!(report["audit_anchored_count"], 1);
            let methods: Vec<_> = server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .map(|request| {
                    serde_json::from_slice::<serde_json::Value>(&request.body).unwrap()["method"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .collect();
            assert_eq!(methods, ["getNetwork", "getHealth", "getLedgers"]);
        } else {
            assert!(result.is_err(), "{failure}");
        }
    }
    let original = std::fs::read(fixture.audit_path()).unwrap();
    std::fs::write(fixture.audit_path(), b"changed-history\n").unwrap();
    assert!(
        platform::readiness(fixture.profile(), fixture.name(), &client)
            .await
            .is_err()
    );
    std::fs::write(fixture.audit_path(), original).unwrap();
}

#[test]
#[serial_test::parallel]
fn platform_driver_and_prebuilt_route_are_mandatory() {
    use sha2::{Digest, Sha256};
    let root = tempfile::tempdir().unwrap();
    for filename in [CLI_BINARY, "platform-provisioning"] {
        std::fs::copy(binary(), root.path().join(filename)).unwrap();
    }
    let digest = stellar_agent_core::hex::encode(&Sha256::digest(std::fs::read(binary()).unwrap()));
    let manifest = json!({"schema":1,"revision":"a".repeat(40),"mainnet_write":stellar_agent_core::build_info::MAINNET_WRITE,"target":format!("{}-unknown-linux-gnu",std::env::consts::ARCH),"test_features":["live-platform-keyring","test-helpers","testnet-acceptance"],"share":"1/2","filter":"","selected":true,"cli":{"path":CLI_BINARY,"sha256":digest},"harness":{"path":"platform-provisioning","sha256":digest}});
    let check = |value| {
        let bundle: platform::Bundle = serde_json::from_value(value).unwrap();
        platform::verify_bundle(root.path(), &bundle, &"a".repeat(40), "1/2", "")
    };
    assert!(check(manifest.clone()).is_ok());
    for field in [
        "schema",
        "revision",
        "mainnet_write",
        "target",
        "share",
        "filter",
        "selected",
        "test_features",
    ] {
        let mut bad = manifest.clone();
        bad[field] = match field {
            "schema" => json!(2),
            "mainnet_write" => json!(!stellar_agent_core::build_info::MAINNET_WRITE),
            "selected" => json!(false),
            "test_features" => json!([]),
            _ => json!("wrong"),
        };
        assert!(check(bad).is_err(), "{field}");
    }
    for part in ["cli", "harness"] {
        let mut bad = manifest.clone();
        bad[part]["sha256"] = "0".repeat(64).into();
        assert!(check(bad).is_err());
        let mut bad = manifest.clone();
        bad[part]["path"] = "../old-build".into();
        assert!(check(bad).is_err());
    }
    let mut env = Env::new();
    assert_eq!(
        platform::selected_binary(&env, &binary())
            .unwrap_err()
            .category,
        "checkout_mismatch"
    );
    let revision = filtered_command("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(revision.status.success());
    env.put(
        "EXPECTED_REVISION",
        String::from_utf8_lossy(&revision.stdout).trim(),
    );
    assert_eq!(
        platform::selected_binary(&env, &binary()).unwrap(),
        binary()
    );
    env.put("STELLAR_AGENT_ACCEPTANCE_CLI", binary().to_str().unwrap());
    assert_eq!(
        platform::selected_binary(&env, &binary())
            .unwrap_err()
            .category,
        "bundle_required"
    );
}

#[test]
#[serial_test::serial]
fn platform_enrolled_provider_bindings_match_each_role() {
    let env = Env::new();
    let inputs = env.inputs().unwrap();
    let (_home, _guard, path) = initialized(&inputs, "acceptance-bindings");
    let profile = platform::merge_and_load(&path, "acceptance-bindings", &inputs).unwrap();
    inputs.matches(&profile, true).unwrap();
    for (index, role) in [
        ProviderRole::Primary,
        ProviderRole::Secondary,
        ProviderRole::Oracle,
    ]
    .into_iter()
    .enumerate()
    {
        let mut env = Env::new();
        env.edit(providers::MANIFEST, &format!("[{}.authentication]\nmode = 'public'", role.as_str()),
            &format!("[{}.authentication]\nmode = 'credential'\nsecret_ref = 'OFFLINE_RPC'\n[{}.authentication.placement]\nkind = 'header'\nname = 'X-Offline-Token'", role.as_str(), role.as_str()));
        env.put(providers::SLOTS[index].0, "OFFLINE_RPC");
        let credential_inputs = env.inputs().unwrap();
        assert_eq!(
            credential_inputs
                .matches(&profile, true)
                .unwrap_err()
                .category,
            "credential_binding_mismatch"
        );
        let mut changed = profile.clone();
        let records = changed.providers.as_mut().unwrap();
        let (credential, placement) = match role {
            ProviderRole::Primary => {
                let record = records.primary.as_mut().unwrap();
                (&mut record.credential, &mut record.placement)
            }
            ProviderRole::Secondary => {
                let record = records.secondary.as_mut().unwrap();
                (&mut record.credential, &mut record.placement)
            }
            ProviderRole::Oracle => {
                let record = records.oracle.as_mut().unwrap();
                (&mut record.credential, &mut record.placement)
            }
            _ => unreachable!(),
        };
        *credential = Some(KeyringEntryRef::default_rpc_credential(
            "acceptance-bindings",
            role,
        ));
        *placement = Some(RpcCredentialPlacement::Header {
            name: "X-Offline-Token".into(),
        });
        credential_inputs.matches(&changed, true).unwrap();
        assert_eq!(
            inputs.matches(&changed, true).unwrap_err().category,
            "credential_binding_mismatch"
        );
        let raw = toml::to_string(&changed).unwrap();
        for invalid in [
            raw.replace("X-Offline-Token", "X-Wrong-Token"),
            raw.replace(
                "stellar-agent-rpc-acceptance-bindings",
                "stellar-agent-rpc-other-profile",
            ),
        ] {
            let invalid: Profile = toml::from_str(&invalid).unwrap();
            assert!(credential_inputs.matches(&invalid, true).is_err());
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn platform_readiness_refuses_injected_anchor_and_wrong_path() {
    use stellar_agent_core::audit_log::{
        AuditWriter, BindingHistory, KeyedAuditAccess, TipAnchorStore,
        tip_anchor::InMemoryTipAnchorStore,
    };
    for wrong_path in [false, true] {
        let fixture = ProtectedConsentFixture::on_chain("acceptance-provenance", Caip2::Testnet);
        let key = &fixture.profile().audit_log_hash_chain_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account)
            .unwrap();
        let proof = stellar_agent_network::checked::audit_readiness::audit_readiness(
            fixture.profile(),
            fixture.name(),
        )
        .unwrap();
        let expected =
            stellar_agent_network::keyring::KeyringTipAnchorStore::new(key, &fixture.audit_path());
        let other = fixture.home().join("other-audit.jsonl");
        if wrong_path {
            std::fs::copy(fixture.audit_path(), &other).unwrap();
            AuditWriter::open_for_carrier_binding(
                other.clone(),
                KeyedAuditAccess::new(
                    stellar_agent_network::keyring::read_secret_32(key)
                        .unwrap()
                        .unwrap(),
                    Arc::new(expected.clone()),
                ),
            )
            .unwrap()
            .bind_carriers()
            .unwrap();
            let replacement = AuditWriter::open_with_tip_anchor(
                other,
                stellar_agent_network::keyring::read_secret_32(key).unwrap(),
                Arc::new(expected),
                BindingHistory::NotRecorded,
            )
            .unwrap();
            *proof.writer().lock().unwrap() = replacement;
        } else {
            let copied = InMemoryTipAnchorStore::new();
            copied.set(expected.load_anchor().unwrap());
            // Release the original file lock before opening the same history with another store.
            *proof.writer().lock().unwrap() = AuditWriter::open_with_tip_anchor(
                other,
                None,
                Arc::new(InMemoryTipAnchorStore::new()),
                BindingHistory::NotRecorded,
            )
            .unwrap();
            stellar_agent_core::audit_log::test_helpers::enroll_carriers(
                &fixture.audit_path(),
                &copied,
            )
            .unwrap();
            *proof.writer().lock().unwrap() = AuditWriter::open_with_tip_anchor(
                fixture.audit_path(),
                stellar_agent_network::keyring::read_secret_32(key).unwrap(),
                Arc::new(copied),
                BindingHistory::NotRecorded,
            )
            .unwrap();
        }
        let client = NetworkContext::new(Caip2::Testnet, fixture.profile().rpc_url.clone())
            .with_test_transport_routes(&[(
                provider_host(&fixture.profile().rpc_url).unwrap().as_str(),
                "http://127.0.0.1:9",
            )])
            .primary_client()
            .unwrap();
        let error = platform::readiness(fixture.profile(), fixture.name(), &client)
            .await
            .unwrap_err();
        assert_eq!(
            (error.field, error.category),
            ("readiness", "audit_unavailable")
        );
        assert!(proof.fresh_facts().is_err());
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(fixture.name());
    }
}

#[tokio::test]
#[serial_test::serial]
async fn platform_readiness_checks_tls_and_one_deadline() {
    let fixture = ProtectedConsentFixture::on_chain("acceptance-deadline", Caip2::Testnet);
    let key = &fixture.profile().audit_log_hash_chain_key_id;
    stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account).unwrap();
    stellar_agent_network::checked::audit_readiness::audit_readiness(
        fixture.profile(),
        fixture.name(),
    )
    .unwrap();
    let server = rpc("").await;
    let client = NetworkContext::new(Caip2::Testnet, fixture.profile().rpc_url.clone())
        .with_test_transport_routes(&[(
            provider_host(&fixture.profile().rpc_url).unwrap().as_str(),
            &server.uri().replace("http:", "https:"),
        )])
        .primary_client()
        .unwrap();
    assert_eq!(
        platform::readiness(fixture.profile(), fixture.name(), &client)
            .await
            .unwrap_err()
            .category,
        "identity_failed"
    );
    server.reset().await;
    Mock::given(wiremock::matchers::method("POST"))
        .respond_with(RpcReply {
            failure: "ledgers_timeout",
        })
        .mount(&server)
        .await;
    let client = NetworkContext::new(Caip2::Testnet, fixture.profile().rpc_url.clone())
        .with_test_transport_routes(&[(
            provider_host(&fixture.profile().rpc_url).unwrap().as_str(),
            &server.uri(),
        )])
        .primary_client()
        .unwrap();
    let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
        std::time::Duration::from_millis(1_500),
    );
    assert_eq!(
        platform::readiness(fixture.profile(), fixture.name(), &client)
            .await
            .unwrap_err()
            .category,
        "operational_failed"
    );
    let methods: Vec<_> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| {
            serde_json::from_slice::<serde_json::Value>(&request.body).unwrap()["method"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(methods, ["getNetwork", "getHealth", "getLedgers"]);
}

#[test]
#[serial_test::parallel]
fn platform_prebuilt_resolves_relocated_child() {
    use sha2::{Digest, Sha256};
    const CHILD: &str = "OFFLINE_RELOCATED_PLATFORM";
    if std::env::var_os(CHILD).is_some() {
        let mut env = Env::new();
        for slot in [
            "STELLAR_AGENT_ACCEPTANCE_BUNDLE",
            "STELLAR_AGENT_ACCEPTANCE_CLI",
            "SHARE",
            "FILTER",
        ] {
            env.put(slot, &std::env::var(slot).unwrap());
        }
        let selected =
            platform::selected_binary(&env, Path::new("/absent/compile-host/stellar-agent"))
                .unwrap();
        assert_eq!(
            selected,
            PathBuf::from(env.get("STELLAR_AGENT_ACCEPTANCE_CLI").unwrap())
                .canonicalize()
                .unwrap()
        );
        env.put("STELLAR_AGENT_ACCEPTANCE_CLI", "/absent/wrong-child");
        assert_eq!(
            platform::selected_binary(&env, &binary())
                .unwrap_err()
                .category,
            "executable_mismatch"
        );
        return;
    }
    let root = StateSandbox::new().unwrap();
    let cli = root.path().join(CLI_BINARY);
    let harness = root.path().join("platform-provisioning");
    std::fs::copy(binary(), &cli).unwrap();
    std::fs::copy(std::env::current_exe().unwrap(), &harness).unwrap();
    let digest =
        |path| stellar_agent_core::hex::encode(&Sha256::digest(std::fs::read(path).unwrap()));
    let manifest = json!({"schema":1,"revision":"a".repeat(40),"mainnet_write":stellar_agent_core::build_info::MAINNET_WRITE,"target":format!("{}-unknown-linux-gnu",std::env::consts::ARCH),"test_features":["live-platform-keyring","test-helpers","testnet-acceptance"],"share":"","filter":"","selected":true,"cli":{"path":CLI_BINARY,"sha256":digest(&cli)},"harness":{"path":"platform-provisioning","sha256":digest(&harness)}});
    std::fs::write(root.path().join("manifest.json"), manifest.to_string()).unwrap();
    let output = filtered_command(&harness)
        .args(["platform_prebuilt_resolves_relocated_child", "--exact"])
        .env(CHILD, "yes")
        .env("STELLAR_AGENT_ACCEPTANCE_BUNDLE", root.path())
        .env("STELLAR_AGENT_ACCEPTANCE_CLI", &cli)
        .env("SHARE", "")
        .env("FILTER", "")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
}

fn assert_clean(bytes: &[u8]) {
    for identities in [[11, 12], [21, 22], [23, 24], [25, 25]] {
        let seeds = Identities::from_bytes([identities[0]; 32], [identities[1]; 32]);
        for secret in [seeds.owner.as_bytes(), seeds.signer.as_bytes()] {
            assert!(
                !bytes.windows(secret.len()).any(|part| part == secret),
                "generated seed escaped"
            );
        }
    }
    let text = String::from_utf8_lossy(bytes);
    for marker in ["-----BEGIN", "PRIVATE KEY", "CERTIFICATE"] {
        assert!(!text.contains(marker), "generated material marker escaped");
    }
}
fn scan(root: &Path) {
    for item in std::fs::read_dir(root).unwrap() {
        let item = item.unwrap();
        let path = item.path();
        if item.file_type().unwrap().is_dir() {
            scan(&path);
        } else if path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|name| name.ends_with(".lock"))
        {
            assert_eq!(
                item.metadata().unwrap().len(),
                0,
                "lock file carries no secret bytes: {}",
                path.display()
            );
        } else {
            assert_clean(&std::fs::read(&path).unwrap());
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn platform_attempts_are_owned_redacted_and_truthful() {
    const HELPER: &str = "OFFLINE_PLATFORM_HELPER";
    if let Ok(mode) = std::env::var(HELPER) {
        use std::io::{Read as _, Write as _};
        match mode.as_str() {
            "fail-sentinel" => {
                let _ = std::io::stdout().write_all(b"offline-seed-sentinel\n");
                let _ = std::io::stderr().write_all(b"offline-url-sentinel\n");
                let _ = std::io::stdout().flush();
                let _ = std::io::stderr().flush();
                std::process::exit(1);
            }
            "echo-stdin" => {
                let mut buf = Vec::new();
                std::io::stdin().read_to_end(&mut buf).unwrap();
                let mut stdout = std::io::stdout().lock();
                let _ = stdout.write_all(&buf);
                let _ = stdout.flush();
                std::process::exit(0);
            }
            "sleep" => {
                std::thread::sleep(std::time::Duration::from_secs(2));
                std::process::exit(0);
            }
            other => panic!("unknown helper mode: {other}"),
        }
    }
    const CHILD: &str = "OFFLINE_PLATFORM_REDACTION";
    if std::env::var_os(CHILD).is_none() {
        let output = filtered_command(std::env::current_exe().unwrap())
            .args([
                "platform_attempts_are_owned_redacted_and_truthful",
                "--exact",
                "--nocapture",
            ])
            .env(CHILD, "yes")
            .output()
            .unwrap();
        assert_clean(&output.stdout);
        assert_clean(&output.stderr);
        assert!(
            output.status.success(),
            "redaction child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        return;
    }
    let home = StateSandbox::temporary().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let _store = DefaultStoreGuard::install(keyring_core::mock::Store::new().unwrap());
    let name = "acceptance-owned";
    let signer = KeyringEntryRef::default_signer(name);
    let nonce = KeyringEntryRef::default_nonce(name);
    let profile = Profile::builder_testnet_named(
        name,
        &signer.service,
        &signer.account,
        &nonce.service,
        &nonce.account,
    )
    .build();
    let coordinates = platform::coordinates(&profile, name, "offline-signer-public");
    let companions =
        stellar_agent_core::audit_log::tip_anchor::AuditKeyringEntries::for_path_digest(
            &profile.audit_log_hash_chain_key_id,
            &stellar_agent_core::audit_log::log_path_sha256(&profile.audit_log_path),
        );
    for expected in [
        companions.tip_anchor,
        companions.reanchor_counter,
        companions.outbox_state,
        companions.carrier_record,
        KeyringEntryRef::new(
            &profile.policy_window_state_key_id.service,
            stellar_agent_core::profile::schema::generation_account(
                &profile.policy_window_state_key_id.account,
            ),
        ),
    ] {
        assert!(
            coordinates.contains(&expected),
            "all cleanup companions registered"
        );
    }
    let unrelated = KeyringEntryRef::default_nonce("unrelated");
    let other = keyring_core::Entry::new(&unrelated.service, &unrelated.account).unwrap();
    other.set_password("unchanged").unwrap();
    let mut owned = OwnedEntries::new();
    assert!(owned.register(unrelated).is_err());
    for entry in &coordinates {
        owned.register(entry.clone()).unwrap();
        keyring_core::Entry::new(&entry.service, &entry.account)
            .unwrap()
            .set_password("offline-sentinel")
            .unwrap();
    }
    owned.cleanup().unwrap();
    for entry in coordinates {
        assert!(matches!(
            keyring_core::Entry::new(&entry.service, &entry.account)
                .unwrap()
                .get_password(),
            Err(keyring_core::Error::NoEntry)
        ));
    }
    assert_eq!(other.get_password().unwrap(), "unchanged");
    let mut env = Env::new();
    env.put(
        platform::PLATFORM,
        "private-sentinel https://secret.invalid/rpc nonce-sentinel",
    );
    let diagnostic = format!("{:?}", env.inputs().err().unwrap());
    for secret in [
        "private-sentinel",
        "https://secret.invalid/rpc",
        "nonce-sentinel",
    ] {
        assert!(!diagnostic.contains(secret));
    }
    let coordinate = KeyringEntryRef::default_nonce("acceptance-drop");
    {
        let mut owned = OwnedEntries::new();
        owned.register(coordinate.clone()).unwrap();
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password("temporary")
            .unwrap();
    }
    assert!(matches!(
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .get_password(),
        Err(keyring_core::Error::NoEntry)
    ));
    let coordinates = platform::coordinates(&profile, name, "offline-signer-public");
    for failed in 0..coordinates.len() {
        let (_guard, trace) = offline_store("delete", failed + 1);
        let mut owned = OwnedEntries::new();
        for coordinate in &coordinates {
            owned.register(coordinate.clone()).unwrap();
            keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                .unwrap()
                .set_password("offline-value")
                .unwrap();
        }
        let error = owned.cleanup().unwrap_err();
        assert_eq!(
            error.field, "cleanup",
            "individual cleanup failure {failed}"
        );
        assert!(error.cleanup_failed);
        drop(owned);
        assert_eq!(
            trace
                .lock()
                .unwrap()
                .calls
                .iter()
                .filter(|&&call| call == "delete")
                .count(),
            failed + 1,
            "cleanup and Drop stop deleting state after the first failure"
        );
        for (index, coordinate) in coordinates.iter().enumerate() {
            let value = keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                .unwrap()
                .get_secret();
            if index < failed {
                assert!(matches!(value, Err(keyring_core::Error::NoEntry)));
            } else {
                assert_eq!(value.unwrap(), b"offline-value");
            }
        }
    }
    for boundary in 0..coordinates.len() {
        let (_guard, _trace) = offline_store("", 0);
        let result = std::panic::catch_unwind(|| {
            let mut owned = OwnedEntries::new();
            for coordinate in &coordinates[..=boundary] {
                owned.register(coordinate.clone()).unwrap();
                keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                    .unwrap()
                    .set_password("offline-value")
                    .unwrap();
            }
            panic!("offline creation boundary unwind");
        });
        assert!(result.is_err());
        for coordinate in &coordinates {
            assert!(matches!(
                keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                    .unwrap()
                    .get_secret(),
                Err(keyring_core::Error::NoEntry)
            ));
        }
    }
    let helper_command = |mode: &str| {
        let mut command = filtered_command(std::env::current_exe().unwrap());
        command
            .args([
                "platform_attempts_are_owned_redacted_and_truthful",
                "--exact",
                "--nocapture",
            ])
            .env(HELPER, mode);
        command
    };
    let mut command = helper_command("fail-sentinel");
    let error = platform::execute_owned(
        &mut command,
        "offline-child",
        || false,
        std::time::Duration::from_secs(5),
        None,
    )
    .unwrap_err();
    assert_eq!(error.category, "ceremony_failed");
    assert!(!format!("{error:?}").contains("sentinel"));
    let mut command = helper_command("echo-stdin");
    let echoed = platform::execute_owned(
        &mut command,
        "offline-child",
        || false,
        std::time::Duration::from_secs(5),
        Some("offline-stdin-sentinel"),
    )
    .unwrap();
    assert_eq!(
        echoed.as_slice(),
        b"\nrunning 1 test\noffline-stdin-sentinel"
    );
    for cancel in [false, true] {
        let mut command = helper_command("sleep");
        let error = platform::execute_owned(
            &mut command,
            "offline-child",
            || cancel,
            std::time::Duration::ZERO,
            None,
        )
        .unwrap_err();
        assert_eq!(error.category, "cancelled_or_timed_out");
    }
    let mut command = filtered_command("offline-missing-executable");
    assert_eq!(
        platform::execute_owned(
            &mut command,
            "offline-child",
            || false,
            std::time::Duration::from_secs(1),
            None
        )
        .unwrap_err()
        .category,
        "spawn_failed"
    );
    let start = std::time::Instant::now();
    let unwind = std::panic::catch_unwind(|| {
        let mut command = filtered_command("python3");
        command.args(["-c", "import time; time.sleep(2)"]);
        let _ = platform::execute_owned(
            &mut command,
            "offline-child",
            || panic!("offline cancellation unwind"),
            std::time::Duration::from_secs(5),
            None,
        );
    });
    assert!(unwind.is_err());
    assert!(
        start.elapsed() < std::time::Duration::from_secs(1),
        "unwind stops the child before joining its readers"
    );
    let _clean = clear_ambient_wallet_vars();
    let server = rpc("").await;
    let _store = DefaultStoreGuard::cleared();
    let factory = Factory {
        transport: Some(server.uri()),
        ..Factory::default()
    };

    let (root, _) = platform::stage_attempt(&signed_env(), &factory, binary(), true)
        .await
        .unwrap();
    scan(root.paths().root());
    drop(root);

    for (identities, panics) in [([21, 22], false), ([23, 24], true), ([25, 25], false)] {
        let home = StateSandbox::temporary().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let adapter = RefusingAdapter {
            identities: Some(identities),
            panics,
            ..RefusingAdapter::default()
        };
        let error = platform::run(&Env::new(), &factory, &adapter, binary(), true, home.path())
            .await
            .unwrap_err();
        let entry = platform::EntryFailure::from(error);
        let rendered = serde_json::to_string(&entry).unwrap();
        assert_eq!(
            (entry.field.as_str(), entry.category.as_str()),
            if identities[0] == identities[1] {
                ("seed", "distinct_identities_required")
            } else if panics {
                ("attempt", "unwind")
            } else {
                ("init", "offline_refused")
            }
        );
        assert_clean(rendered.as_bytes());
        scan(home.path());
    }
}

#[tokio::test]
#[serial_test::serial]
async fn platform_worker_composes_cleanup_and_offline_evidence() {
    const CHILD: &str = "OFFLINE_WORKER_REDACTION";
    if std::env::var_os(CHILD).is_none() {
        let output = filtered_command(std::env::current_exe().unwrap())
            .args([
                "platform_worker_composes_cleanup_and_offline_evidence",
                "--exact",
                "--nocapture",
            ])
            .env(CHILD, "yes")
            .output()
            .unwrap();
        assert_clean(&output.stdout);
        assert_clean(&output.stderr);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        return;
    }
    struct OfflinePlatformWorker {
        transport: String,
        names: RefCell<Vec<String>>,
        fault: Arc<Mutex<Fault>>,
        cleanup_failure: bool,
        work_failure: bool,
        before_cleanup: RefCell<Vec<(KeyringEntryRef, Option<[u8; 32]>)>>,
        generations: Cell<usize>,
    }
    impl OfflinePlatformWorker {
        fn record_entries(&self, profile: &Profile) {
            let public = stellar_strkey::ed25519::PublicKey(
                ed25519_dalek::SigningKey::from_bytes(&[12; 32])
                    .verifying_key()
                    .to_bytes(),
            )
            .to_string();
            let name = self.names.borrow().last().unwrap().clone();
            *self.before_cleanup.borrow_mut() = platform::coordinates(profile, &name, &public)
                .into_iter()
                .map(|coordinate| {
                    let digest = entry_digest(&coordinate);
                    (coordinate, digest)
                })
                .collect();
        }
    }
    fn entry_digest(coordinate: &KeyringEntryRef) -> Option<[u8; 32]> {
        use sha2::{Digest, Sha256};
        match keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .get_secret()
        {
            Ok(value) => Some(Sha256::digest(&*Zeroizing::new(value)).into()),
            Err(keyring_core::Error::NoEntry) => None,
            Err(_) => panic!("offline entry unreadable"),
        }
    }
    impl Adapter for OfflinePlatformWorker {
        fn initialize(&self) -> Result<(), Refusal> {
            keyring_core::set_default_store(Arc::new(OfflineStore {
                inner: keyring_core::mock::Store::new().unwrap(),
                fault: self.fault.clone(),
            }));
            Ok(())
        }
        fn command(&self, _: &Path, _: &Path) -> Result<Command, Refusal> {
            unreachable!()
        }
        fn grant(&self) -> &str {
            "offline-grant"
        }
        fn generate_identities(&self) -> Result<Identities, Refusal> {
            self.generations.set(self.generations.get() + 1);
            Ok(fixed_identities())
        }
        fn cancelled(&self) -> bool {
            // The final cancellation check observes readiness writes before cleanup.
            if let Some(name) = self.names.borrow().last() {
                self.record_entries(&loader::load(name, None).unwrap());
            }
            false
        }
        fn primary(&self, profile: &Profile) -> Result<StellarRpcClient, Refusal> {
            if self.cleanup_failure {
                *self.fault.lock().unwrap() = Fault {
                    operation: "delete",
                    occurrence: 1,
                    ..Fault::default()
                };
            }
            NetworkContext::new(Caip2::Testnet, profile.rpc_url.clone())
                .with_test_transport_routes(&[(
                    provider_host(&profile.rpc_url).unwrap().as_str(),
                    &self.transport,
                )])
                .primary_client()
                .map_err(|_| platform::refused("client", "offline_failed"))
        }
        fn invoke(
            &self,
            context: &ChildContext<'_>,
            stage: &'static str,
            args: &[String],
            _: Option<(&str, &str)>,
            input: Option<&str>,
        ) -> Result<serde_json::Value, Refusal> {
            if stage == "init" || stage == "oracle_configuration" {
                if stage == "init" {
                    self.names.borrow_mut().push(args[3].clone());
                }
                platform::execute_offline_stage(context, stage, args, input)?;
            }
            if stage == "audit_key" {
                let name = self.names.borrow().last().unwrap().clone();
                let profile = loader::load(&name, None).unwrap();
                let fixture =
                    ProtectedConsentFixture::with_profile(&name, |value| *value = profile.clone());
                let mut body: toml_edit::DocumentMut = fixture
                    .policy_body(2, &[&fixture_authenticator()])
                    .replace(
                        stellar_agent_core::approval::protected_fixtures::ENDPOINT_HOST,
                        "primary.example.invalid",
                    )
                    .parse()
                    .unwrap();
                body["protections"] = body.remove("mainnet").unwrap();
                Env::new()
                    .inputs()
                    .unwrap()
                    .configure_policy(&mut body)
                    .unwrap();
                fixture.write_signed(&body.to_string());
                fn copy_files(source: &Path, destination: &Path) {
                    std::fs::create_dir_all(destination).unwrap();
                    for entry in std::fs::read_dir(source).unwrap() {
                        let entry = entry.unwrap();
                        let target = destination.join(entry.file_name());
                        if entry.file_type().unwrap().is_dir() {
                            copy_files(&entry.path(), &target);
                        } else {
                            std::fs::copy(entry.path(), target).unwrap();
                        }
                    }
                }
                copy_files(fixture.home(), context.home);
                drop(fixture);
                let inner = keyring_core::get_default_store().unwrap();
                keyring_core::set_default_store(Arc::new(OfflineStore {
                    inner,
                    fault: self.fault.clone(),
                }));
                stellar_agent_network::keyring::rotate_keyring_secret_32(
                    &profile.audit_log_hash_chain_key_id.service,
                    &profile.audit_log_hash_chain_key_id.account,
                )
                .unwrap();
            }
            if stage == "check" {
                if self.work_failure {
                    let name = self.names.borrow().last().unwrap().clone();
                    self.record_entries(&loader::load(&name, None).unwrap());
                    *self.fault.lock().unwrap() = Fault {
                        operation: "delete",
                        occurrence: 1,
                        ..Fault::default()
                    };
                    return Err(platform::refused("check", "offline_refused"));
                }
                return Ok(passed_check());
            }
            Ok(serde_json::Value::Null)
        }
    }
    let _clean = clear_ambient_wallet_vars();
    let server = rpc("").await;
    let _store = DefaultStoreGuard::cleared();
    let factory = Factory {
        transport: Some(server.uri()),
        ..Factory::default()
    };
    let mut names = Vec::new();
    for (cleanup_failure, work_failure) in
        [(false, false), (true, false), (true, true), (false, false)]
    {
        let home = StateSandbox::temporary().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let adapter = OfflinePlatformWorker {
            transport: server.uri(),
            names: RefCell::new(Vec::new()),
            fault: Arc::new(Mutex::new(Fault::default())),
            cleanup_failure,
            work_failure,
            before_cleanup: RefCell::new(Vec::new()),
            generations: Cell::new(0),
        };
        let result =
            platform::run(&Env::new(), &factory, &adapter, binary(), true, home.path()).await;
        assert_eq!(adapter.generations.get(), 1, "one generation per worker");
        if cleanup_failure {
            let error = result.unwrap_err();
            assert!(error.cleanup_failed);
            assert_eq!(error.field, if work_failure { "check" } else { "cleanup" });
        } else {
            let report = result.unwrap();
            assert_clean(&serde_json::to_vec(&report).unwrap());
            scan(home.path());
            assert_eq!(report["evidence"], "platform-provisioning-offline");
            assert_eq!(report["cleanup"], "passed");
            assert_eq!(report["signed_installation"], "passed");
            assert_eq!(report["readiness"], "passed");
        }
        let name = adapter.names.borrow()[0].clone();
        assert!(!names.contains(&name), "retry owns a fresh namespace");
        let before = adapter.before_cleanup.borrow();
        assert!(before.iter().any(|(_, digest)| digest.is_some()));
        if cleanup_failure {
            assert_eq!(
                adapter
                    .fault
                    .lock()
                    .unwrap()
                    .calls
                    .iter()
                    .filter(|&&call| call == "delete")
                    .count(),
                1,
                "cleanup and Drop stop at the first failed deletion"
            );
        }
        for (coordinate, digest) in before.iter() {
            if cleanup_failure {
                // The first deletion fails on the roundtrip entry, before these entries.
                assert_eq!(
                    entry_digest(coordinate),
                    *digest,
                    "failed cleanup retains state"
                );
            } else {
                assert!(matches!(
                    keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                        .unwrap()
                        .get_secret(),
                    Err(keyring_core::Error::NoEntry)
                ));
            }
        }
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(&name);
        names.push(name);
    }
    if let Some(path) = std::env::var_os("OFFLINE_WORKER_NAMES") {
        std::fs::write(path, serde_json::to_vec(&names).unwrap()).unwrap();
    }
}

#[tokio::test]
#[serial_test::serial]
async fn platform_stage_panic_is_primary_failure_and_clean_cleanup_removes_state() {
    struct Panicking {
        name: RefCell<Option<String>>,
    }
    impl Adapter for Panicking {
        fn initialize(&self) -> Result<(), Refusal> {
            keyring_core::set_default_store(Arc::new(OfflineStore {
                inner: keyring_core::mock::Store::new().unwrap(),
                fault: Arc::new(Mutex::new(Fault::default())),
            }));
            Ok(())
        }
        fn command(&self, _: &Path, _: &Path) -> Result<Command, Refusal> {
            unreachable!()
        }
        fn grant(&self) -> &str {
            "offline-grant"
        }
        fn primary(&self, _: &Profile) -> Result<StellarRpcClient, Refusal> {
            unreachable!()
        }
        fn invoke(
            &self,
            _: &ChildContext<'_>,
            stage: &'static str,
            args: &[String],
            _: Option<(&str, &str)>,
            _: Option<&str>,
        ) -> Result<serde_json::Value, Refusal> {
            if stage == "init" {
                // The attempt owns this entry; the stage writes it and then panics.
                let coordinate = KeyringEntryRef::default_nonce(&format!("{}-roundtrip", args[3]));
                keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                    .unwrap()
                    .set_password("owned-by-attempt")
                    .unwrap();
                *self.name.borrow_mut() = Some(args[3].clone());
                panic!("offline platform stage unwind");
            }
            Ok(serde_json::Value::Null)
        }
    }
    let _clean = clear_ambient_wallet_vars();
    let server = rpc("").await;
    let _store = DefaultStoreGuard::cleared();
    let factory = Factory {
        transport: Some(server.uri()),
        ..Factory::default()
    };
    let home = StateSandbox::temporary().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let adapter = Panicking {
        name: RefCell::new(None),
    };
    let error = platform::run(&Env::new(), &factory, &adapter, binary(), true, home.path())
        .await
        .unwrap_err();
    assert_eq!((error.field, error.category), ("attempt", "unwind"));
    assert!(
        !error.cleanup_failed,
        "a stage panic is a primary failure, not a cleanup failure"
    );
    let name = adapter.name.borrow().clone().expect("the init stage ran");
    let coordinate = KeyringEntryRef::default_nonce(&format!("{name}-roundtrip"));
    assert!(
        matches!(
            keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                .unwrap()
                .get_secret(),
            Err(keyring_core::Error::NoEntry)
        ),
        "a clean cleanup after a stage panic removes owned keyring state"
    );
}

#[test]
#[serial_test::parallel]
fn platform_concurrent_workers_keep_distinct_ownership() {
    let home = StateSandbox::new().unwrap();
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..2)
            .map(|index| {
                let path = home.path().join(format!("worker-{index}.json"));
                scope.spawn(move || {
                    let mut command = filtered_command(std::env::current_exe().unwrap());
                    command
                        .args([
                            "platform_worker_composes_cleanup_and_offline_evidence",
                            "--exact",
                        ])
                        .env("OFFLINE_WORKER_NAMES", &path);
                    let output = platform::execute_owned(
                        &mut command,
                        "offline_worker",
                        || false,
                        std::time::Duration::from_secs(90),
                        None,
                    )
                    .unwrap();
                    assert!(String::from_utf8_lossy(&output).contains("1 passed; 0 failed"));
                    serde_json::from_slice::<Vec<String>>(&std::fs::read(path).unwrap()).unwrap()
                })
            })
            .collect();
        let names: Vec<_> = workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect();
        assert_eq!(names.len(), 8);
        assert_eq!(
            names
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            8
        );
    });
}

#[test]
#[serial_test::serial]
fn platform_check_snapshot_covers_files_and_coordinates() {
    let fixture = ProtectedConsentFixture::on_chain("acceptance-snapshot", Caip2::Testnet);
    let snapshot = || {
        platform::installation_state(
            fixture.home(),
            fixture.profile(),
            fixture.name(),
            "offline-public",
        )
    };
    let before = snapshot().unwrap();
    assert!(snapshot().unwrap() == before);
    let path = fixture.home().join("nested/state");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"first").unwrap();
    assert!(snapshot().unwrap() != before);
    let first = snapshot().unwrap();
    std::fs::write(&path, b"second").unwrap();
    assert!(snapshot().unwrap() != first);
    std::fs::remove_file(&path).unwrap();
    assert!(snapshot().unwrap() == before);
    let coordinate = &fixture.profile().mcp_nonce_key_alias;
    let entry = keyring_core::Entry::new(&coordinate.service, &coordinate.account).unwrap();
    entry.set_password("offline-value").unwrap();
    assert!(snapshot().unwrap() != before);
    let first_entry = snapshot().unwrap();
    entry.set_password("different-offline-value").unwrap();
    assert!(snapshot().unwrap() != first_entry);
    entry.delete_credential().unwrap();
    assert!(snapshot().unwrap() == before);
    for operation in ["build", "read-error"] {
        let store = keyring_core::get_default_store().unwrap();
        let guard = DefaultStoreGuard::install(Arc::new(OfflineStore {
            inner: store,
            fault: Arc::new(Mutex::new(Fault {
                operation,
                occurrence: 1,
                ..Fault::default()
            })),
        }));
        assert_eq!(snapshot().err().unwrap().category, "state_unavailable");
        drop(guard);
    }
    assert_eq!(
        platform::installation_state(
            &fixture.home().join("absent"),
            fixture.profile(),
            fixture.name(),
            "offline-public"
        )
        .err()
        .unwrap()
        .category,
        "state_unavailable"
    );
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(fixture.policy_path(), &path).unwrap();
        assert_eq!(snapshot().err().unwrap().category, "state_unavailable");
    }
}

#[test]
#[serial_test::parallel]
fn platform_attempt_runner_resolves_without_caller_cwd() {
    let outside = tempfile::tempdir().unwrap();
    let expected = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.github/scripts/run-testnet-attempt.sh")
        .canonicalize()
        .unwrap();
    let from_outside =
        platform::attempt_runner(Path::new(env!("CARGO_MANIFEST_DIR")), Some(outside.path()))
            .unwrap();
    assert_eq!(from_outside.canonicalize().unwrap(), expected);
    let without_cwd =
        platform::attempt_runner(Path::new(env!("CARGO_MANIFEST_DIR")), None).unwrap();
    assert_eq!(without_cwd.canonicalize().unwrap(), expected);

    let relocated = tempfile::tempdir().unwrap();
    let script = relocated
        .path()
        .join(".github/scripts/run-testnet-attempt.sh");
    std::fs::create_dir_all(script.parent().unwrap()).unwrap();
    std::fs::write(&script, "#!/usr/bin/env bash\n").unwrap();
    let nested = relocated.path().join("nested/dir");
    std::fs::create_dir_all(&nested).unwrap();
    let from_cwd = platform::attempt_runner(
        &outside
            .path()
            .join("absent-compile-host/crates/stellar-agent-cli"),
        Some(&nested),
    )
    .unwrap();
    assert_eq!(
        from_cwd.canonicalize().unwrap(),
        script.canonicalize().unwrap()
    );

    let missing = platform::attempt_runner(
        &outside
            .path()
            .join("absent-compile-host/crates/stellar-agent-cli"),
        Some(outside.path()),
    )
    .unwrap_err();
    assert_eq!(
        (missing.field, missing.category),
        ("setup", "runner_missing")
    );
}
