//! Offline assertions use fictitious operators and routed RPC transports.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]
#[path = "acceptance/providers.rs"]
mod providers;

use providers::{ClientFactory, Environment, Refusal};
use serde_json::json;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    ffi::OsString,
    time::Duration,
};
use stellar_agent_core::{
    error::{NetworkError, WalletError},
    profile::{
        caip2::Caip2,
        schema::{ProviderRole, RpcCredentialPlacement, provider_host},
    },
};
use stellar_agent_network::{NetworkContext, StellarRpcClient};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};
use zeroize::Zeroizing;

const NAMES: [&str; 3] = ["primary", "secondary", "oracle"];
const URLS: [&str; 3] = [
    "https://primary.example.invalid/rpc",
    "https://secondary.example.invalid/rpc",
    "https://oracle.example.invalid/rpc",
];

fn manifest() -> String {
    let mut text = String::from(
        "schema = 1\nenvironment = 'offline-maintained'\nconfiguration = 'offline-revision-1'\nchain = 'stellar:testnet'\npairwise_independent = true\n\
        [platform]\nreference = 'offline-platform-setup'\nno_secret = true\nsecret_refs = []\n\
        [remote]\norigin = 'https://approve.example.invalid'\nrp = 'approve.example.invalid'\nreference = 'offline-signed-origin'\n\
        [remote.tls]\nreference = 'offline-tls-setup'\nno_secret = false\nsecret_refs = ['OFFLINE_TLS_REFERENCE']\n",
    );
    for (index, role) in NAMES.iter().enumerate() {
        text.push_str(&format!("[{role}]\nurl = '{}'\nhost = '{role}.example.invalid'\noperator = 'Fictitious {role}'\n", URLS[index]));
        if index != 0 {
            text.push_str("independent_of_primary = true\n");
        }
        text.push_str(&format!("[{role}.authentication]\nmode = 'public'\n"));
    }
    text
}
struct Env {
    values: BTreeMap<String, OsString>,
    secret_reads: Cell<usize>,
}
impl Env {
    fn new(text: &str) -> Self {
        Self {
            values: [
                (providers::MANIFEST.into(), text.into()),
                (providers::ENVIRONMENT.into(), "offline-maintained".into()),
            ]
            .into(),
            secret_reads: Cell::new(0),
        }
    }
    fn put(&mut self, slot: &str, value: &str) {
        self.values.insert(slot.into(), value.into());
    }
}
impl Environment for Env {
    fn get(&self, name: &str) -> Result<String, std::env::VarError> {
        if name.ends_with("_CREDENTIAL") {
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
#[derive(Default)]
struct Factory {
    calls: RefCell<Vec<String>>,
    transport: Option<String>,
    transports: Option<[String; 3]>,
    swap: bool,
}
impl ClientFactory for Factory {
    fn create(
        &self,
        role: ProviderRole,
        url: &str,
        credential: Option<(&RpcCredentialPlacement, Zeroizing<String>)>,
    ) -> Result<StellarRpcClient, WalletError> {
        self.calls.borrow_mut().push(role.as_str().into());
        assert!(credential.is_none(), "routed fixtures carry no credential");
        let transport = self
            .transports
            .as_ref()
            .map(|routes| {
                &routes[NAMES
                    .iter()
                    .position(|name| *name == role.as_str())
                    .unwrap()]
            })
            .or(self.transport.as_ref());
        match transport {
            Some(transport) => {
                let advertised = if self.swap {
                    "https://swapped.example.invalid"
                } else {
                    url
                };
                NetworkContext::new(Caip2::Testnet, advertised.into())
                    .with_test_transport_routes(&[(
                        provider_host(advertised).unwrap().as_str(),
                        transport,
                    )])
                    .primary_client()
            }
            None => Err(NetworkError::EndpointIdentityUnavailable {
                url: "redacted".into(),
            }
            .into()),
        }
    }
}
async fn early(env: &Env) -> Refusal {
    let constructions = stellar_agent_network::client::constructions_on_this_thread();
    let sends = stellar_agent_network::client::send_attempts_on_this_thread();
    let factory = Factory::default();
    let result = providers::preflight(env, &factory).await.unwrap_err();
    assert_eq!(
        env.secret_reads.get(),
        0,
        "refusal must precede credential resolution"
    );
    assert!(
        factory.calls.borrow().is_empty(),
        "refusal must precede clients"
    );
    assert_eq!(
        stellar_agent_network::client::constructions_on_this_thread(),
        constructions
    );
    assert_eq!(
        stellar_agent_network::client::send_attempts_on_this_thread(),
        sends
    );
    let rendered = format!("{result:?}");
    for secret in ["SENTINEL", "https://", "%53ENTINEL", "secret_value"] {
        assert!(!rendered.contains(secret));
    }
    result
}
fn credential(text: &str, index: usize, placement: &str) -> String {
    text.replace(&format!("[{}.authentication]\nmode = 'public'", NAMES[index]),
        &format!("[{}.authentication]\nmode = 'credential'\nsecret_ref = 'OFFLINE_{}'\nplacement = {{ {placement} }}", NAMES[index], index))
}

#[derive(Debug)]
struct RefuseKeyring;
impl keyring_core::api::CredentialStoreApi for RefuseKeyring {
    fn vendor(&self) -> String {
        "provider-test".into()
    }
    fn id(&self) -> String {
        "provider-test".into()
    }
    fn build(
        &self,
        _: &str,
        _: &str,
        _: Option<&std::collections::HashMap<&str, &str>>,
    ) -> keyring_core::Result<keyring_core::Entry> {
        panic!("provider preflight must not access the keyring")
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

struct WalletEffects {
    sandbox: stellar_agent_test_support::sandbox::StateSandbox,
    entries: Vec<OsString>,
    _home: stellar_agent_test_support::StellarAgentHomeGuard,
    _trace: stellar_agent_test_support::env_guard::ScopedEnvVar,
    _store: stellar_agent_test_support::keyring_mock::DefaultStoreGuard,
}
impl WalletEffects {
    fn new() -> Self {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let trace = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
            "STELLAR_AGENT_TEST_INIT_TRACE",
            Some(sandbox.path().join("init-trace").as_os_str()),
        );
        let entries = Self::entries(sandbox.path());
        Self {
            sandbox,
            entries,
            _home: home,
            _trace: trace,
            _store: stellar_agent_test_support::keyring_mock::DefaultStoreGuard::install(
                std::sync::Arc::new(RefuseKeyring),
            ),
        }
    }
    fn entries(path: &std::path::Path) -> Vec<OsString> {
        let mut entries: Vec<_> = std::fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        entries.sort();
        entries
    }
    fn assert_untouched(&self) {
        assert_eq!(Self::entries(self.sandbox.path()), self.entries);
        assert!(
            keyring_core::get_default_store()
                .unwrap()
                .as_any()
                .is::<RefuseKeyring>(),
            "provider preflight must not replace the keyring store"
        );
    }
}

#[tokio::test]
#[serial_test::serial]
async fn acceptance_manifest_requires_complete_inputs_before_effects() {
    let effects = WalletEffects::new();
    let valid = manifest();
    for slot in [providers::MANIFEST, providers::ENVIRONMENT] {
        let mut env = Env::new(&valid);
        env.values.remove(slot);
        assert_eq!(early(&env).await.category, "missing_or_non_unicode");
        env.put(slot, "");
        assert_eq!(early(&env).await.category, "empty");
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            env.values
                .insert(slot.into(), OsString::from_vec(vec![255]));
            assert_eq!(early(&env).await.category, "missing_or_non_unicode");
        }
    }
    for (from, to, field, category) in [
        ("schema = 1", "schema = 2", "schema", "unsupported"),
        (
            "schema = 1",
            "schema = 1\nschema = 1",
            "manifest",
            "invalid_schema",
        ),
        ("schema = 1", "schema = [", "manifest", "invalid_schema"),
        (
            "schema = 1",
            "schema = 1\nSENTINEL_secret_value = 'SENTINEL'",
            "manifest",
            "invalid_schema",
        ),
        (
            "stellar:testnet",
            "stellar:mainnet",
            "chain",
            "actual_testnet_required",
        ),
        (
            "stellar:testnet",
            "stellar:futurenet",
            "chain",
            "actual_testnet_required",
        ),
        (
            "stellar:testnet",
            "standard",
            "chain",
            "actual_testnet_required",
        ),
        (
            "environment = 'offline-maintained'",
            "environment = ''",
            "environment",
            "invalid",
        ),
        (
            "environment = 'offline-maintained'",
            "environment = 'other'",
            "environment",
            "mismatch",
        ),
        (
            "configuration = 'offline-revision-1'",
            "configuration = ''",
            "configuration",
            "invalid",
        ),
        (
            "configuration = 'offline-revision-1'",
            "configuration = 'https://SENTINEL'",
            "configuration",
            "invalid",
        ),
        (
            "pairwise_independent = true",
            "pairwise_independent = false",
            "pairwise_independent",
            "attestation_required",
        ),
        (
            "no_secret = true",
            "no_secret = false",
            "platform",
            "incomplete_or_conflicting",
        ),
        (
            "secret_refs = []",
            "secret_refs = ['OFFLINE']",
            "platform",
            "incomplete_or_conflicting",
        ),
        (
            "reference = 'offline-platform-setup'",
            "reference = ''",
            "platform",
            "incomplete_or_conflicting",
        ),
        (
            "origin = 'https://approve.example.invalid'",
            "origin = ''",
            "remote",
            "incomplete_or_conflicting",
        ),
        (
            "rp = 'approve.example.invalid'",
            "rp = ''",
            "remote",
            "incomplete_or_conflicting",
        ),
        (
            "reference = 'offline-signed-origin'",
            "reference = ''",
            "remote",
            "incomplete_or_conflicting",
        ),
        (
            "reference = 'offline-tls-setup'",
            "reference = ''",
            "remote",
            "incomplete_or_conflicting",
        ),
        (
            "secret_refs = ['OFFLINE_TLS_REFERENCE']",
            "secret_refs = ['']",
            "remote",
            "incomplete_or_conflicting",
        ),
    ] {
        let result = early(&Env::new(&valid.replace(from, to))).await;
        assert_eq!(
            (result.field, result.category),
            (field, category),
            "case {field}/{category}"
        );
    }
    // Every required field and role is removed through actual inline TOML.
    let value: toml::Value = toml::from_str(&valid).unwrap();
    for field in [
        "schema",
        "environment",
        "configuration",
        "chain",
        "pairwise_independent",
        "primary",
        "secondary",
        "oracle",
        "platform",
        "remote",
    ] {
        let mut value = value.clone();
        value.as_table_mut().unwrap().remove(field);
        assert_eq!(
            early(&Env::new(&toml::to_string(&value).unwrap()))
                .await
                .category,
            "invalid_schema"
        );
    }
    for role in NAMES {
        for field in ["url", "host", "operator", "authentication"] {
            let mut value = value.clone();
            value[role].as_table_mut().unwrap().remove(field);
            assert_eq!(
                early(&Env::new(&toml::to_string(&value).unwrap()))
                    .await
                    .category,
                "invalid_schema"
            );
        }
    }
    for index in 0..3 {
        for slot in [providers::SLOTS[index].0, providers::SLOTS[index].1] {
            let mut env = Env::new(&valid);
            env.put(slot, "SENTINEL");
            assert_eq!(early(&env).await.category, "public_slot_present");
        }
        for placement in [
            "kind = 'header', name = 'host'",
            "kind = 'header', name = 'bad name'",
            "kind = 'query', name = 'bad name'",
        ] {
            let text = credential(&valid, index, placement);
            assert_eq!(early(&Env::new(&text)).await.field, "placement");
        }
        let text = credential(&valid, index, "kind = 'query', name = 'token'")
            .replace(URLS[index], &format!("{}?token=existing", URLS[index]));
        let error = early(&Env::new(&text)).await;
        assert_eq!(error.role, NAMES[index]);
        assert_eq!(error.category, "endpoint_placement_invalid");
        assert!(error.field.ends_with("placement.name"));
    }
    for table in [
        vec!["platform"],
        vec!["remote"],
        vec!["remote", "tls"],
        vec!["primary"],
        vec!["secondary"],
        vec!["oracle"],
    ] {
        let mut unknown = value.clone();
        let mut at = &mut unknown;
        for part in table {
            at = &mut at[part];
        }
        at.as_table_mut()
            .unwrap()
            .insert("SENTINEL_secret_value".into(), "SENTINEL".into());
        assert_eq!(
            early(&Env::new(&toml::to_string(&unknown).unwrap()))
                .await
                .category,
            "invalid_schema"
        );
    }
    for (table, fields) in [
        ("platform", &["reference", "no_secret", "secret_refs"][..]),
        ("remote", &["origin", "rp", "reference", "tls"][..]),
    ] {
        for field in fields {
            let mut missing = value.clone();
            missing[table].as_table_mut().unwrap().remove(*field);
            assert_eq!(
                early(&Env::new(&toml::to_string(&missing).unwrap()))
                    .await
                    .category,
                "invalid_schema"
            );
        }
    }
    for field in ["reference", "no_secret", "secret_refs"] {
        let mut missing = value.clone();
        missing["remote"]["tls"]
            .as_table_mut()
            .unwrap()
            .remove(field);
        assert_eq!(
            early(&Env::new(&toml::to_string(&missing).unwrap()))
                .await
                .category,
            "invalid_schema"
        );
    }
    for invalid in [" ", "nonascii-é", &"a".repeat(129)] {
        assert_eq!(
            early(&Env::new(&valid.replace("offline-maintained", invalid)))
                .await
                .category,
            "invalid"
        );
    }
    let primary_independence =
        valid.replace("[primary]", "[primary]\nindependent_of_primary = true");
    assert_eq!(
        early(&Env::new(&primary_independence)).await.category,
        "unexpected"
    );
    for (index, role) in NAMES.iter().enumerate() {
        let authenticated = credential(&valid, index, "kind = 'header', name = 'x-api-key'");
        let mut selected = Env::new(&authenticated);
        assert_eq!(early(&selected).await.category, "missing_or_non_unicode");
        selected.put(providers::SLOTS[index].0, "");
        assert_eq!(early(&selected).await.category, "empty");
        selected.put(providers::SLOTS[index].0, "wrong");
        assert_eq!(early(&selected).await.category, "mismatch");
        let empty_ref = authenticated.replace(
            &format!("secret_ref = 'OFFLINE_{index}'"),
            "secret_ref = ''",
        );
        assert_eq!(early(&Env::new(&empty_ref)).await.category, "empty");
        for extra in [
            "secret_ref = 'SENTINEL'",
            "placement = { kind = 'path' }",
            "credential_value = 'SENTINEL'",
        ] {
            let header = format!("[{role}.authentication]\nmode = 'public'");
            let invalid = valid.replace(&header, &format!("{header}\n{extra}"));
            assert_eq!(early(&Env::new(&invalid)).await.category, "invalid_schema");
        }
        for slot in [providers::SLOTS[index].0, providers::SLOTS[index].1] {
            let mut env = Env::new(&valid);
            env.put(slot, "");
            assert_eq!(early(&env).await.category, "public_slot_present");
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStringExt;
                env.values
                    .insert(slot.into(), OsString::from_vec(vec![255]));
                assert_eq!(early(&env).await.category, "public_slot_present");
            }
        }
    }
    let factory = Factory::default();
    let result = providers::preflight(&Env::new(&valid), &factory)
        .await
        .unwrap_err();
    assert_eq!(
        result.field, "client",
        "explicit public input reaches construction"
    );
    assert_eq!(*factory.calls.borrow(), ["primary"]);
    effects.assert_untouched();
}

#[tokio::test]
#[serial_test::serial]
async fn acceptance_requires_three_distinct_attested_operators() {
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        for (left, right) in [("Same", "Same"), ("\u{2003}ß\u{2003}", " ss ")] {
            let text = manifest()
                .replace(&format!("Fictitious {}", NAMES[a]), left)
                .replace(&format!("Fictitious {}", NAMES[b]), right);
            assert_eq!(early(&Env::new(&text)).await.role, NAMES[b]);
        }
    }
    for index in 0..3 {
        for (from, to) in [
            (format!("Fictitious {}", NAMES[index]), String::new()),
            (
                format!("host = '{}.example.invalid'", NAMES[index]),
                "host = 'wrong.example.invalid'".into(),
            ),
            (URLS[index].into(), URLS[index].replace("https:", "http:")),
            (
                URLS[index].into(),
                URLS[index].replace("https://", "https://SENTINEL@"),
            ),
        ] {
            assert_eq!(
                early(&Env::new(&manifest().replace(&from, &to))).await.role,
                NAMES[index]
            );
        }
    }
    for role in NAMES {
        let invalid = if role == "primary" {
            [Some(false), Some(true)]
        } else {
            [Some(false), None]
        };
        for independence in invalid {
            let mut value: toml::Value = toml::from_str(&manifest()).unwrap();
            let record = value[role].as_table_mut().unwrap();
            match independence {
                Some(value) => {
                    record.insert("independent_of_primary".into(), value.into());
                }
                None => {
                    record.remove("independent_of_primary");
                }
            }
            let error = early(&Env::new(&toml::to_string(&value).unwrap())).await;
            assert_eq!((error.role, error.field), (role, "independent_of_primary"));
            assert_eq!(
                error.category,
                if role == "primary" {
                    "unexpected"
                } else {
                    "attestation_required"
                }
            );
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn acceptance_requires_three_distinct_hosts() {
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        for suffix in ["/other", ":443/other?different=true", "./rpc"] {
            let text = manifest()
                .replace(
                    URLS[b],
                    &format!("https://{}.example.invalid{suffix}", NAMES[a]),
                )
                .replace(
                    &format!("host = '{}.example.invalid'", NAMES[b]),
                    &format!("host = '{}.example.invalid'", NAMES[a]),
                );
            assert_eq!(early(&Env::new(&text)).await.role, NAMES[b]);
        }
    }
}

struct NetworkReply {
    version: u32,
    passphrase: String,
}
impl Respond for NetworkReply {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let request: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(request["method"], "getNetwork");
        ResponseTemplate::new(200).set_body_json(json!({"jsonrpc":"2.0", "id":request["id"],
            "result":{"passphrase":self.passphrase, "protocolVersion":self.version, "friendbotUrl":""}}))
    }
}
async fn network(version: u32, passphrase: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::method("POST"))
        .respond_with(NetworkReply {
            version,
            passphrase: passphrase.into(),
        })
        .mount(&server)
        .await;
    server
}
fn routed(server: &MockServer) -> Factory {
    Factory {
        transport: Some(server.uri()),
        ..Factory::default()
    }
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn acceptance_probes_every_role_as_protected_testnet() {
    for version in [28, 29, 30, 31] {
        let server = network(version, Caip2::Testnet.network_passphrase()).await;
        let result = providers::preflight(&Env::new(&manifest()), &routed(&server)).await;
        assert_eq!(result.is_ok(), (29..=30).contains(&version));
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            if result.is_ok() { 3 } else { 1 }
        );
        if let Err(error) = result {
            assert_eq!(error.category, "network.unsupported_protocol_version");
        }
    }
    for phrase in [Caip2::Mainnet.network_passphrase(), "SENTINEL custom chain"] {
        let server = network(29, phrase).await;
        let error = providers::preflight(&Env::new(&manifest()), &routed(&server))
            .await
            .unwrap_err();
        assert_eq!(error.role, "primary");
        assert!(!format!("{error:?}").contains("SENTINEL"));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
    // Every role independently refuses identity defects; later roles see no requests.
    for (failing, name) in NAMES.iter().enumerate() {
        for bad in [
            json!({"passphrase": Caip2::Mainnet.network_passphrase(), "protocolVersion": 29}),
            json!({"passphrase": "SENTINEL custom chain", "protocolVersion": 29}),
            json!({"passphrase": Caip2::Testnet.network_passphrase()}),
            json!({"passphrase": Caip2::Testnet.network_passphrase(), "protocolVersion": "SENTINEL"}),
            json!({"passphrase": Caip2::Testnet.network_passphrase(), "protocolVersion": 28}),
            json!({"passphrase": Caip2::Testnet.network_passphrase(), "protocolVersion": 31}),
        ] {
            let servers = [
                MockServer::start().await,
                MockServer::start().await,
                MockServer::start().await,
            ];
            for (index, server) in servers.iter().enumerate() {
                let result = if index == failing {
                    bad.clone()
                } else {
                    json!({"passphrase": Caip2::Testnet.network_passphrase(), "protocolVersion": 29})
                };
                Mock::given(wiremock::matchers::method("POST"))
                    .respond_with(move |request: &Request| {
                        let body: serde_json::Value =
                            serde_json::from_slice(&request.body).unwrap();
                        assert_eq!(body["method"], "getNetwork");
                        ResponseTemplate::new(200).set_body_json(
                            json!({"jsonrpc": "2.0", "id": body["id"], "result": result}),
                        )
                    })
                    .mount(server)
                    .await;
            }
            let factory = Factory {
                transports: Some(servers.each_ref().map(MockServer::uri)),
                ..Factory::default()
            };
            let sends = stellar_agent_network::client::send_attempts_on_this_thread();
            let error = providers::preflight(&Env::new(&manifest()), &factory)
                .await
                .unwrap_err();
            assert_eq!(error.role, *name);
            assert!(!format!("{error:?}").contains("SENTINEL"));
            for (index, server) in servers.iter().enumerate() {
                assert_eq!(
                    server.received_requests().await.unwrap().len(),
                    usize::from(index <= failing)
                );
            }
            assert_eq!(
                stellar_agent_network::client::send_attempts_on_this_thread(),
                sends
            );
        }
    }
    for (failing, name) in NAMES.iter().enumerate() {
        let servers = [
            network(29, Caip2::Testnet.network_passphrase()).await,
            network(29, Caip2::Testnet.network_passphrase()).await,
            network(29, Caip2::Testnet.network_passphrase()).await,
        ];
        servers[failing].reset().await;
        Mock::given(wiremock::matchers::method("POST"))
            .respond_with(ResponseTemplate::new(503).set_body_string("SENTINEL unavailable"))
            .mount(&servers[failing])
            .await;
        let factory = Factory {
            transports: Some(servers.each_ref().map(MockServer::uri)),
            ..Factory::default()
        };
        let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
            Duration::from_secs(2),
        );
        let error = providers::preflight(&Env::new(&manifest()), &factory)
            .await
            .unwrap_err();
        assert_eq!((error.role, error.field), (*name, "identity"));
        assert!(!format!("{error:?}").contains("SENTINEL"));
        for (index, server) in servers.iter().enumerate() {
            let requests = server.received_requests().await.unwrap();
            if index < failing {
                assert_eq!(requests.len(), 1);
            }
            if index == failing {
                assert!(!requests.is_empty());
            }
            if index > failing {
                assert!(requests.is_empty());
            }
            for request in requests {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                assert_eq!(body["method"], "getNetwork");
            }
        }
    }
    // Speaking TLS to an HTTP listener must fail, never downgrade to HTTP.
    let server = MockServer::start().await;
    let https = server.uri().replacen("http:", "https:", 1);
    let text = manifest()
        .replace(URLS[0], &https)
        .replace("host = 'primary.example.invalid'", "host = '127.0.0.1'");
    let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
        Duration::from_millis(100),
    );
    let error = providers::preflight(&Env::new(&text), &providers::RealFactory)
        .await
        .unwrap_err();
    assert_eq!((error.role, error.field), ("primary", "identity"));
    assert!(server.received_requests().await.unwrap().is_empty());
    drop(_budget);
    let server = network(29, Caip2::Testnet.network_passphrase()).await;
    let mut factory = routed(&server);
    factory.swap = true;
    assert_eq!(
        providers::preflight(&Env::new(&manifest()), &factory)
            .await
            .unwrap_err()
            .category,
        "endpoint_mismatch"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn acceptance_keeps_one_deadline() {
    use stellar_agent_network::client::take_identity_deadlines_for_test;
    take_identity_deadlines_for_test();
    let before = tokio::time::Instant::now();
    let server = network(29, Caip2::Testnet.network_passphrase()).await;
    providers::preflight(&Env::new(&manifest()), &routed(&server))
        .await
        .unwrap();
    let deadlines = take_identity_deadlines_for_test();
    assert_eq!(deadlines.len(), 3);
    assert!(deadlines[0] > before);
    assert_eq!(deadlines, vec![deadlines[0]; 3]);
    let server = network(28, Caip2::Testnet.network_passphrase()).await;
    providers::preflight(&Env::new(&manifest()), &routed(&server))
        .await
        .unwrap_err();
    assert_eq!(take_identity_deadlines_for_test().len(), 1);
    let stalled = MockServer::start().await;
    Mock::given(wiremock::matchers::method("POST"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(1)))
        .mount(&stalled)
        .await;
    let short = stellar_agent_network::operational::set_readiness_budget_for_test(
        Duration::from_millis(50),
    );
    let error = providers::preflight(&Env::new(&manifest()), &routed(&stalled))
        .await
        .unwrap_err();
    assert_eq!((error.role, error.field), ("primary", "identity"));
    assert_eq!(take_identity_deadlines_for_test().len(), 1);
    assert_eq!(stalled.received_requests().await.unwrap().len(), 1);
    drop(short);
    let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(Duration::ZERO);
    let error = providers::preflight(&Env::new(&manifest()), &routed(&server))
        .await
        .unwrap_err();
    assert_eq!(error.category, "deadline");
    assert!(take_identity_deadlines_for_test().is_empty());
}

#[tokio::test]
#[serial_test::serial]
async fn acceptance_report_requires_all_current_observations() {
    let server = network(30, Caip2::Testnet.network_passphrase()).await;
    for revision in ["offline-revision-1", "offline-revision-2"] {
        let text = manifest().replace("offline-revision-1", revision);
        let result = providers::preflight(&Env::new(&text), &routed(&server))
            .await
            .unwrap();
        assert_eq!(result["configuration"], revision);
        assert_eq!(result["chain"], "stellar:testnet");
        assert_eq!(
            result["mainnet_write"],
            stellar_agent_core::build_info::MAINNET_WRITE
        );
        assert_eq!(result["independent_administration"], "operator-attested");
        for (index, role) in NAMES.iter().enumerate() {
            assert_eq!(result["observations"][index]["role"], *role);
            assert_eq!(result["observations"][index]["protocol"], 30);
            assert_eq!(
                result["observations"][index]["authority"],
                format!("https://{role}.example.invalid")
            );
        }
        assert_eq!(result["observations"].as_array().unwrap().len(), 3);
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 6);
}

#[tokio::test]
#[serial_test::serial]
async fn acceptance_offline_evidence_is_not_live() {
    let server = network(29, Caip2::Testnet.network_passphrase()).await;
    let result = providers::preflight(&Env::new(&manifest()), &routed(&server))
        .await
        .unwrap();
    assert_eq!(result["evidence"], "provider-preflight-offline");
    let output = result.to_string();
    assert!(!output.contains("provider-preflight-complete"));
    assert!(output.contains("offline-revision-1"));
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn acceptance_credentials_are_role_bound_and_redacted() {
    let effects = WalletEffects::new();
    #[derive(Clone)]
    struct TraceCapture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for TraceCapture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let traces = TraceCapture(std::sync::Arc::default());
    let writer = traces.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_env_filter("trace,wiremock=off")
        .with_writer(move || writer.clone())
        .finish();
    let _tracing = tracing::subscriber::set_default(subscriber);
    let mut text = manifest();
    for index in 0..3 {
        text = credential(&text, index, "kind = 'header', name = 'x-api-key'");
    }
    let mut env = Env::new(&text);
    for index in 0..3 {
        env.put(providers::SLOTS[index].0, &format!("OFFLINE_{index}"));
    }
    for (index, name) in NAMES.iter().enumerate() {
        env.put(providers::SLOTS[index].0, "wrong");
        assert_eq!(early(&env).await.role, *name);
        env.put(providers::SLOTS[index].0, &format!("OFFLINE_{index}"));
    }
    let factory = Factory::default();
    let constructions = stellar_agent_network::client::constructions_on_this_thread();
    let sends = stellar_agent_network::client::send_attempts_on_this_thread();
    for (index, name) in NAMES.iter().enumerate() {
        let error = providers::preflight(&env, &factory).await.unwrap_err();
        assert_eq!((error.role, error.field), (*name, "credential"));
        assert!(factory.calls.borrow().is_empty());
        env.put(providers::SLOTS[index].1, "");
        assert_eq!(
            providers::preflight(&env, &factory)
                .await
                .unwrap_err()
                .category,
            "empty"
        );
        env.put(providers::SLOTS[index].1, "SENTINEL\ninvalid");
        let error = providers::preflight(&env, &factory).await.unwrap_err();
        assert_eq!((error.role, error.category), (*name, "unusable"));
        assert!(!format!("{error:?}").contains("SENTINEL"));
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            env.values.insert(
                providers::SLOTS[index].1.into(),
                OsString::from_vec(vec![255]),
            );
            assert_eq!(
                providers::preflight(&env, &factory)
                    .await
                    .unwrap_err()
                    .category,
                "missing_or_non_unicode"
            );
        }
        env.put(providers::SLOTS[index].1, &format!("offline-value-{index}"));
    }
    assert!(factory.calls.borrow().is_empty());
    assert_eq!(
        stellar_agent_network::client::constructions_on_this_thread(),
        constructions
    );
    assert_eq!(
        stellar_agent_network::client::send_attempts_on_this_thread(),
        sends
    );
    struct Bound<'a> {
        calls: Cell<usize>,
        reads: &'a Cell<usize>,
        authenticated: [bool; 3],
    }
    impl ClientFactory for Bound<'_> {
        fn create(
            &self,
            role: ProviderRole,
            url: &str,
            credential: Option<(&RpcCredentialPlacement, Zeroizing<String>)>,
        ) -> Result<StellarRpcClient, WalletError> {
            let index = self.calls.get();
            self.calls.set(index + 1);
            assert_eq!(role.as_str(), NAMES[index]);
            assert_eq!(url, URLS[index]);
            assert_eq!(credential.is_some(), self.authenticated[index]);
            if let Some((placement, value)) = &credential {
                assert_eq!(&**value, &format!("offline-value-{index}"));
                assert_eq!(
                    *placement,
                    &RpcCredentialPlacement::Header {
                        name: "x-api-key".into()
                    }
                );
            }
            assert_eq!(
                self.reads.get(),
                self.authenticated.iter().filter(|&&value| value).count()
            );
            // Construct real clients for both auth modes; expire before probes.
            providers::RealFactory.create(role, url, credential)
        }
    }
    env.secret_reads.set(0);
    let bound = Bound {
        calls: Cell::new(0),
        reads: &env.secret_reads,
        authenticated: [true; 3],
    };
    {
        let _budget =
            stellar_agent_network::operational::set_readiness_budget_for_test(Duration::ZERO);
        assert_eq!(
            providers::preflight(&env, &bound)
                .await
                .unwrap_err()
                .category,
            "deadline"
        );
    }
    assert_eq!(env.secret_reads.get(), 3);
    assert_eq!(bound.calls.get(), 3);
    for authenticated in [[true, false, true], [false, true, false]] {
        let mut text = manifest();
        for (index, enabled) in authenticated.iter().enumerate() {
            if *enabled {
                text = credential(&text, index, "kind = 'header', name = 'x-api-key'");
            }
        }
        let mut env = Env::new(&text);
        for (index, enabled) in authenticated.iter().enumerate() {
            if *enabled {
                env.put(providers::SLOTS[index].0, &format!("OFFLINE_{index}"));
                env.put(providers::SLOTS[index].1, &format!("offline-value-{index}"));
            }
        }
        let bound = Bound {
            calls: Cell::new(0),
            reads: &env.secret_reads,
            authenticated,
        };
        let _budget =
            stellar_agent_network::operational::set_readiness_budget_for_test(Duration::ZERO);
        assert_eq!(
            providers::preflight(&env, &bound)
                .await
                .unwrap_err()
                .category,
            "deadline"
        );
        assert_eq!(bound.calls.get(), 3);
    }
    effects.assert_untouched();
    // Authentic HTTP transport tests are separate from credential-free routed clients.
    for status in [200, 401, 403] {
        for placement in [
            RpcCredentialPlacement::Header {
                name: "x-api-key".into(),
            },
            RpcCredentialPlacement::Query {
                name: "token".into(),
            },
            RpcCredentialPlacement::Path {},
        ] {
            let server = MockServer::start().await;
            if status == 200 {
                Mock::given(wiremock::matchers::method("POST"))
                    .respond_with(NetworkReply {
                        version: 29,
                        passphrase: Caip2::Testnet.network_passphrase().into(),
                    })
                    .mount(&server)
                    .await;
            } else {
                Mock::given(wiremock::matchers::method("POST"))
                    .respond_with(
                        ResponseTemplate::new(status).set_body_string("SENTINEL /+ %2F%2B"),
                    )
                    .mount(&server)
                    .await;
            }
            let url = format!("{}/private-SENTINEL?visible=SENTINEL", server.uri());
            let client = providers::RealFactory
                .create(
                    ProviderRole::Primary,
                    &url,
                    Some((&placement, Zeroizing::new("SENTINEL /+".into()))),
                )
                .unwrap();
            assert_eq!(client.url(), url);
            let requirements = stellar_agent_core::profile::ProtectionRequirements::derive(
                Caip2::Testnet,
                Some(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent),
            )
            .unwrap();
            let result = client
                .probe_endpoint(
                    requirements,
                    tokio::time::Instant::now() + Duration::from_secs(2),
                )
                .await;
            assert_eq!(result.is_ok(), status == 200);
            if let Err(error) = &result {
                assert_eq!(error.code(), "network.rpc_credential_refused");
            }
            let output = format!(
                "{result:?} {}",
                String::from_utf8_lossy(&traces.0.lock().unwrap())
            );
            for sentinel in ["SENTINEL", "private-", "%2F%2B", "%2F%2b", "+%2F%2B"] {
                assert!(!output.contains(sentinel));
            }
            let requests = server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 1);
            match placement {
                RpcCredentialPlacement::Header { .. } => {
                    assert_eq!(requests[0].headers["x-api-key"], "SENTINEL /+")
                }
                RpcCredentialPlacement::Query { .. } => assert!(
                    requests[0]
                        .url
                        .query_pairs()
                        .any(|(k, v)| k == "token" && v == "SENTINEL /+")
                ),
                RpcCredentialPlacement::Path {} => {
                    assert!(requests[0].url.path().contains("SENTINEL%20%2F+"))
                }
                _ => panic!("unsupported test placement"),
            }
        }
    }
    effects.assert_untouched();
}

#[test]
#[serial_test::serial]
fn acceptance_does_not_strengthen_profile_loading() {
    use stellar_agent_core::profile::{
        ProtectionSetting,
        schema::{PrimaryProviderRecord, Profile, ProviderRecord},
    };
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let dir = sandbox.path().join("profiles");
    std::fs::create_dir_all(&dir).unwrap();
    for optional in [false, true] {
        let mut builder =
            Profile::builder_testnet("fictitious", "default", "fictitious-nonce", "default")
                .protections(ProtectionSetting::MainnetEquivalent)
                .rpc_url(URLS[0])
                .primary_provider(PrimaryProviderRecord::new(
                    "Primary",
                    "primary.example.invalid",
                ));
        if optional {
            builder = builder
                .secondary_rpc_url(Some(URLS[1].into()))
                .oracle_provider_url(Some(URLS[1].parse().unwrap()))
                .secondary_provider(ProviderRecord::new(
                    "Shared optional",
                    "secondary.example.invalid",
                    true,
                ))
                .oracle_provider(ProviderRecord::new(
                    "Shared optional",
                    "secondary.example.invalid",
                    true,
                ));
        }
        let profile = builder.build();
        std::fs::write(
            dir.join("fictitious.toml"),
            toml::to_string(&profile).unwrap(),
        )
        .unwrap();
        let loaded = stellar_agent_core::profile::loader::load_from_dir_without_overlays(
            "fictitious",
            &dir,
            None,
        )
        .unwrap();
        assert_eq!(loaded.secondary_rpc_url.is_some(), optional);
        assert_eq!(loaded.oracle_provider_url.is_some(), optional);
    }
}
