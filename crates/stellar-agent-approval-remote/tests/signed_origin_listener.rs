//! Signed-origin consent through the real HTTPS listener and software assertions.
#![cfg(feature = "test-helpers")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "listener assertions"
)]

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use reqwest::{Client, Response, StatusCode};
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use stellar_agent_approval_remote::{
    RemoteServeConfig, RemoteServeHandle, RemoteServeStartError, start_remote_serve,
    test_helpers::{PinnedLeaf, pinned_leaf},
    tls,
};
use stellar_agent_approval_ui::{DecisionContext, PageIdentity, PresenceConfig};
use stellar_agent_core::approval::{
    ApprovalContext, PendingApproval, PendingApprovalStore, RemoteApprovalAuthority,
    protected_fixtures::{ProtectedConsentFixture, SIGNED_ORIGIN, SIGNED_RP_ID},
};
use stellar_agent_test_support::{
    keyring_mock,
    webauthn::{TestAuthenticator, fixture_authenticator},
};

#[path = "signed_origin_commit/mod.rs"]
mod signed_origin_commit;

/// The consent recording of a profile whose entries no durable record names,
/// as `approve serve` completes them: every consent completes and nothing is
/// written.
struct NoDurableRecords;

impl stellar_agent_approval_ui::decision::ConsentRecording for NoDurableRecords {
    fn check_revocation(&self, _: &str) -> Result<(), stellar_agent_core::WalletError> {
        Ok(())
    }

    fn has_protected_origin(&self, _: &str) -> Result<bool, stellar_agent_core::WalletError> {
        Ok(false)
    }

    fn precheck(
        &self,
        _: &PendingApproval,
    ) -> Result<
        Option<stellar_agent_core::audit_log::EvidenceReservation>,
        stellar_agent_core::error::WalletError,
    > {
        Ok(None)
    }

    fn publishes(&self, _: stellar_agent_core::approval::witness::ApprovedKind) -> bool {
        false
    }

    fn complete(
        &self,
        _: stellar_agent_approval_ui::decision::VerifiedConsent,
        _: stellar_agent_approval_ui::decision::ConsentRowSource,
    ) -> Result<(), stellar_agent_core::error::WalletError> {
        Ok(())
    }
}

struct Fixture {
    fixture: ProtectedConsentFixture,
    entry: PendingApproval,
    leaf: PinnedLeaf,
    files: tempfile::TempDir,
    audit: Option<Arc<Mutex<stellar_agent_core::audit_log::AuditWriter>>>,
}

impl Fixture {
    fn new() -> Self {
        Self::with_attestation_key_hook(None)
    }

    /// A fixture whose keyring runs `hook` before every read of the profile's
    /// attestation key. The hooked store replaces the plain one before the
    /// fixture seeds its keys.
    fn with_attestation_key_hook(hook: Option<Arc<dyn Fn() + Send + Sync>>) -> Self {
        Self::on_chain_with_hook(stellar_agent_core::profile::caip2::Caip2::Mainnet, hook)
    }

    fn on_chain(chain: stellar_agent_core::profile::caip2::Caip2) -> Self {
        Self::on_chain_with_hook(chain, None)
    }

    fn on_chain_with_hook(
        chain: stellar_agent_core::profile::caip2::Caip2,
        hook: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        let files = tempfile::tempdir().unwrap();
        let leaf = pinned_leaf(SIGNED_RP_ID, &rcgen::PKCS_ECDSA_P256_SHA256);
        std::fs::write(files.path().join("cert.pem"), leaf.chain_pem()).unwrap();
        std::fs::write(files.path().join("key.pem"), &leaf.key_pem).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(
                files.path().join("key.pem"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        let mut fixture = ProtectedConsentFixture::with_profile("signed-listener", |profile| {
            // Use the fixture's real actual-chain signed-policy support.
            let mut value = serde_json::to_value(&*profile).unwrap();
            value["chain_id"] = json!(chain.caip2_str());
            value["network_passphrase"] = json!(chain.network_passphrase());
            value["protections"] = json!("mainnet-equivalent");
            value["version"] = json!(if chain.is_mainnet() { 2 } else { 3 });
            *profile = serde_json::from_value(value).unwrap();
            if let Some(hook) = hook {
                let key = &profile.attestation_key_id;
                keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
                    &key.service,
                    &key.account,
                    hook,
                )])
                .unwrap();
            }
            profile.remote_approval = Some(serde_json::from_value(json!({
                "enabled": true, "bind": "127.0.0.1:0", "rp_id": SIGNED_RP_ID,
                "cert_path": files.path().join("cert.pem"), "key_path": files.path().join("key.pem")
            })).unwrap());
        });
        fixture.sign_signed_origin_policy(&[&fixture_authenticator()], &leaf.pin);
        let entry = fixture.payment(600_000);
        PendingApprovalStore::open(fixture.store_path())
            .unwrap()
            .insert(entry.clone(), now())
            .unwrap();
        Self {
            fixture,
            entry,
            leaf,
            files,
            audit: None,
        }
    }

    async fn config(&self, one_shot: bool) -> Result<RemoteServeConfig, RemoteServeStartError> {
        let (remote, context, decision) = self.unauthorized_parts();
        let config = RemoteServeConfig::from_profile(
            remote.bind.parse().unwrap(),
            &remote,
            RemoteApprovalAuthority::for_profile(self.fixture.name()).unwrap(),
            decision.with_presence_authority(self.fixture.authority()),
        )
        .await?;
        Ok(if one_shot {
            config.with_one_shot(PresenceConfig {
                intent: None,
                entry: self.entry.clone(),
                context,
                authority: self.fixture.authority(),
                store_path: self.fixture.store_path(),
                page_identity: PageIdentity::neutral(),
            })
        } else {
            config
        })
    }

    /// The profile's remote section, its approval context, and a decision
    /// context that carries the consent recording and no mainnet authority
    /// yet.
    fn unauthorized_parts(
        &self,
    ) -> (
        stellar_agent_core::profile::schema::RemoteApprovalConfig,
        ApprovalContext,
        DecisionContext,
    ) {
        let profile = self
            .fixture
            .authority()
            .load_current()
            .unwrap()
            .profile()
            .clone();
        self.unauthorized_parts_for_profile(&profile)
    }

    fn unauthorized_parts_for_profile(
        &self,
        profile: &stellar_agent_core::profile::schema::Profile,
    ) -> (
        stellar_agent_core::profile::schema::RemoteApprovalConfig,
        ApprovalContext,
        DecisionContext,
    ) {
        let remote = profile.remote_approval.clone().unwrap();
        let context = ApprovalContext::from_profile(self.fixture.name(), profile);
        let decision = DecisionContext::new(
            context.clone(),
            self.fixture.store_path(),
            profile.attestation_key_id.clone(),
            stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(
                self.fixture.name(),
                profile,
            ),
            stellar_agent_approval_ui::decision::shared_writer(
                self.audit
                    .clone()
                    .unwrap_or_else(|| Arc::new(Mutex::new(self.fixture.audit_writer()))),
            ),
            None,
        )
        .with_consent_recording(Arc::new(NoDurableRecords));
        (remote, context, decision)
    }

    async fn listen(&self, one_shot: bool) -> Result<RemoteServeHandle, RemoteServeStartError> {
        start_remote_serve(self.config(one_shot).await?).await
    }

    async fn start(&self, one_shot: bool) -> (RemoteServeHandle, Browser) {
        let handle = self.listen(one_shot).await.unwrap();
        assert_eq!(handle.public_origin(), SIGNED_ORIGIN);
        let browser = Browser::new(handle.local_addr(), SIGNED_ORIGIN);
        browser.assert_leaf(&self.leaf.cert_pem).await;
        (handle, browser)
    }

    fn edit_remote(&self, edit: impl FnOnce(&mut Value)) {
        let mut profile =
            serde_json::to_value(self.fixture.authority().load_current().unwrap().profile())
                .unwrap();
        edit(&mut profile["remote_approval"]);
        let profile: stellar_agent_core::profile::schema::Profile =
            serde_json::from_value(profile).unwrap();
        // The profile writer preserves the installed path selected by the fixture.
        stellar_agent_core::profile::loader::save_to_dir(
            self.fixture.name(),
            &profile,
            &self.fixture.home().join("profiles"),
        )
        .unwrap();
    }

    fn stored(&self) -> PendingApproval {
        PendingApprovalStore::open(self.fixture.store_path())
            .unwrap()
            .get(&self.entry.approval_nonce)
            .unwrap()
            .clone()
    }

    fn counter_bytes(&self) -> Vec<u8> {
        std::fs::read(
            RemoteApprovalAuthority::for_profile(self.fixture.name())
                .unwrap()
                .credentials_path(),
        )
        .unwrap()
    }
}

struct Browser {
    client: Client,
    address: SocketAddr,
    origin: String,
    rp_id: String,
    cookie: String,
}
impl Browser {
    fn new(address: SocketAddr, origin: &str) -> Self {
        Self {
            client: Client::builder()
                .danger_accept_invalid_certs(true)
                .tls_info(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            address,
            origin: origin.to_owned(),
            rp_id: url::Url::parse(origin)
                .unwrap()
                .host_str()
                .unwrap()
                .to_owned(),
            cookie: String::new(),
        }
    }
    fn request(&self, method: &str, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(
                method.parse().unwrap(),
                format!("https://{}{path}", self.address),
            )
            .header("host", self.origin.trim_start_matches("https://"))
            .header("origin", &self.origin)
            .header("cookie", &self.cookie)
    }
    async fn assert_leaf(&self, pem: &str) {
        let response = self
            .request("GET", "/")
            .header("connection", "close")
            .send()
            .await
            .unwrap();
        let actual = response
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .unwrap()
            .peer_certificate()
            .unwrap();
        let encoded: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        let expected = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap();
        assert_eq!(actual, expected);
    }
    async fn login_with(&mut self, auth: &TestAuthenticator, count: u32) -> StatusCode {
        let body = self.login_body(auth, count).await;
        let response = self
            .request("POST", "/login/assertion")
            .json(&body)
            .send()
            .await
            .unwrap();
        if response.status() == StatusCode::OK {
            let cookie = response.headers()["set-cookie"].to_str().unwrap();
            assert!(cookie.contains("HttpOnly; Secure; SameSite=Strict"));
            self.cookie = cookie.split(';').next().unwrap().to_owned();
        }
        response.status()
    }
    /// The body of a login assertion by `auth` over a fresh login challenge.
    async fn login_body(&self, auth: &TestAuthenticator, count: u32) -> Value {
        let options: Value = self
            .request("POST", "/login/challenge")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let assertion = auth.assert(
            B64.decode(options["challenge"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            &self.origin,
            &self.rp_id,
            5,
            count,
        );
        json!({"assertion": {"id": B64.encode(assertion.credential_id), "response": {
            "authenticator_data": B64.encode(assertion.authenticator_data), "client_data_json": B64.encode(assertion.client_data_json), "signature": B64.encode(assertion.signature_der)
        }}})
    }
    async fn login(&mut self, count: u32) {
        assert_eq!(
            self.login_with(&fixture_authenticator(), count).await,
            StatusCode::OK
        );
    }
    async fn page(&self, nonce: &str) -> Value {
        let response = self
            .request("GET", &format!("/approval/{nonce}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        island(&response.text().await.unwrap(), "presence-data")
    }
    async fn action(&self, nonce: &str, csrf: &str, action: &str, body: &Value) -> Response {
        self.request("POST", &format!("/approval/{nonce}/{action}"))
            .header("x-stellar-approval-csrf", csrf)
            .json(body)
            .send()
            .await
            .unwrap()
    }
    async fn assertion(&self, nonce: &str, count: u32) -> (String, Value) {
        let page = self.page(nonce).await;
        let csrf = page["csrf"].as_str().unwrap().to_owned();
        let response = self
            .action(
                nonce,
                &csrf,
                "challenge",
                &json!({"consent_view_digest": page["consent_view_digest"]}),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let options: Value = response.json().await.unwrap();
        assert_eq!(options["rp_id"], self.rp_id);
        let assertion = fixture_authenticator().assert(
            B64.decode(options["challenge"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            &self.origin,
            &self.rp_id,
            5,
            count,
        );
        (
            csrf,
            json!({"request_id": options["request_id"], "credential_id_b64url": B64.encode(assertion.credential_id), "authenticator_data_b64url": B64.encode(assertion.authenticator_data), "client_data_json_b64url": B64.encode(assertion.client_data_json), "signature_der_b64url": B64.encode(assertion.signature_der)}),
        )
    }
}
fn now() -> u64 {
    stellar_agent_core::timefmt::now_unix_ms().unwrap()
}
fn edit_profile(
    f: &Fixture,
    edit: impl FnOnce(&mut Value),
) -> stellar_agent_core::profile::schema::Profile {
    let profile = stellar_agent_core::profile::loader::load_from_dir_without_overlays(
        f.fixture.name(),
        &f.fixture.home().join("profiles"),
        None,
    )
    .unwrap();
    let mut value = serde_json::to_value(profile).unwrap();
    edit(&mut value);
    let profile = serde_json::from_value(value).unwrap();
    stellar_agent_core::profile::loader::save_to_dir(
        f.fixture.name(),
        &profile,
        &f.fixture.home().join("profiles"),
    )
    .unwrap();
    profile
}

fn one_shot(f: &Fixture) -> PresenceConfig {
    PresenceConfig {
        intent: None,
        entry: f.entry.clone(),
        context: ApprovalContext::from_profile(f.fixture.name(), f.fixture.profile()),
        authority: f.fixture.authority(),
        store_path: f.fixture.store_path(),
        page_identity: PageIdentity::neutral(),
    }
}

/// A second loadable signed profile, so name refusals cannot hide a missing file.
fn provision_foreign(f: &Fixture) {
    use stellar_agent_core::{approval::protected_fixtures, profile::schema::KeyringEntryRef};
    let mut profile = f.fixture.profile().clone();
    profile.policy_owner_key_id = KeyringEntryRef::default_owner_key("foreign");
    profile.policy_window_state_key_id =
        KeyringEntryRef::default_policy_window_state_key("foreign");
    let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
    keyring_core::Entry::new(
        &profile.policy_owner_key_id.service,
        &profile.policy_owner_key_id.account,
    )
    .unwrap()
    .set_password(&stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes()).to_string())
    .unwrap();
    stellar_agent_core::profile::loader::save_to_dir(
        "foreign",
        &profile,
        &f.fixture.home().join("profiles"),
    )
    .unwrap();
    let body = protected_fixtures::policy_body_with_origin(
        "foreign",
        protected_fixtures::ENDPOINT_HOST,
        1,
        &[&fixture_authenticator()],
        Some((SIGNED_ORIGIN, &f.leaf.pin)),
    );
    let body = if profile.chain_id.is_mainnet() {
        body
    } else {
        body.replace("stellar:mainnet", "stellar:testnet")
            .replace("[mainnet]\n", "[mainnet]\nchain = \"stellar:testnet\"\n")
    };
    std::fs::write(
        f.fixture.home().join("policies/foreign.toml"),
        protected_fixtures::signed_policy_text(&body, &owner),
    )
    .unwrap();
    stellar_agent_core::policy::v1::verified::load_verified_policy(
        &stellar_agent_core::policy::v1::verified::PolicyLoad {
            path: &f.fixture.home().join("policies/foreign.toml"),
            profile: &profile,
            profile_name: "foreign",
            owner_pubkey: &owner.verifying_key().to_bytes(),
            owner_source: stellar_agent_core::policy::v1::verified::OwnerKeySource::Keyring,
            window_path: &stellar_agent_core::profile::schema::default_policy_window_state_path_for(
                "foreign",
            ),
        },
        stellar_agent_core::policy::v1::PolicyStateStore::new(),
        stellar_agent_core::policy::v1::verified::PinMode::Advance,
    )
    .unwrap();
    let enablement = stellar_agent_core::profile::schema::protections_enablement_entry_ref(
        &profile.policy_window_state_key_id,
    );
    keyring_core::Entry::new(&enablement.service, &enablement.account)
        .unwrap()
        .set_password(protected_fixtures::ENABLEMENT_NONCE)
        .unwrap();
    RemoteApprovalAuthority::for_profile("foreign")
        .unwrap()
        .load_current()
        .unwrap();
    stellar_agent_core::approval::PresenceApprovalAuthority::for_profile("foreign")
        .unwrap()
        .load_current()
        .unwrap();
}

async fn refuses_without_bind(config: RemoteServeConfig, expected: &str) {
    let before = stellar_agent_approval_remote::consent_bind_attempts();
    let error = start_remote_serve(config)
        .await
        .unwrap_err()
        .into_wallet_error();
    assert_eq!(error.code(), expected, "{error}");
    assert_eq!(
        stellar_agent_approval_remote::consent_bind_attempts(),
        before
    );
}

#[tokio::test]
#[serial_test::serial]
async fn remote_start_checks_every_profile_before_bind() {
    use stellar_agent_core::profile::caip2::Caip2;
    for chain in [Caip2::Mainnet, Caip2::Testnet] {
        for prepared in [false, true] {
            for single in [false, true] {
                for change in [
                    "remote name",
                    "remote directory",
                    "counter path",
                    "authority",
                    "missing authority",
                    "chain",
                    "unsupported",
                    "endpoint",
                    "signer",
                    "rp",
                    "invalid rp",
                    "stored bind",
                    "stored empty rp",
                    "stored ip rp",
                    "stored malformed rp",
                    "disabled",
                    "missing profile",
                    "malformed profile",
                    "inner context",
                    "inner authority",
                    "inner store",
                    "entry",
                ] {
                    if !single
                        && matches!(
                            change,
                            "inner context" | "inner authority" | "inner store" | "entry"
                        )
                    {
                        continue;
                    }
                    let f = Fixture::on_chain(chain);
                    provision_foreign(&f);
                    let mut config = f.config(false).await.unwrap();
                    if !prepared {
                        config = RemoteServeConfig::new(
                            config.bind_addr,
                            config.rp_id,
                            config.authority,
                            config.decision_context,
                            config.tls,
                        );
                    }
                    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    config.bind_addr = held.local_addr().unwrap();
                    let mut one = one_shot(&f);
                    let mut expected = "approval.presence_policy_unavailable";
                    match change {
                        "remote name" => {
                            config.authority = RemoteApprovalAuthority::from_paths(
                                "foreign".into(),
                                f.fixture.home().join("profiles"),
                                config.authority.credentials_path().to_path_buf(),
                            )
                            .unwrap();
                        }
                        "remote directory" => {
                            let mut profile = f.fixture.profile().clone();
                            profile.policy_owner_key_id.account = "foreign".into();
                            let dir = f.files.path().join("foreign-profiles");
                            stellar_agent_core::profile::loader::save_to_dir(
                                f.fixture.name(),
                                &profile,
                                &dir,
                            )
                            .unwrap();
                            config.authority = RemoteApprovalAuthority::from_paths(
                                f.fixture.name().into(),
                                dir,
                                config.authority.credentials_path().to_path_buf(),
                            )
                            .unwrap();
                        }
                        "counter path" => {
                            config.authority = RemoteApprovalAuthority::from_paths(
                                f.fixture.name().into(),
                                f.fixture.home().join("profiles"),
                                f.files.path().join("empty.toml"),
                            )
                            .unwrap()
                        }
                        "authority" => config.decision_context.presence_authority = Some(
                            stellar_agent_core::approval::PresenceApprovalAuthority::for_profile(
                                "foreign",
                            )
                            .unwrap(),
                        ),
                        "missing authority" => {
                            config.decision_context.presence_authority = None;
                            if chain.is_mainnet() {
                                expected = "internal.unexpected_state";
                            }
                        }
                        "chain" => {
                            config.decision_context.context.chain_id = if chain.is_mainnet() {
                                "stellar:testnet"
                            } else {
                                "stellar:mainnet"
                            }
                            .into();
                            expected = "approval.binding_mismatch";
                        }
                        "unsupported" => {
                            config.decision_context.context.chain_id = "stellar:future".into();
                            expected = "internal.unexpected_state";
                        }
                        "endpoint" => {
                            config.decision_context.context.endpoint_host = "foreign.example".into()
                        }
                        "signer" => {
                            config.decision_context.context.signer_account = Some("foreign".into())
                        }
                        "rp" => {
                            config.rp_id = "foreign.example".into();
                            expected = "approval.origin_profile_mismatch";
                        }
                        "invalid rp" => {
                            config.rp_id = "127.0.0.1".into();
                            expected = "internal.unexpected_state";
                        }
                        "stored bind" => {
                            f.edit_remote(|r| r["bind"] = json!("localhost:0"));
                            expected = "internal.unexpected_state";
                        }
                        "stored empty rp" | "stored ip rp" | "stored malformed rp" => {
                            f.edit_remote(|r| {
                                r["rp_id"] = json!(match change {
                                    "stored empty rp" => "",
                                    "stored ip rp" => "127.0.0.1",
                                    _ => "bad..example",
                                })
                            });
                            expected = "internal.unexpected_state";
                        }
                        "disabled" => {
                            f.edit_remote(|r| r["enabled"] = json!(false));
                            expected = "approval.remote_authorization_unavailable";
                        }
                        "missing profile" => {
                            std::fs::remove_file(
                                f.fixture
                                    .home()
                                    .join("profiles")
                                    .join(format!("{}.toml", f.fixture.name())),
                            )
                            .unwrap();
                            expected = "approval.remote_authorization_unavailable";
                        }
                        "malformed profile" => {
                            std::fs::write(
                                f.fixture
                                    .home()
                                    .join("profiles")
                                    .join(format!("{}.toml", f.fixture.name())),
                                "invalid = [",
                            )
                            .unwrap();
                            expected = "approval.remote_authorization_unavailable";
                        }
                        "inner context" => one.context.profile_name = "foreign".into(),
                        "inner authority" => {
                            one.authority = stellar_agent_core::approval::PresenceApprovalAuthority::for_profile("foreign").unwrap();
                        }
                        "inner store" => one.store_path = f.files.path().join("foreign.json"),
                        "entry" => {
                            one.entry.expires_at_unix_ms -= 1;
                            expected = "approval.presence_changed";
                        }
                        _ => unreachable!(),
                    }
                    if single {
                        config = config.with_one_shot(one);
                    }
                    refuses_without_bind(config, expected).await;
                    drop(held);
                }
            }
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn remote_profile_directory_refuses_identical_copy() {
    use stellar_agent_core::profile::caip2::Caip2;
    for protected in [false, true] {
        let f = Fixture::on_chain(Caip2::Testnet);
        let profile = if protected {
            f.fixture.profile().clone()
        } else {
            edit_profile(&f, |p| {
                p["protections"] = json!("standard");
                p["version"] = json!(2);
            })
        };
        let (_, _, mut decision) = f.unauthorized_parts_for_profile(&profile);
        decision.presence_authority = protected.then(|| f.fixture.authority());
        let dir = f.files.path().join("foreign-profiles");
        stellar_agent_core::profile::loader::save_to_dir(f.fixture.name(), &profile, &dir).unwrap();
        let canonical = RemoteApprovalAuthority::for_profile(f.fixture.name()).unwrap();
        let authority = RemoteApprovalAuthority::from_paths(
            f.fixture.name().into(),
            dir,
            canonical.credentials_path().to_path_buf(),
        )
        .unwrap();
        authority.load_current().unwrap();
        let remote = profile.remote_approval.as_ref().unwrap();
        let before = stellar_agent_approval_remote::consent_bind_attempts();
        let error = RemoteServeConfig::from_profile(
            "127.0.0.1:0".parse().unwrap(),
            remote,
            authority,
            decision,
        )
        .await
        .err()
        .expect("a copied profile is not the installed profile")
        .into_wallet_error();
        assert_eq!(error.code(), "approval.presence_policy_unavailable");
        assert_eq!(
            stellar_agent_approval_remote::consent_bind_attempts(),
            before
        );
    }
}

#[tokio::test]
#[serial_test::serial]
async fn remote_standard_one_shot_reports_unsupported_before_inner_checks() {
    let f = Fixture::on_chain(stellar_agent_core::profile::caip2::Caip2::Testnet);
    let mut config = f.config(false).await.unwrap();
    let profile = edit_profile(&f, |p| {
        p["protections"] = json!("standard");
        p["version"] = json!(2);
    });
    config.decision_context.context = ApprovalContext::from_profile(f.fixture.name(), &profile);
    config.decision_context.presence_authority = None;
    let before = stellar_agent_approval_remote::consent_bind_attempts();
    let result = start_remote_serve(config.with_one_shot(one_shot(&f))).await;
    assert!(matches!(
        result,
        Err(RemoteServeStartError::PresenceUnsupported)
    ));
    assert_eq!(
        stellar_agent_approval_remote::consent_bind_attempts(),
        before
    );
}

#[tokio::test]
#[serial_test::serial]
async fn remote_preparation_checks_admitted_pin() {
    let mut f = Fixture::on_chain(stellar_agent_core::profile::caip2::Caip2::Testnet);
    let config = f.config(false).await.unwrap();
    assert_eq!(config.tls.cert_pem, f.leaf.chain_pem().as_bytes());
    drop(config);
    f.fixture
        .sign_signed_origin_policy(&[&fixture_authenticator()], &[9; 32]);
    let error = f
        .config(false)
        .await
        .err()
        .expect("preparation checks the admitted pin")
        .into_wallet_error();
    assert_eq!(error.code(), "approval.cert_pin_mismatch");
}

#[tokio::test]
#[serial_test::serial]
async fn remote_start_checks_admitted_pin() {
    let mut f = Fixture::on_chain(stellar_agent_core::profile::caip2::Caip2::Testnet);
    let config = f.config(false).await.unwrap();
    f.fixture
        .sign_signed_origin_policy(&[&fixture_authenticator()], &[9; 32]);
    refuses_without_bind(config, "approval.cert_pin_mismatch").await;
}

#[tokio::test]
#[serial_test::serial]
async fn remote_preparation_refuses_before_provisioning() {
    use stellar_agent_core::profile::caip2::Caip2;
    for chain in [Caip2::Mainnet, Caip2::Testnet] {
        for change in [
            "missing authority",
            "missing origin",
            "enablement",
            "rp",
            "paths",
            "stale remote",
            "invalid rp",
            "stored bind",
            "stored rp",
            "checked bind",
            "source bind",
            "context profile",
            "context endpoint",
            "context signer",
            "context chain",
            "foreign authority",
            "counter path",
        ] {
            let mut f = Fixture::on_chain(chain);
            provision_foreign(&f);
            let (mut remote, _, mut decision) = f.unauthorized_parts();
            let mut authority = RemoteApprovalAuthority::for_profile(f.fixture.name()).unwrap();
            decision.presence_authority = Some(f.fixture.authority());
            let mut expected = "approval.presence_policy_unavailable";
            match change {
                "missing authority" => {
                    decision.presence_authority = None;
                    if chain.is_mainnet() {
                        expected = "internal.unexpected_state";
                    }
                }
                "missing origin" => {
                    f.fixture.sign_policy(&[&fixture_authenticator()]);
                    expected = "internal.unexpected_state";
                }
                "enablement" => {
                    let entry =
                        stellar_agent_core::profile::schema::protections_enablement_entry_ref(
                            &f.fixture.profile().policy_window_state_key_id,
                        );
                    keyring_core::Entry::new(&entry.service, &entry.account)
                        .unwrap()
                        .delete_credential()
                        .unwrap();
                }
                "rp" => {
                    f.edit_remote(|r| r["rp_id"] = json!("foreign.example"));
                    remote.rp_id = "foreign.example".into();
                    expected = "approval.origin_profile_mismatch";
                }
                "paths" => {
                    f.edit_remote(|r| {
                        r["cert_path"] = Value::Null;
                        r["key_path"] = Value::Null;
                    });
                    remote.cert_path = None;
                    remote.key_path = None;
                    expected = "approve.remote_tls_unavailable";
                }
                "stale remote" => remote.allowed_credentials.push("stale".into()),
                "invalid rp" => {
                    remote.rp_id = "127.0.0.1".into();
                    expected = "internal.unexpected_state";
                }
                "stored bind" => {
                    f.edit_remote(|r| r["bind"] = json!("localhost:0"));
                    expected = "internal.unexpected_state";
                }
                "stored rp" => {
                    f.edit_remote(|r| r["rp_id"] = json!("bad..example"));
                    expected = "internal.unexpected_state";
                }
                "checked bind" | "source bind" => {
                    let dir = f.files.path().join("same-identity");
                    let mut profile = f.fixture.profile().clone();
                    if change == "source bind" {
                        profile.remote_approval.as_mut().unwrap().bind = "localhost:0".into();
                    }
                    stellar_agent_core::profile::loader::save_to_dir(
                        f.fixture.name(),
                        &profile,
                        &dir,
                    )
                    .unwrap();
                    authority = RemoteApprovalAuthority::from_paths(
                        f.fixture.name().into(),
                        dir,
                        authority.credentials_path().to_path_buf(),
                    )
                    .unwrap();
                    if change == "checked bind" {
                        f.edit_remote(|r| r["bind"] = json!("localhost:0"));
                    }
                }
                "context profile" => decision.context.profile_name = "foreign".into(),
                "context endpoint" => decision.context.endpoint_host = "foreign.example".into(),
                "context signer" => decision.context.signer_account = Some("foreign".into()),
                "context chain" => {
                    decision.context.chain_id = "stellar:future".into();
                    expected = "internal.unexpected_state";
                }
                "foreign authority" => {
                    decision.presence_authority = Some(
                        stellar_agent_core::approval::PresenceApprovalAuthority::for_profile(
                            "foreign",
                        )
                        .unwrap(),
                    );
                }
                "counter path" => {
                    authority = RemoteApprovalAuthority::from_paths(
                        f.fixture.name().into(),
                        authority.profile_dir().to_path_buf(),
                        f.files.path().join("empty-counters.toml"),
                    )
                    .unwrap();
                }
                _ => unreachable!(),
            }
            let before = stellar_agent_approval_remote::consent_bind_attempts();
            let result = RemoteServeConfig::from_profile(
                "127.0.0.1:0".parse().unwrap(),
                &remote,
                authority,
                decision,
            )
            .await;
            let error = result.err().expect(change).into_wallet_error();
            assert_eq!(error.code(), expected, "{chain:?} {change}: {error}");
            if matches!(change, "invalid rp" | "stored bind" | "stored rp") {
                assert!(error.to_string().contains("approve.remote_config_invalid"));
            }
            assert_eq!(
                stellar_agent_approval_remote::consent_bind_attempts(),
                before
            );
            let (cert, key) = tls::tls_file_paths(f.fixture.name()).unwrap();
            assert!(!cert.exists() && !key.exists());
        }
    }
    let f = Fixture::on_chain(Caip2::Testnet);
    let (remote, _, mut decision) = f.unauthorized_parts();
    edit_profile(&f, |profile| {
        profile["protections"] = json!("standard");
        profile["version"] = json!(2);
    });
    let authority = RemoteApprovalAuthority::for_profile(f.fixture.name()).unwrap();
    decision.context = ApprovalContext::from_profile(
        f.fixture.name(),
        authority.load_current().unwrap().profile(),
    );
    decision.presence_authority = Some(f.fixture.authority());
    let before = stellar_agent_approval_remote::consent_bind_attempts();
    let error = RemoteServeConfig::from_profile(
        "127.0.0.1:0".parse().unwrap(),
        &remote,
        authority,
        decision,
    )
    .await
    .err()
    .expect("stray protected authority")
    .into_wallet_error();
    assert_eq!(error.code(), "approval.presence_policy_unavailable");
    assert_eq!(
        stellar_agent_approval_remote::consent_bind_attempts(),
        before
    );
}

#[tokio::test]
#[serial_test::serial]
async fn remote_prepared_start_rechecks_profile_policy_and_leaf() {
    use stellar_agent_core::profile::caip2::Caip2;
    for chain in [Caip2::Mainnet, Caip2::Testnet] {
        for change in [
            "standard",
            "chain",
            "rp",
            "disabled",
            "enablement",
            "pin",
            "origin",
            "tls",
            "key",
            "authority",
        ] {
            if chain.is_mainnet() && change == "standard" {
                continue;
            }
            let mut f = Fixture::on_chain(chain);
            let mut config = f.config(false).await.unwrap();
            let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            config.bind_addr = held.local_addr().unwrap();
            match change {
                "standard" => {
                    edit_profile(&f, |p| {
                        p["protections"] = json!("standard");
                        p["version"] = json!(2);
                    });
                }
                "chain" => {
                    edit_profile(&f, |p| {
                        let other = if chain.is_mainnet() {
                            Caip2::Testnet
                        } else {
                            Caip2::Mainnet
                        };
                        p["chain_id"] = json!(other.caip2_str());
                        p["version"] = json!(if other.is_mainnet() { 2 } else { 3 });
                        p["network_passphrase"] = json!(other.network_passphrase());
                    });
                }
                "rp" => f.edit_remote(|r| r["rp_id"] = json!("foreign.example")),
                "disabled" => f.edit_remote(|r| r["enabled"] = json!(false)),
                "enablement" => {
                    let entry =
                        stellar_agent_core::profile::schema::protections_enablement_entry_ref(
                            &f.fixture.profile().policy_window_state_key_id,
                        );
                    keyring_core::Entry::new(&entry.service, &entry.account)
                        .unwrap()
                        .delete_credential()
                        .unwrap();
                }
                "pin" => f
                    .fixture
                    .sign_signed_origin_policy(&[&fixture_authenticator()], &[7; 32]),
                "origin" => {
                    f.fixture.sign_policy(&[&fixture_authenticator()]);
                }
                "tls" => {
                    config.tls.cert_pem = pinned_leaf(SIGNED_RP_ID, &rcgen::PKCS_ECDSA_P256_SHA256)
                        .cert_pem
                        .into_bytes()
                }
                "key" => {
                    config.tls.key_pem = pinned_leaf(SIGNED_RP_ID, &rcgen::PKCS_ECDSA_P256_SHA256)
                        .key_pem
                        .into_bytes()
                }
                "authority" => config.decision_context.presence_authority = None,
                _ => unreachable!(),
            }
            let before = stellar_agent_approval_remote::consent_bind_attempts();
            let error = start_remote_serve(config).await.unwrap_err();
            assert!(
                !matches!(error, RemoteServeStartError::Bind { .. }),
                "{change}"
            );
            assert_eq!(
                stellar_agent_approval_remote::consent_bind_attempts(),
                before,
                "{change}"
            );
            drop(held);
        }
        let mut f = Fixture::on_chain(chain);
        let config = f.config(true).await.unwrap();
        f.fixture
            .sign_signed_origin_policy(&[&fixture_authenticator()], &f.leaf.pin);
        let handle = start_remote_serve(config).await.unwrap();
        assert_eq!(handle.public_origin(), SIGNED_ORIGIN);
        handle.shutdown().await.unwrap();
    }
}

#[tokio::test]
#[serial_test::serial]
async fn remote_standard_prepared_tls_uses_current_bytes() {
    for change in ["pair", "invalid", "stray authority"] {
        let f = Fixture::on_chain(stellar_agent_core::profile::caip2::Caip2::Testnet);
        let (_, _, mut decision) = f.unauthorized_parts();
        let profile = edit_profile(&f, |p| {
            p["protections"] = json!("standard");
            p["version"] = json!(2);
        });
        decision.context = ApprovalContext::from_profile(f.fixture.name(), &profile);
        let mut config = RemoteServeConfig::from_profile(
            "127.0.0.1:0".parse().unwrap(),
            profile.remote_approval.as_ref().unwrap(),
            RemoteApprovalAuthority::for_profile(f.fixture.name()).unwrap(),
            decision,
        )
        .await
        .unwrap();
        let replacement = pinned_leaf(SIGNED_RP_ID, &rcgen::PKCS_ECDSA_P256_SHA256);
        config.tls.cert_pem = replacement.cert_pem.as_bytes().to_vec();
        config.tls.key_pem = replacement.key_pem.as_bytes().to_vec();
        if change == "invalid" {
            config.tls.key_pem.clear();
            refuses_without_bind(config, "internal.unexpected_state").await;
        } else if change == "stray authority" {
            config.decision_context.presence_authority = Some(f.fixture.authority());
            refuses_without_bind(config, "approval.presence_policy_unavailable").await;
        } else {
            let handle = start_remote_serve(config).await.unwrap();
            assert_eq!(
                handle.public_origin(),
                format!("https://{SIGNED_RP_ID}:{}", handle.local_addr().port())
            );
            Browser::new(handle.local_addr(), handle.public_origin())
                .assert_leaf(&replacement.cert_pem)
                .await;
            handle.shutdown().await.unwrap();
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn remote_validated_backend_override_keeps_signed_origin() {
    let f = Fixture::on_chain(stellar_agent_core::profile::caip2::Caip2::Testnet);
    let mut config = f.config(true).await.unwrap();
    f.edit_remote(|r| r["bind"] = json!("127.0.0.1:12345"));
    config.bind_addr = "127.0.0.1:0".parse().unwrap();
    let handle = start_remote_serve(config).await.unwrap();
    assert_eq!(handle.public_origin(), SIGNED_ORIGIN);
    handle.shutdown().await.unwrap();
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    for bad_pin in [true, false] {
        let mut config = f.config(true).await.unwrap();
        config.bind_addr = held.local_addr().unwrap();
        if bad_pin {
            config.tls.cert_pem = pinned_leaf(SIGNED_RP_ID, &rcgen::PKCS_ECDSA_P256_SHA256)
                .cert_pem
                .into_bytes();
        }
        let before = stellar_agent_approval_remote::consent_bind_attempts();
        let error = start_remote_serve(config)
            .await
            .unwrap_err()
            .into_wallet_error();
        assert_eq!(
            error.code(),
            if bad_pin {
                "approval.cert_pin_mismatch"
            } else {
                "approval.listener_busy"
            }
        );
        assert_eq!(
            stellar_agent_approval_remote::consent_bind_attempts() - before,
            usize::from(!bad_pin)
        );
    }
}

#[tokio::test]
#[serial_test::serial]
async fn remote_protected_one_shot_admits_actual_scope() {
    for standalone in [false, true] {
        let f = Fixture::on_chain(stellar_agent_core::profile::caip2::Caip2::Testnet);
        let mut handle = if standalone {
            stellar_agent_approval_remote::start_remote_presence(one_shot(&f))
                .await
                .unwrap()
        } else {
            f.listen(true).await.unwrap()
        };
        let mut browser = Browser::new(handle.local_addr(), SIGNED_ORIGIN);
        browser.login(1).await;
        let (csrf, assertion) = browser.assertion(&f.entry.approval_nonce, 2).await;
        assert_eq!(
            browser
                .action(&f.entry.approval_nonce, &csrf, "assertion", &assertion)
                .await
                .status(),
            StatusCode::OK
        );
        let completion = handle.take_completion().unwrap();
        let presence = completion
            .await_presence(Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(presence.approval_nonce(), f.entry.approval_nonce);
        assert!(f.stored().attestation_blob_b64.is_none());
        handle.shutdown().await.unwrap();
    }
}

#[tokio::test]
#[serial_test::serial]
async fn remote_standalone_presence_refuses_before_bind() {
    use stellar_agent_core::profile::caip2::Caip2;
    for chain in [Caip2::Mainnet, Caip2::Testnet] {
        for change in ["context", "chain", "authority", "rp", "disabled", "entry"] {
            let f = Fixture::on_chain(chain);
            provision_foreign(&f);
            let mut one = one_shot(&f);
            let expected = match change {
                "context" => {
                    one.context.signer_account = Some("foreign".into());
                    "approval.presence_policy_unavailable"
                }
                "chain" => {
                    one.context.chain_id = if chain.is_mainnet() {
                        "stellar:testnet"
                    } else {
                        "stellar:mainnet"
                    }
                    .into();
                    "approval.binding_mismatch"
                }
                "authority" => {
                    one.authority =
                        stellar_agent_core::approval::PresenceApprovalAuthority::for_profile(
                            "foreign",
                        )
                        .unwrap();
                    "approval.presence_policy_unavailable"
                }
                "rp" => {
                    f.edit_remote(|r| r["rp_id"] = json!("foreign.example"));
                    "approval.origin_profile_mismatch"
                }
                "disabled" => {
                    f.edit_remote(|r| r["enabled"] = json!(false));
                    "approval.remote_authorization_unavailable"
                }
                "entry" => {
                    one.entry.expires_at_unix_ms -= 1;
                    "approval.presence_changed"
                }
                _ => unreachable!(),
            };
            let before = stellar_agent_approval_remote::consent_bind_attempts();
            let error = stellar_agent_approval_remote::start_remote_presence(one)
                .await
                .unwrap_err()
                .into_wallet_error();
            assert_eq!(error.code(), expected, "{chain:?} {change}: {error}");
            assert_eq!(
                stellar_agent_approval_remote::consent_bind_attempts(),
                before
            );
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn remote_canonical_store_preserves_counter_on_restart() {
    use stellar_agent_core::profile::caip2::Caip2;
    for chain in [Caip2::Mainnet, Caip2::Testnet] {
        let f = Fixture::on_chain(chain);
        let (handle, mut browser) = f.start(false).await;
        browser.login(100).await;
        let before = f.counter_bytes();
        handle.shutdown().await.unwrap();
        let (handle, mut browser) = f.start(false).await;
        assert_eq!(
            browser.login_with(&fixture_authenticator(), 99).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(f.counter_bytes(), before);
        assert!(handle.session_for_test().lock().unwrap().is_none());
        browser.login(101).await;
        handle.shutdown().await.unwrap();
    }
}

#[tokio::test]
#[serial_test::serial]
async fn remote_live_authorization_keeps_captured_scope() {
    use stellar_agent_core::profile::caip2::Caip2;
    for chain in [Caip2::Mainnet, Caip2::Testnet] {
        for change in ["rp", "pin", "disabled", "standard", "profile", "credential"] {
            if chain.is_mainnet() && change == "standard" {
                continue;
            }
            let mut f = Fixture::on_chain(chain);
            let (handle, mut browser) = f.start(false).await;
            browser.login(10).await;
            let counter = f.counter_bytes();
            let audit = std::fs::read(f.fixture.audit_path()).unwrap();
            match change {
                "rp" => f.edit_remote(|r| r["rp_id"] = json!("foreign.example")),
                "pin" => f
                    .fixture
                    .sign_signed_origin_policy(&[&fixture_authenticator()], &[8; 32]),
                "disabled" => f.edit_remote(|r| r["enabled"] = json!(false)),
                "standard" => {
                    edit_profile(&f, |p| {
                        p["protections"] = json!("standard");
                        p["version"] = json!(2);
                    });
                }
                "profile" => {
                    std::fs::remove_file(
                        f.fixture
                            .home()
                            .join("profiles")
                            .join(format!("{}.toml", f.fixture.name())),
                    )
                    .unwrap();
                }
                "credential" => f.fixture.sign_signed_origin_policy(
                    &[&TestAuthenticator::from_seed([9; 32], vec![9; 16])],
                    &f.leaf.pin,
                ),
                _ => unreachable!(),
            }
            if change != "credential" {
                let response = browser
                    .request("POST", "/login/challenge")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{change}");
                assert!(
                    response
                        .json::<Value>()
                        .await
                        .unwrap()
                        .get("challenge")
                        .is_none()
                );
            }
            assert_eq!(
                browser
                    .request("GET", "/pending.json")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::NOT_FOUND,
                "{change}"
            );
            assert!(handle.session_for_test().lock().unwrap().is_none());
            assert_eq!(f.counter_bytes(), counter);
            assert_eq!(std::fs::read(f.fixture.audit_path()).unwrap(), audit);
            assert!(f.stored().attestation_blob_b64.is_none());
            handle.shutdown().await.unwrap();
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn protected_remote_transport_uses_signed_authority() {
    for single in [false, true] {
        let f = Fixture::on_chain(stellar_agent_core::profile::caip2::Caip2::Testnet);
        let other = f.fixture.payment(600_000);
        PendingApprovalStore::open(f.fixture.store_path())
            .unwrap()
            .insert(other.clone(), now())
            .unwrap();
        let mut config = f.config(single).await.unwrap();
        if !single {
            let decision = config.decision_context;
            config.decision_context = DecisionContext::new(
                decision.context,
                decision.store_path,
                decision.attestation_key_entry_ref,
                decision.owner,
                decision.row_sink,
                None,
            )
            .with_presence_authority(f.fixture.authority());
        }
        let handle = start_remote_serve(config).await.unwrap();
        let mut browser = Browser::new(handle.local_addr(), SIGNED_ORIGIN);
        assert_http1_only(&f, handle.local_addr().port(), "protected testnet").await;
        let response = browser
            .request("POST", "/login/challenge")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().contains_key("content-security-policy"));
        assert_eq!(response.headers()["x-content-type-options"], "nosniff");
        for field in ["host", "origin"] {
            for foreign in [false, true] {
                let mut request = browser
                    .request("POST", "/login/challenge")
                    .header("forwarded", format!("host={SIGNED_RP_ID}:8443;proto=https"))
                    .header("x-forwarded-host", format!("{SIGNED_RP_ID}:8443"))
                    .header("x-forwarded-proto", "https")
                    .build()
                    .unwrap();
                if foreign {
                    request.headers_mut().insert(
                        field,
                        if field == "host" {
                            "foreign.example:8443"
                        } else {
                            "https://foreign.example:8443"
                        }
                        .parse()
                        .unwrap(),
                    );
                } else {
                    request.headers_mut().remove(field);
                }
                assert_eq!(
                    browser.client.execute(request).await.unwrap().status(),
                    if field == "host" {
                        StatusCode::MISDIRECTED_REQUEST
                    } else {
                        StatusCode::FORBIDDEN
                    },
                    "{field}, foreign={foreign}"
                );
            }
        }
        browser.login(1).await;
        for path in ["/enroll", "/static/enroll.js"] {
            assert_eq!(
                browser.request("GET", path).send().await.unwrap().status(),
                StatusCode::NOT_FOUND
            );
        }
        let response = browser
            .request("POST", "/login/challenge")
            .body(vec![
                b'x';
                stellar_agent_approval_remote::BODY_LIMIT_BYTES + 1
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let before = serde_json::to_value(f.stored()).unwrap();
        if single {
            browser.page(&f.entry.approval_nonce).await;
            let response = browser
                .request("GET", &format!("/approval/{}", other.approval_nonce))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CONFLICT);
            assert!(!response.text().await.unwrap().contains("presence-data"));
            let body = browser
                .request("GET", "/pending.json")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(body.contains(&f.entry.approval_nonce));
            assert!(!body.contains(&other.approval_nonce));
        } else {
            let page = browser.page(&f.entry.approval_nonce).await;
            // Inbox consent needs recording before it can issue a challenge.
            let response = browser
                .action(
                    &f.entry.approval_nonce,
                    page["csrf"].as_str().unwrap(),
                    "challenge",
                    &json!({"consent_view_digest": page["consent_view_digest"]}),
                )
                .await;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                response.json::<Value>().await.unwrap()["error"],
                "approval.presence_unavailable"
            );
        }
        assert_eq!(serde_json::to_value(f.stored()).unwrap(), before);
        assert!(f.stored().attestation_blob_b64.is_none());
        handle.shutdown().await.unwrap();
    }
}

fn island(html: &str, id: &str) -> Value {
    let after = html.split(&format!("id=\"{id}\"")).nth(1).unwrap();
    serde_json::from_str(
        after
            .split_once('>')
            .unwrap()
            .1
            .split("</script>")
            .next()
            .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
#[serial_test::serial]
async fn signed_origin_consent_persists_v5_receipt_and_commits() {
    let f = signed_origin_commit::consent(SIGNED_ORIGIN).await;
    signed_origin_commit::commit(&f).await;
}

#[tokio::test]
#[serial_test::serial]
async fn max_origin_receipt_survives_reload_and_commit() {
    let host = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    let origin = format!("https://{host}:65535");
    assert_eq!(origin.len(), 267);
    let f = signed_origin_commit::consent(&origin).await;
    signed_origin_commit::check_times(&f);
    signed_origin_commit::commit(&f).await;
}

#[tokio::test]
#[serial_test::serial]
async fn signed_origin_reload_respects_stored_time() {
    let f = signed_origin_commit::consent(SIGNED_ORIGIN).await;
    signed_origin_commit::check_times(&f);
}

#[tokio::test]
#[serial_test::serial]
async fn signed_origin_consent_attributes_the_remote_surface() {
    let f = Fixture::new();
    let (handle, mut browser) = f.start(false).await;
    browser.login(1).await;
    let nonce = &f.entry.approval_nonce;
    let (csrf, assertion) = browser.assertion(nonce, 2).await;
    let response = browser.action(nonce, &csrf, "assertion", &assertion).await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{}",
        response.text().await.unwrap()
    );
    let entry = f.stored();
    assert_eq!(entry.attestation_version, 5);
    assert!(entry.attestation_blob_b64.is_some());
    assert_eq!(
        entry.process_uid,
        stellar_agent_core::approval::process_uid_for_attestation().unwrap()
    );
    assert!(matches!(
        entry.attested_approver,
        Some(stellar_agent_core::approval::AttestedApprover::MainnetPasskey { .. })
    ));
    let receipt = entry.mainnet_presence.unwrap();
    assert_eq!(receipt.expected_origin(), SIGNED_ORIGIN);
    assert_eq!(
        receipt.cert_spki_sha256_hex(),
        Some(hex::encode(f.leaf.pin).as_str())
    );
    assert_eq!(serde_json::to_value(receipt).unwrap()["version"], 2);
    let rows: Vec<Value> = std::fs::read_to_string(f.fixture.audit_path())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|row: &Value| row["kind"] == "approval_attested")
        .collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["origin"], "serve-remote");
    handle.shutdown().await.unwrap();
}

#[tokio::test]
#[serial_test::serial]
async fn signed_origin_serves_at_a_nondefault_port() {
    for origin in [SIGNED_ORIGIN, "https://approve.example.invalid"] {
        let f = Fixture::new();
        if origin != SIGNED_ORIGIN {
            let body = stellar_agent_core::approval::protected_fixtures::policy_body_with_origin(
                f.fixture.name(),
                stellar_agent_core::approval::protected_fixtures::ENDPOINT_HOST,
                f.fixture.sequence() + 1,
                &[&fixture_authenticator()],
                Some((origin, &f.leaf.pin)),
            );
            f.fixture.write_signed(&body);
        }
        let handle = f.listen(false).await.unwrap();
        assert_eq!(handle.public_origin(), origin);
        assert_ne!(handle.local_addr().port(), 8443);
        let mut browser = Browser::new(handle.local_addr(), origin);
        assert_eq!(
            browser.request("GET", "/").send().await.unwrap().status(),
            StatusCode::OK
        );
        browser.login(1).await;
        assert_eq!(
            browser.page(&f.entry.approval_nonce).await["signed_origin"],
            true
        );
        let mut request = browser.request("GET", "/").build().unwrap();
        request.headers_mut().insert(
            "host",
            format!("{}:{}", SIGNED_RP_ID, handle.local_addr().port())
                .parse()
                .unwrap(),
        );
        let bad = browser.client.execute(request).await.unwrap();
        assert_eq!(bad.status(), StatusCode::MISDIRECTED_REQUEST);
        assert_eq!(
            bad.json::<Value>().await.unwrap()["error"],
            "host_header_rejected"
        );
        let authority = origin.trim_start_matches("https://");
        let alternate = if authority.contains(':') {
            SIGNED_RP_ID.to_owned()
        } else {
            format!("{SIGNED_RP_ID}:443")
        };
        let mut request = browser.request("GET", "/").build().unwrap();
        request
            .headers_mut()
            .insert("host", alternate.parse().unwrap());
        let response = browser.client.execute(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);
        assert_eq!(
            response.json::<Value>().await.unwrap()["error"],
            "host_header_rejected"
        );
        handle.shutdown().await.unwrap();
    }
}

#[tokio::test]
#[serial_test::serial]
async fn signed_origin_refuses_profile_and_header_substitution() {
    let mut f = Fixture::new();
    f.audit = Some(Arc::new(Mutex::new(f.fixture.audit_writer())));
    let mut config = f.config(false).await.unwrap();
    config.rp_id = "foreign.example".into();
    assert_eq!(
        start_remote_serve(config)
            .await
            .unwrap_err()
            .into_wallet_error()
            .code(),
        "approval.origin_profile_mismatch"
    );
    let config = f.config(false).await.unwrap();
    f.edit_remote(|remote| remote["rp_id"] = json!("foreign.example"));
    assert_eq!(
        f.config(false)
            .await
            .err()
            .unwrap()
            .into_wallet_error()
            .code(),
        "approval.origin_profile_mismatch"
    );
    assert!(!f.fixture.home().join("remote-approval-tls").exists());
    assert_eq!(
        start_remote_serve(config)
            .await
            .unwrap_err()
            .into_wallet_error()
            .code(),
        "approval.origin_profile_mismatch"
    );
    f.edit_remote(|remote| remote["rp_id"] = json!(SIGNED_RP_ID));
    let (handle, browser) = f.start(false).await;
    for (header, value, expected) in [
        ("host", SIGNED_RP_ID, 421),
        ("host", "foreign.example", 421),
        ("origin", "https://foreign.example", 403),
    ] {
        let mut request = browser
            .request("POST", "/login/challenge")
            .header("forwarded", "host=approve.example.invalid:8443;proto=https")
            .header("x-forwarded-host", "approve.example.invalid:8443")
            .header("x-forwarded-proto", "https")
            .build()
            .unwrap();
        request.headers_mut().insert(
            reqwest::header::HeaderName::from_bytes(header.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
        let response = browser.client.execute(request).await.unwrap();
        assert_eq!(response.status().as_u16(), expected);
    }
    let response = browser
        .client
        .post(format!("https://{}/login/challenge", handle.local_addr()))
        .header("host", "approve.example.invalid:8443")
        .header("x-forwarded-proto", "https")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(f.stored().attestation_blob_b64.is_none());
    handle.shutdown().await.unwrap();
}

#[tokio::test]
#[serial_test::serial]
async fn signed_origin_refuses_missing_pem_without_fallback() {
    for field in ["cert_path", "key_path"] {
        for problem in [
            "absent",
            "missing",
            "unreadable",
            "denied",
            "malformed",
            "mismatched",
            "two keys",
        ] {
            if (problem == "denied" && !cfg!(unix))
                || (matches!(problem, "mismatched" | "two keys") && field == "cert_path")
            {
                continue;
            }
            let f = Fixture::new();
            f.edit_remote(|remote| match problem {
                "absent" => {
                    remote.as_object_mut().unwrap().remove(field);
                }
                "missing" => remote[field] = json!(f.files.path().join("missing.pem")),
                "unreadable" => remote[field] = json!(f.files.path()),
                "denied" => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt as _;
                        std::fs::set_permissions(
                            remote[field].as_str().unwrap(),
                            std::fs::Permissions::from_mode(0o000),
                        )
                        .unwrap();
                    }
                }
                "mismatched" => {
                    let other = pinned_leaf(SIGNED_RP_ID, &rcgen::PKCS_ECDSA_P256_SHA256);
                    std::fs::write(f.files.path().join("key.pem"), other.key_pem).unwrap();
                }
                "two keys" => {
                    let other = pinned_leaf(SIGNED_RP_ID, &rcgen::PKCS_ECDSA_P256_SHA256);
                    std::fs::write(
                        f.files.path().join("key.pem"),
                        format!("{}{}", f.leaf.key_pem, other.key_pem),
                    )
                    .unwrap();
                }
                _ => {
                    std::fs::write(
                        f.files.path().join(if field == "cert_path" {
                            "cert.pem"
                        } else {
                            "key.pem"
                        }),
                        "bad PEM",
                    )
                    .unwrap();
                }
            });
            let error = f.listen(false).await.unwrap_err().into_wallet_error();
            assert_eq!(error.code(), "approve.remote_tls_unavailable", "{error}");
            assert!(error.to_string().contains(field), "{error}");
            let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = held.local_addr().unwrap();
            f.edit_remote(|remote| remote["bind"] = json!(address.to_string()));
            let error = f.listen(false).await.unwrap_err().into_wallet_error();
            assert_eq!(
                error.code(),
                "approve.remote_tls_unavailable",
                "TLS refusal precedes bind: {error}"
            );
            drop(held);
            let (default_cert, default_key) = tls::tls_file_paths(f.fixture.name()).unwrap();
            assert!(!default_cert.exists() && !default_key.exists());
        }
    }
    // A signed pin with neither path never provisions a certificate.
    absent_pair_refuses_without_provisioning().await;
}

/// The signed consent listener offers only HTTP/1.1 over ALPN: a client that
/// offers `h2` and `http/1.1` gets `http/1.1` and the sign-in page, and a
/// client that offers only `h2` fails the handshake. This holds for a
/// prepared configuration, for one built from a loaded PEM pair, and for a
/// prepared configuration whose public TLS bytes are replaced afterwards.
#[tokio::test]
#[serial_test::serial]
async fn signed_origin_offers_only_http1_over_alpn() {
    for construction in ["prepared", "unprepared", "late TLS"] {
        let f = Fixture::new();
        let config = if construction == "prepared" {
            f.config(false).await.unwrap()
        } else {
            unprepared_or_late_config(&f, construction).await
        };
        let handle = start_remote_serve(config).await.unwrap();
        assert_http1_only(&f, handle.local_addr().port(), construction).await;
        handle.shutdown().await.unwrap();
    }
}

/// A direct configuration, or valid preparation followed by a public PEM edit.
async fn unprepared_or_late_config(f: &Fixture, construction: &str) -> RemoteServeConfig {
    let (remote, _, decision) = f.unauthorized_parts();
    let bind = remote.bind.parse().unwrap();
    let authority = RemoteApprovalAuthority::for_profile(f.fixture.name()).unwrap();
    if construction == "unprepared" {
        let tls = tls::load_pinned(
            remote.cert_path.as_ref().unwrap(),
            remote.key_path.as_ref().unwrap(),
            &f.leaf.pin,
        )
        .unwrap();
        return RemoteServeConfig::new(
            bind,
            &remote.rp_id,
            authority,
            decision.with_presence_authority(f.fixture.authority()),
            tls,
        );
    }
    assert!(matches!(
        RemoteServeConfig::from_profile(bind, &remote, authority, decision).await,
        Err(RemoteServeStartError::PresenceUnsupported)
    ));
    let mut config = f.config(false).await.unwrap();
    config.tls = tls::ProvisionedTls {
        cert_pem: f.leaf.cert_pem.as_bytes().to_vec(),
        key_pem: f.leaf.key_pem.as_bytes().to_vec(),
        fingerprint_sha256_hex: String::new(),
    };
    config
}

async fn assert_http1_only(f: &Fixture, port: u16, construction: &str) {
    use stellar_agent_approval_remote::test_helpers::{alpn_get, alpn_handshake};
    let reply = alpn_get(
        port,
        SIGNED_RP_ID,
        &f.leaf.issuer_pem,
        &[b"h2", b"http/1.1"],
        SIGNED_ORIGIN.trim_start_matches("https://"),
        &format!("/approvals/{}", f.entry.approval_nonce),
    )
    .await
    .unwrap_or_else(|error| panic!("{construction}: {error}"));
    assert_eq!(
        reply.protocol.as_deref(),
        Some(&b"http/1.1"[..]),
        "{construction}: negotiated protocol"
    );
    assert!(
        reply.response.starts_with("HTTP/1.1 200") && reply.response.contains("id=\"login-btn\""),
        "{construction}: {}",
        reply.response
    );
    let h2_only = alpn_handshake(port, SIGNED_RP_ID, &f.leaf.issuer_pem, &[b"h2"]).await;
    assert!(
        h2_only.is_err(),
        "{construction}: an h2-only client negotiated {h2_only:?}"
    );
}

async fn absent_pair_refuses_without_provisioning() {
    let f = Fixture::new();
    f.edit_remote(|remote| {
        let remote = remote.as_object_mut().unwrap();
        remote.remove("cert_path");
        remote.remove("key_path");
    });
    let error = f.listen(false).await.unwrap_err().into_wallet_error();
    assert_eq!(error.code(), "approve.remote_tls_unavailable", "{error}");
    assert!(error.to_string().contains("cert_path"), "{error}");
    let (default_cert, default_key) = tls::tls_file_paths(f.fixture.name()).unwrap();
    assert!(
        !default_cert.exists() && !default_key.exists(),
        "no certificate is provisioned under a signed pin"
    );
}

/// A mainnet listener whose authority verifies a signed policy without an
/// `approval_origin` refuses before bind; the same profile under the signed
/// origin starts.
#[tokio::test]
#[serial_test::serial]
async fn signed_policy_without_an_approval_origin_refuses_before_bind() {
    // The configuration is built without a prepared policy, so the listener
    // loads the current policy at its start.
    let mut f = Fixture::new();
    let control = start_remote_serve(unprepared_or_late_config(&f, "unprepared").await).await;
    assert!(
        control.is_ok(),
        "the signed origin starts: {:?}",
        control.err()
    );
    control.unwrap().shutdown().await.unwrap();
    f.fixture.sign_policy(&[&fixture_authenticator()]);
    let current = f.fixture.authority().load_current().unwrap();
    assert!(
        current
            .policy()
            .protections()
            .is_some_and(|body| body.approval_origin.is_none()),
        "the re-signed policy names no approval origin"
    );
    let result = start_remote_serve(unprepared_or_late_config(&f, "unprepared").await).await;
    assert!(
        matches!(result, Err(RemoteServeStartError::PresenceUnsupported)),
        "{:?}",
        result.err()
    );
}

#[tokio::test]
#[serial_test::serial]
async fn signed_origin_refuses_cert_pin_mismatch() {
    let f = Fixture::new();
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let other = pinned_leaf(SIGNED_RP_ID, &rcgen::PKCS_ECDSA_P256_SHA256);
    let mut config = f.config(false).await.unwrap();
    config.bind_addr = held.local_addr().unwrap();
    config.tls.cert_pem = other.chain_pem().into_bytes();
    config.tls.key_pem = other.key_pem.into_bytes();
    assert_eq!(
        start_remote_serve(config)
            .await
            .unwrap_err()
            .into_wallet_error()
            .code(),
        "approval.cert_pin_mismatch"
    );
    f.edit_remote(|remote| remote["bind"] = json!(held.local_addr().unwrap().to_string()));
    std::fs::write(f.files.path().join("cert.pem"), other.cert_pem).unwrap();
    assert_eq!(
        f.listen(false)
            .await
            .unwrap_err()
            .into_wallet_error()
            .code(),
        "approval.cert_pin_mismatch"
    );
}

#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn signed_origin_keeps_key_permission_refusal() {
    use std::os::unix::fs::PermissionsExt as _;
    let f = Fixture::new();
    std::fs::set_permissions(
        f.files.path().join("key.pem"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let error = f.listen(false).await.unwrap_err();
    assert!(matches!(
        error,
        stellar_agent_approval_remote::RemoteServeStartError::Tls(
            tls::TlsProvisionError::KeyPermissionsTooOpen { .. }
        )
    ));
    let error = error.into_wallet_error();
    assert_eq!(error.code(), "internal.unexpected_state");
    assert!(
        error
            .to_string()
            .contains("approve.remote_tls_provision_failed")
    );
}

#[tokio::test]
#[serial_test::serial]
async fn signed_origin_resign_before_challenge_refuses_stale_listener() {
    for changed_pin in [false, true] {
        let mut f = Fixture::new();
        let (handle, mut browser) = f.start(false).await;
        browser.login(1).await;
        let nonce = &f.entry.approval_nonce;
        let page = browser.page(nonce).await;
        f.fixture.sign_signed_origin_policy(
            &[&fixture_authenticator()],
            &if changed_pin { [3; 32] } else { f.leaf.pin },
        );
        let response = browser
            .action(
                nonce,
                page["csrf"].as_str().unwrap(),
                "challenge",
                &json!({"consent_view_digest": page["consent_view_digest"]}),
            )
            .await;
        assert_eq!(
            response.status(),
            if changed_pin {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::FORBIDDEN
            }
        );
        if changed_pin {
            assert!(response.bytes().await.unwrap().is_empty());
        } else {
            let body: Value = response.json().await.unwrap();
            assert_eq!(body["error"], "approval.listener_policy_stale");
            assert!(body.get("challenge").is_none());
        }
        assert!(f.stored().attestation_blob_b64.is_none());
        handle.shutdown().await.unwrap();
    }
}

/// The bound on every wait of [`ReadBarrier`]; reaching it fails the test.
const BARRIER_WAIT: Duration = Duration::from_secs(30);

/// A one-shot barrier at the attestation key read. Once armed, the first read
/// reports "entered" and waits for a release; later reads pass through.
struct ReadBarrier {
    armed: AtomicBool,
    calls: AtomicUsize,
    entered: Mutex<mpsc::Sender<()>>,
    release: Mutex<mpsc::Receiver<()>>,
    timed_out: Mutex<Option<&'static str>>,
}

impl ReadBarrier {
    /// The barrier with the controller's ends: the "entered" receiver and the
    /// release sender.
    fn new() -> (Arc<Self>, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered, entered_rx) = mpsc::channel();
        let (release_tx, release) = mpsc::channel();
        let barrier = Arc::new(Self {
            armed: AtomicBool::new(false),
            calls: AtomicUsize::new(0),
            entered: Mutex::new(entered),
            release: Mutex::new(release),
            timed_out: Mutex::new(None),
        });
        (barrier, entered_rx, release_tx)
    }

    fn on_read(&self) {
        if !self.armed.load(Ordering::SeqCst) || self.calls.fetch_add(1, Ordering::SeqCst) != 0 {
            return;
        }
        let _ = self.entered.lock().unwrap().send(());
        if self
            .release
            .lock()
            .unwrap()
            .recv_timeout(BARRIER_WAIT)
            .is_err()
        {
            *self.timed_out.lock().unwrap() = Some("the hooked key read awaits the release");
        }
    }
}

/// The controller thread, joined when the test leaves on any path, including
/// a panic.
struct Controller(Option<std::thread::JoinHandle<Result<(), String>>>);

impl Controller {
    fn finish(mut self) -> Result<(), String> {
        self.0.take().unwrap().join().unwrap()
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        if let Some(thread) = self.0.take() {
            let _ = thread.join();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial]
async fn signed_origin_persistence_refuses_a_stale_listener() {
    let (barrier, entered_rx, release_tx) = ReadBarrier::new();
    let hook = Arc::clone(&barrier);
    let f = Fixture::with_attestation_key_hook(Some(Arc::new(move || hook.on_read())));
    let handle = f.listen(false).await.unwrap();
    let mut browser = Browser::new(handle.local_addr(), SIGNED_ORIGIN);
    browser.login(1).await;
    let nonce = f.entry.approval_nonce.clone();
    let (csrf, assertion) = browser.assertion(&nonce, 2).await;
    let policy = f.fixture.current_policy();
    let body = stellar_agent_core::approval::protected_fixtures::policy_body_with_origin(
        f.fixture.name(),
        stellar_agent_core::approval::protected_fixtures::ENDPOINT_HOST,
        policy.sequence() + 1,
        &[&fixture_authenticator()],
        Some((SIGNED_ORIGIN, &f.leaf.pin)),
    );
    let text = stellar_agent_core::approval::protected_fixtures::signed_policy_text(
        &body,
        &ed25519_dalek::SigningKey::from_bytes(&[11; 32]),
    );
    let policy_path = f.fixture.policy_path();
    // The attestation key loads after the consent-view comparison and before
    // the persistence reload, so the newer policy is visible only there.
    let controller = Controller(Some(std::thread::spawn(move || -> Result<(), String> {
        entered_rx
            .recv_timeout(BARRIER_WAIT)
            .map_err(|_| "the request reaches the attestation key read".to_owned())?;
        std::fs::write(&policy_path, &text).map_err(|error| error.to_string())?;
        if std::fs::read_to_string(&policy_path).map_err(|error| error.to_string())? != text {
            return Err("the newer policy is written completely".to_owned());
        }
        release_tx
            .send(())
            .map_err(|_| "the hooked key read receives the release".to_owned())
    })));
    barrier.armed.store(true, Ordering::SeqCst);
    let response = tokio::time::timeout(
        BARRIER_WAIT,
        browser.action(&nonce, &csrf, "assertion", &assertion),
    )
    .await
    .unwrap_or_else(|_| panic!("barrier wait timed out: the assertion response arrives"));
    let fired = barrier.calls.load(Ordering::SeqCst);
    if let Err(wait) = controller.finish() {
        panic!("barrier wait timed out or failed: {wait}");
    }
    if let Some(wait) = *barrier.timed_out.lock().unwrap() {
        panic!("barrier wait timed out: {wait}");
    }
    assert_eq!(fired, 1, "the hook fires once before the response arrives");
    let status = response.status();
    let text = response.text().await.unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["error"], "approval.listener_policy_stale", "{text}");
    let counters = String::from_utf8(f.counter_bytes()).unwrap();
    let counts: Vec<u32> = counters
        .lines()
        .filter_map(|line| line.trim().strip_prefix("sign_count = "))
        .map(|value| value.parse().unwrap())
        .collect();
    assert_eq!(
        counts,
        [2],
        "the verified assertion advances the counter: {counters}"
    );
    assert!(f.stored().attestation_blob_b64.is_none());
    assert!(
        !std::fs::read_to_string(f.fixture.audit_path())
            .unwrap()
            .contains("\"kind\":\"approval_attested\"")
    );
    handle.shutdown().await.unwrap();
}

#[tokio::test]
#[serial_test::serial]
async fn sign_counter_create_check_update_matrix() {
    for count in [0, 1] {
        let f = Fixture::new();
        let (handle, mut browser) = f.start(false).await;
        let created = now();
        browser.login(count).await;
        let bytes = f.counter_bytes();
        let text = String::from_utf8(bytes.clone()).unwrap();
        for expected in [
            "policy-credential",
            "source = \"policy\"",
            SIGNED_RP_ID,
            &fixture_authenticator().credential_id_b64url(),
            &fixture_authenticator().public_key_sec1_b64url(),
        ] {
            assert!(text.contains(expected), "{text}");
        }
        let timestamp: u64 = text
            .lines()
            .find_map(|line| line.strip_prefix("registered_at_unix_ms = "))
            .unwrap()
            .parse()
            .unwrap();
        assert!(timestamp >= created && timestamp <= now());
        assert_eq!(
            browser.login_with(&fixture_authenticator(), count).await,
            if count == 0 {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            }
        );
        assert_eq!(f.counter_bytes(), bytes);
        let (csrf, assertion) = browser.assertion(&f.entry.approval_nonce, count).await;
        let response = browser
            .action(&f.entry.approval_nonce, &csrf, "assertion", &assertion)
            .await;
        assert_eq!(
            response.status(),
            if count == 0 {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            }
        );
        if count != 0 {
            assert!(f.stored().attestation_blob_b64.is_none());
            assert_eq!(f.counter_bytes(), bytes);
            let (csrf, assertion) = browser.assertion(&f.entry.approval_nonce, 2).await;
            assert_eq!(
                browser
                    .action(&f.entry.approval_nonce, &csrf, "assertion", &assertion)
                    .await
                    .status(),
                StatusCode::OK
            );
        }
        let counter = f.counter_bytes();
        let store = PendingApprovalStore::open(f.fixture.store_path()).unwrap();
        let entry = store.get(&f.entry.approval_nonce).unwrap();
        let blob: [u8; 32] = B64
            .decode(entry.attestation_blob_b64.as_ref().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let expected = stellar_agent_core::approval::witness::ApprovalExpectation {
            kind: stellar_agent_core::approval::witness::ApprovedKind::Payment,
            subject: stellar_agent_core::approval::presence_consent_subject(
                entry,
                &f.fixture.binding(),
            )
            .unwrap(),
        };
        for _ in 0..2 {
            let witness = stellar_agent_core::approval::witness::verify_approval(
                &store,
                f.fixture.profile(),
                f.fixture.name(),
                &f.entry.approval_nonce,
                &blob,
                &expected,
                &f.fixture.current_policy(),
                now(),
            )
            .unwrap();
            assert_eq!(witness.subject(), expected.subject);
            assert_eq!(f.counter_bytes(), counter);
        }
        drop(store);
        handle.shutdown().await.unwrap();
    }
}

#[tokio::test]
#[serial_test::serial]
async fn one_shot_listener_serves_only_the_selected_id() {
    let f = Fixture::new();
    let other = f.fixture.payment(600_000);
    PendingApprovalStore::open(f.fixture.store_path())
        .unwrap()
        .insert(other.clone(), now())
        .unwrap();
    let (handle, mut browser) = f.start(true).await;
    browser.login(1).await;
    browser.page(&f.entry.approval_nonce).await;
    for prefix in ["approval", "approvals"] {
        let response = browser
            .request("GET", &format!("/{prefix}/{}", other.approval_nonce))
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            if prefix == "approvals" {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::CONFLICT
            }
        );
        assert!(!response.text().await.unwrap().contains("presence-data"));
    }
    let csrf = {
        let session = handle.session_for_test();
        let session = session.lock().unwrap();
        stellar_agent_approval_remote::session::compute_csrf(
            &session.as_ref().unwrap().csrf_key,
            &other.approval_nonce,
        )
    };
    let digest = stellar_agent_core::approval::presence_consent_view_digest(
        &other,
        &f.fixture.binding(),
        &f.fixture.current_policy(),
    )
    .unwrap();
    for action in ["challenge", "assertion", "reject", "decision", "cancel"] {
        let body = match action {
            "challenge" => json!({"consent_view_digest": hex::encode(digest)}),
            "cancel" => json!({"reason": "operator_cancel"}),
            _ => json!({}),
        };
        let response = browser
            .action(&other.approval_nonce, &csrf, action, &body)
            .await;
        assert_eq!(
            response.status(),
            if matches!(action, "reject" | "decision") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::CONFLICT
            },
            "{action}"
        );
    }
    for path in ["/inbox", "/pending.json"] {
        let body = browser
            .request("GET", path)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(body.contains(&f.entry.approval_nonce));
        assert!(!body.contains(&other.approval_nonce));
    }
    let store = PendingApprovalStore::open(f.fixture.store_path()).unwrap();
    assert_eq!(
        store
            .get(&other.approval_nonce)
            .unwrap()
            .attestation_blob_b64,
        None
    );
    drop(store);
    handle.shutdown().await.unwrap();
}

#[tokio::test]
#[serial_test::serial]
async fn one_shot_refuses_busy_socket() {
    let f = Fixture::new();
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut config = f.config(true).await.unwrap();
    config.bind_addr = socket.local_addr().unwrap();
    let error = start_remote_serve(config)
        .await
        .unwrap_err()
        .into_wallet_error();
    assert_eq!(error.code(), "approval.listener_busy");
    assert!(error.to_string().contains("running inbox"));
}

#[tokio::test]
#[serial_test::serial]
async fn signed_origin_restart_uses_new_policy_and_certificate() {
    let mut f = Fixture::new();
    let (handle, mut browser) = f.start(false).await;
    browser.login(1).await;
    let replacement = pinned_leaf(SIGNED_RP_ID, &rcgen::PKCS_ECDSA_P256_SHA256);
    std::fs::write(f.files.path().join("cert.pem"), replacement.chain_pem()).unwrap();
    std::fs::write(f.files.path().join("key.pem"), &replacement.key_pem).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    Browser::new(handle.local_addr(), SIGNED_ORIGIN)
        .assert_leaf(&f.leaf.cert_pem)
        .await;
    let (csrf, assertion) = browser.assertion(&f.entry.approval_nonce, 2).await;
    assert_eq!(
        browser
            .action(&f.entry.approval_nonce, &csrf, "assertion", &assertion)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        f.stored().mainnet_presence.unwrap().cert_spki_sha256_hex(),
        Some(hex::encode(f.leaf.pin).as_str())
    );
    handle.shutdown().await.unwrap();
    f.fixture
        .sign_signed_origin_policy(&[&fixture_authenticator()], &replacement.pin);
    f.leaf = replacement;
    f.entry = f.fixture.payment(600_000);
    PendingApprovalStore::open(f.fixture.store_path())
        .unwrap()
        .insert(f.entry.clone(), now())
        .unwrap();
    let (handle, mut browser) = f.start(false).await;
    browser.login(3).await;
    let (csrf, assertion) = browser.assertion(&f.entry.approval_nonce, 4).await;
    assert_eq!(
        browser
            .action(&f.entry.approval_nonce, &csrf, "assertion", &assertion)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        f.stored().mainnet_presence.unwrap().cert_spki_sha256_hex(),
        Some(hex::encode(f.leaf.pin).as_str())
    );
    handle.shutdown().await.unwrap();
}

#[tokio::test]
#[serial_test::serial]
async fn testnet_remote_tls_selection_keeps_the_default_path() {
    let f = Fixture::new();
    let mut config = f.fixture.profile().remote_approval.clone().unwrap();
    let (explicit, _) = tls::select_tls(f.fixture.name(), &config, None)
        .await
        .unwrap();
    assert_eq!(explicit.cert_pem, f.leaf.chain_pem().into_bytes());
    let (default_cert, default_key) = tls::tls_file_paths(f.fixture.name()).unwrap();
    assert!(!default_cert.exists() && !default_key.exists());
    for field in ["cert_path", "key_path"] {
        let mut partial = config.clone();
        if field == "cert_path" {
            partial.cert_path = None;
        } else {
            partial.key_path = None;
        }
        let error = tls::select_tls(f.fixture.name(), &partial, None)
            .await
            .unwrap_err()
            .wallet_error();
        assert_eq!(error.code(), "approve.remote_tls_unavailable");
        assert!(error.to_string().contains(field));
        assert!(!default_cert.exists() && !default_key.exists());
    }
    config.cert_path = None;
    config.key_path = None;
    let (generated, _) = tls::select_tls(f.fixture.name(), &config, None)
        .await
        .unwrap();
    let loaded = tls::provision_or_load(f.fixture.name(), &config.rp_id).unwrap();
    assert_eq!(generated.cert_pem, loaded.cert_pem);
    assert_eq!(generated.key_pem, loaded.key_pem);
    assert_ne!(generated.cert_pem, explicit.cert_pem);
}

#[tokio::test]
#[serial_test::serial]
async fn signed_login_advances_once_and_session_reads_compare_only() {
    let mut f = Fixture::new();
    let (handle, mut browser) = f.start(false).await;
    let coordinate = stellar_agent_core::profile::schema::policy_pin_entry_ref(
        &f.fixture.profile().policy_window_state_key_id,
    );
    let read_pin = || {
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .get_password()
            .unwrap()
    };
    let before = read_pin();
    f.fixture
        .sign_signed_origin_policy(&[&fixture_authenticator()], &f.leaf.pin);
    let options: Value = browser
        .request("POST", "/login/challenge")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let issued = read_pin();
    assert_eq!(
        serde_json::from_str::<Value>(&issued).unwrap()["sequence"]
            .as_u64()
            .unwrap(),
        serde_json::from_str::<Value>(&before).unwrap()["sequence"]
            .as_u64()
            .unwrap()
            + 1
    );
    f.fixture
        .sign_signed_origin_policy(&[&fixture_authenticator()], &f.leaf.pin);
    let assertion = fixture_authenticator().assert(
        B64.decode(options["challenge"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        SIGNED_ORIGIN,
        SIGNED_RP_ID,
        5,
        1,
    );
    let response = browser
        .request("POST", "/login/assertion")
        .json(&json!({
            "assertion": {"id": B64.encode(assertion.credential_id), "response": {
                "authenticator_data": B64.encode(assertion.authenticator_data),
                "client_data_json": B64.encode(assertion.client_data_json),
                "signature": B64.encode(assertion.signature_der)
            }}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    browser.cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert_eq!(read_pin(), issued, "login POST compares without advancing");
    for path in ["/static/app.js", "/inbox", "/pending.json"] {
        assert_eq!(
            browser.request("GET", path).send().await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(
            read_pin(),
            issued,
            "session and inbox reads compare without advancing"
        );
    }
    handle.shutdown().await.unwrap();
}

#[tokio::test]
#[serial_test::serial]
async fn signed_origin_trust_comes_from_policy_alone() {
    for chain in [
        stellar_agent_core::profile::caip2::Caip2::Mainnet,
        stellar_agent_core::profile::caip2::Caip2::Testnet,
    ] {
        let mut f = Fixture::on_chain(chain);
        let (handle, mut browser) = f.start(false).await;
        browser.login(1).await;
        f.edit_remote(|remote| remote["allowed_credentials"] = json!(["foreign-credential"]));
        let authority = RemoteApprovalAuthority::for_profile(f.fixture.name()).unwrap();
        let foreign = TestAuthenticator::from_seed([0x22; 32], vec![0x5a; 16]);
        stellar_agent_core::approval::OperatorApprovalCredentialStore::new(
            authority.credentials_path().to_path_buf(),
        )
        .enroll(stellar_agent_core::approval::OperatorApprovalCredential {
            credential_id_b64url: fixture_authenticator().credential_id_b64url(),
            public_key_sec1_b64: foreign.public_key_sec1_b64url(),
            rp_id: SIGNED_RP_ID.to_owned(),
            label: "conflicting enrollment".to_owned(),
            registered_at_unix_ms: now(),
            sign_count: Some(99),
            source: Default::default(),
        })
        .unwrap();
        browser.login(2).await;
        let foreign = TestAuthenticator::from_seed([0x22; 32], vec![0x5a; 16]);
        assert_eq!(
            browser.login_with(&foreign, 3).await,
            StatusCode::BAD_REQUEST
        );
        let profile_only = TestAuthenticator::from_seed([0x23; 32], vec![0x5b; 16]);
        let store_only = TestAuthenticator::from_seed([0x24; 32], vec![0x5c; 16]);
        let both = TestAuthenticator::from_seed([0x25; 32], vec![0x5d; 16]);
        f.edit_remote(|remote| {
            remote["allowed_credentials"] = json!([
                profile_only.credential_id_b64url(),
                both.credential_id_b64url()
            ]);
        });
        let credentials = stellar_agent_core::approval::OperatorApprovalCredentialStore::new(
            authority.credentials_path().to_path_buf(),
        );
        for auth in [&store_only, &both] {
            credentials
                .enroll(stellar_agent_core::approval::OperatorApprovalCredential {
                    credential_id_b64url: auth.credential_id_b64url(),
                    public_key_sec1_b64: auth.public_key_sec1_b64url(),
                    rp_id: SIGNED_RP_ID.to_owned(),
                    label: "unsigned credential".to_owned(),
                    registered_at_unix_ms: now(),
                    sign_count: Some(0),
                    source: Default::default(),
                })
                .unwrap();
        }
        let before = f.counter_bytes();
        for (label, auth) in [
            ("profile only", &profile_only),
            ("store only", &store_only),
            ("both", &both),
        ] {
            assert_eq!(
                browser.login_with(auth, 1).await,
                StatusCode::BAD_REQUEST,
                "{label}"
            );
            assert_eq!(
                f.counter_bytes(),
                before,
                "{label}: refusal writes no counter"
            );
            assert!(f.stored().mainnet_presence.is_none(), "{label}");
        }
        browser.login(3).await;
        f.fixture.sign_signed_origin_policy(
            &[&TestAuthenticator::from_seed([0x22; 32], vec![0x6b; 16])],
            &f.leaf.pin,
        );
        assert_eq!(
            browser.login_with(&fixture_authenticator(), 4).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            browser
                .request("GET", "/inbox")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        handle.shutdown().await.unwrap();
    }
}

#[tokio::test]
#[serial_test::serial]
async fn remote_consent_gate_checks_live_session_and_page_csrf() {
    let f = Fixture::new();
    let (handle, mut browser) = f.start(false).await;
    for path in [
        "/static/mainnet-presence.js",
        "/static/app.js",
        "/static/app-shared.js",
    ] {
        assert_eq!(
            browser.request("GET", path).send().await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
    }
    browser.login(1).await;
    let old_cookie = browser.cookie.clone();
    let page = browser.page(&f.entry.approval_nonce).await;
    let body = json!({"consent_view_digest": page["consent_view_digest"]});
    for (header, csrf) in [
        ("x-stellar-approval-csrf", "wrong"),
        (
            "x-stellar-remote-approval-csrf",
            page["csrf"].as_str().unwrap(),
        ),
    ] {
        let response = browser
            .request(
                "POST",
                &format!("/approval/{}/challenge", f.entry.approval_nonce),
            )
            .header(header, csrf)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    browser.login(2).await;
    let mut request = browser
        .request("GET", "/static/mainnet-presence.js")
        .build()
        .unwrap();
    request
        .headers_mut()
        .insert("cookie", old_cookie.parse().unwrap());
    let response = browser.client.execute(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = browser
        .action(
            &f.entry.approval_nonce,
            page["csrf"].as_str().unwrap(),
            "challenge",
            &body,
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(f.stored().attestation_blob_b64.is_none());
    {
        use stellar_agent_approval_remote::session::{SESSION_ABSOLUTE_TTL, SessionState};
        let state = handle.session_for_test();
        let mut guard = state.lock().unwrap();
        let session = guard.as_ref().unwrap();
        let mut expired = SessionState::generate_at(
            &session.credential_id_b64url,
            Instant::now() - SESSION_ABSOLUTE_TTL - Duration::from_secs(1),
        );
        expired.session_id = session.session_id.clone();
        expired.csrf_key = session.csrf_key;
        *guard = Some(expired);
    }
    assert_eq!(
        browser
            .request("GET", "/static/mainnet-presence.js")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert!(f.stored().attestation_blob_b64.is_none());
    handle.shutdown().await.unwrap();
}

#[tokio::test]
#[serial_test::serial]
async fn signed_origin_reject_requires_an_action_assertion() {
    let f = Fixture::new();
    let (handle, mut browser) = f.start(false).await;
    browser.login(1).await;
    let nonce = &f.entry.approval_nonce;
    let (csrf, assertion) = browser.assertion(nonce, 2).await;
    let before = f.counter_bytes();
    assert_eq!(
        browser
            .action(nonce, &csrf, "reject", &json!({}))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(f.counter_bytes(), before);
    assert!(!matches!(
        f.stored().kind,
        stellar_agent_core::approval::ApprovalKind::Rejected { .. }
    ));
    let response = browser.action(nonce, &csrf, "reject", &assertion).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(matches!(
        f.stored().kind,
        stellar_agent_core::approval::ApprovalKind::Rejected { .. }
    ));
    assert_ne!(f.counter_bytes(), before);
    let after = f.counter_bytes();
    assert_ne!(
        browser
            .action(nonce, &csrf, "reject", &assertion)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(f.counter_bytes(), after);
    handle.shutdown().await.unwrap();
}

#[tokio::test]
#[serial_test::serial]
async fn signed_origin_login_continues_to_the_selected_id() {
    let f = Fixture::new();
    let (mut handle, mut browser) = f.start(true).await;
    let nonce = &f.entry.approval_nonce;
    let response = browser
        .request("GET", &format!("/approvals/{nonce}"))
        .send()
        .await
        .unwrap();
    let html = response.text().await.unwrap();
    assert_eq!(
        island(&html, "login-destination")["destination"],
        format!("/approval/{nonce}")
    );
    assert!(html.contains("/static/signed-login.js"));
    assert!(!html.contains("/bootstrap/"));
    let script = browser
        .request("GET", "/static/signed-login.js")
        .send()
        .await
        .unwrap();
    assert_eq!(script.status(), StatusCode::OK);
    assert_eq!(
        script.text().await.unwrap(),
        include_str!("../src/web/login.js")
    );
    browser.login(1).await;
    let response = browser
        .request("GET", &format!("/approvals/{nonce}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.headers()["location"], format!("/approval/{nonce}"));
    let (csrf, assertion) = browser.assertion(nonce, 2).await;
    assert_eq!(
        browser
            .action(nonce, &csrf, "assertion", &assertion)
            .await
            .status(),
        StatusCode::OK
    );
    let presence = handle
        .take_completion()
        .unwrap()
        .await_presence(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(presence.approval_nonce(), nonce);
    assert!(f.stored().attestation_blob_b64.is_none());
    let tasks = handle.listener_tasks();
    handle.shutdown().await.unwrap();
    assert!(tasks[0].is_finished(), "listener stopped after shutdown");
}

#[test]
fn public_remote_approval_docs_cover_signed_origin_and_counters() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cases: &[(&str, &str, &[&str])] = &[
        (
            "crates/stellar-agent-approval-remote/src/lib.rs",
            "",
            &[
                "policy credentials",
                "counter",
                "commit",
                "reload",
                "one entry",
            ],
        ),
        (
            "crates/stellar-agent-approval-remote/src/tls.rs",
            "",
            &[
                "configured paths",
                "SPKI",
                "fingerprint",
                "public CA",
                "private CA",
                "reload",
                "proxies",
            ],
        ),
        (
            "crates/stellar-agent-core/src/approval/presence.rs",
            "",
            &["Localhost", "strict increase", "commit"],
        ),
        (
            "docs/remote-approval.md",
            "## Trust model",
            &[
                "approval.presence_remote_unsupported",
                "version 5",
                "version 2",
            ],
        ),
        (
            "docs/remote-approval.md",
            "### The `[remote_approval]` profile block",
            &[
                "cert_path",
                "key_path",
                "absolute",
                "working directory",
                "incomplete",
            ],
        ),
        (
            "docs/remote-approval.md",
            "## Signed-origin protected consent",
            &[
                "SPKI",
                "actual stored requirements",
                "before binding",
                "canonical profile",
                "redacted HTTP 404",
                "CLI serving, credential enrollment and installation provisioning work in both builds",
                "fingerprint",
                "allowlist",
                "zero",
                "commit",
                "public-CA",
                "private CA",
                "proxies",
                "restart",
                "reload",
                "approve.remote_tls_unavailable",
                "approval.cert_pin_mismatch",
                "approval.origin_profile_mismatch",
                "--confirm-remote-exposure",
                "--no-open",
                "stderr",
                "token",
                "interruption",
                "approval.listener_busy",
            ],
        ),
        (
            "docs/remote-approval.md",
            "## Starting the standard-testnet listener",
            &["absent", "provisions"],
        ),
        (
            "docs/profiles.md",
            "#### Approval origin configuration",
            &[
                "cert_path",
                "key_path",
                "absolute",
                "working directory",
                "SPKI",
                "allowlist",
                "zero",
                "commit",
                "restart",
                "local-only",
            ],
        ),
        (
            "docs/profiles.md",
            "#### Approval credentials",
            &["HTTPS", "display"],
        ),
        (
            "docs/profiles.md",
            "### Policy and setup diagnostics",
            &[
                "approve.remote_tls_unavailable",
                "approval.cert_pin_mismatch",
                "approval.origin_profile_mismatch",
                "approval.listener_busy",
            ],
        ),
        (
            "docs/cli-reference/index.md",
            "## Mainnet write behavior",
            &["HTTPS", "display"],
        ),
        (
            "docs/cli-reference/profile-and-governance.md",
            "## `approve`",
            &["signed approval origin"],
        ),
        (
            "docs/cli-reference/profile-and-governance.md",
            "### `approve --id <NONCE> --profile <name>`",
            &["stderr"],
        ),
        (
            "docs/cli-reference/profile-and-governance.md",
            "### `approve serve --remote`",
            &[
                "approval.presence_remote_unsupported",
                "cert_path",
                "key_path",
                "working directory",
                "counters",
                "restart",
                "--confirm-remote-exposure",
                "--no-open",
                "stderr",
                "interruption",
                "approval.listener_busy",
            ],
        ),
        (
            "docs/concepts.md",
            "### The attestation",
            &[
                "version 2",
                "counters",
                "zero",
                "commit",
                "HTTPS",
                "display",
                "verification ceremony succeeded",
                "The browser displays the transaction",
                "need not display",
                "without enforcing",
                "zero may follow zero",
                "`--open-by-operator`",
            ],
        ),
        (
            "docs/getting-started.md",
            "## Mainnet configurations and scope",
            &["HTTPS", "display"],
        ),
        (
            "docs/mcp.md",
            "### Classic mainnet authorization",
            &["signed approval origin"],
        ),
        (
            "docs/mcp.md",
            "#### Mainnet x402 calls",
            &["HTTPS", "local inbox"],
        ),
        (
            "docs/maintainers/security-internals.md",
            "#### Mainnet presence consent",
            &[
                "SPKI",
                "forwarded",
                "counters",
                "webauthn_assertion_invalid",
                "approval.presence_invalid",
                "restart",
                "HTTPS",
                "display",
                "`cert_spki_sha256`",
                "policy's pin and digest",
                "holding the attestation HMAC key",
                "misleading local page remains a risk",
                "exposes that seed",
                "operator read or understood",
                "does not certify authenticator hardware",
                "A compromised authenticator or browser",
                "clone detection",
                "Without a signed approval origin",
                "Headless consent",
                "using an owner-pinned credential",
                "without opening a browser or requiring a display",
            ],
        ),
        (
            "skills/stellar-agent-wallet/SKILL.md",
            "",
            &["signed-origin HTTPS"],
        ),
        (
            "skills/stellar-agent-wallet/references/approvals-and-audit.md",
            "### Classic mainnet confirmation",
            &["HTTPS", "display"],
        ),
        (
            "skills/stellar-agent-wallet/references/profiles-and-keys.md",
            "#### Approval origin configuration",
            &[
                "cert_path",
                "key_path",
                "absolute",
                "working directory",
                "SPKI",
                "allowlist",
                "zero",
                "commit",
                "restart",
                "local-only",
            ],
        ),
        (
            "skills/stellar-agent-wallet/references/profiles-and-keys.md",
            "#### Approval credentials",
            &["HTTPS", "display"],
        ),
        (
            "skills/stellar-agent-wallet/references/cli-reference.md",
            "### Mainnet write behavior",
            &["HTTPS", "display"],
        ),
        (
            "skills/stellar-agent-wallet/references/cli-reference.md",
            "### `approve serve --remote`",
            &[
                "approval.presence_remote_unsupported",
                "cert_path",
                "key_path",
                "working directory",
                "counters",
                "restart",
                "--confirm-remote-exposure",
                "--no-open",
                "stderr",
                "interruption",
                "approval.listener_busy",
            ],
        ),
        (
            "skills/stellar-agent-wallet/references/protocols.md",
            "### `stellar_x402_create_payment`",
            &["HTTPS"],
        ),
        (
            "skills/stellar-agent-wallet/references/troubleshooting.md",
            "### Policy and setup diagnostics",
            &[
                "approve.remote_tls_unavailable",
                "approval.cert_pin_mismatch",
                "approval.origin_profile_mismatch",
                "approval.listener_busy",
            ],
        ),
        (
            "crates/stellar-agent-approval-remote/README.md",
            "",
            &[
                "policy credentials",
                "counter",
                "commit",
                "cert_path",
                "key_path",
                "SPKI",
                "fingerprint",
                "public CA",
                "private CA",
                "restart",
                "proxies",
                "--no-open",
                "token",
                "one entry",
                "approval.listener_busy",
            ],
        ),
    ];
    for (path, heading, tokens) in cases {
        let text = std::fs::read_to_string(root.join(path)).unwrap();
        let section = if heading.is_empty() {
            if path.ends_with(".rs") {
                text.lines()
                    .take_while(|line| line.starts_with("//!") || line.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                text.clone()
            }
        } else {
            let (_, tail) = text
                .split_once(heading)
                .unwrap_or_else(|| panic!("{path}: missing section {heading}"));
            tail.lines()
                .skip(1)
                .take_while(|line| !line.starts_with('#'))
                .collect::<Vec<_>>()
                .join("\n")
        }
        .to_ascii_lowercase();
        for token in *tokens {
            assert!(
                section.contains(&token.to_ascii_lowercase()),
                "{path}: {heading}: missing {token}"
            );
        }
        assert!(
            !text.contains("no listener in this release serves"),
            "{path}"
        );
        assert!(
            !text.contains("They grant no runtime remote approval support"),
            "{path}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial]
async fn signed_origin_concurrent_counters_keep_the_highest_value() {
    let f = Fixture::new();
    let (handle, mut first) = f.start(false).await;
    first.login(1).await;
    let mut second = Browser::new(handle.local_addr(), SIGNED_ORIGIN);
    let auth = fixture_authenticator();
    let (a, b) = tokio::join!(first.login_with(&auth, 2), second.login_with(&auth, 3));
    assert!(a == StatusCode::OK || a == StatusCode::BAD_REQUEST);
    assert_eq!(b, StatusCode::OK);
    let counters = String::from_utf8(f.counter_bytes()).unwrap();
    assert_eq!(counters.matches("sign_count = ").count(), 1);
    assert!(counters.contains("sign_count = 3"));
    handle.shutdown().await.unwrap();
}

/// A login completes while another reader holds the policy-state lock for a
/// pin comparison, as a concurrent request of the listener does: the policy
/// loads of the challenge and the assertion share that lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial]
async fn signed_origin_login_proceeds_beside_a_policy_reader() {
    let f = Fixture::new();
    let (handle, mut browser) = f.start(false).await;
    let window =
        stellar_agent_core::profile::schema::default_policy_window_state_path_for(f.fixture.name());
    let reader =
        stellar_agent_core::policy::state_lock::WindowStoreReadLock::acquire_existing_for_with_retry(
            &window,
            &f.fixture.profile().policy_window_state_key_id,
        )
        .unwrap()
        .expect("the fixture's pinning load created the lock file");
    browser.login(1).await;
    drop(reader);
    let counters = String::from_utf8(f.counter_bytes()).unwrap();
    assert_eq!(counters.matches("sign_count = ").count(), 1, "{counters}");
    assert!(counters.contains("sign_count = 1"), "{counters}");
    handle.shutdown().await.unwrap();
}

/// Asserts the retriable busy answer of a busy store, without a session
/// cookie.
async fn assert_busy(response: Response, route: &str) {
    assert_eq!(
        response.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "{route}"
    );
    assert!(!response.headers().contains_key("set-cookie"), "{route}");
    assert_eq!(
        response.json::<Value>().await.unwrap(),
        json!({"error": "store_busy", "retriable": true}),
        "{route}"
    );
}

/// The exclusive policy-state guard of the fixture's window-state entry,
/// held as a policy-state writer holds it.
fn policy_writer(f: &Fixture) -> stellar_agent_core::policy::state_lock::WindowStoreLock {
    stellar_agent_core::policy::state_lock::WindowStoreLock::acquire_for(
        &stellar_agent_core::profile::schema::default_policy_window_state_path_for(
            f.fixture.name(),
        ),
        &f.fixture.profile().policy_window_state_key_id,
    )
    .unwrap()
}

/// The session and asset paths that read the policy through the session
/// check, for the fixture's entry. The approval link comes last, because it
/// renders the login page once the session is gone.
fn session_paths(nonce: &str) -> [String; 9] {
    [
        "/inbox".to_owned(),
        "/pending.json".to_owned(),
        "/static/app.js".to_owned(),
        "/static/app-shared.js".to_owned(),
        "/static/mainnet-presence.js".to_owned(),
        "/static/revoke.js".to_owned(),
        "/static/revoke.css".to_owned(),
        format!("/approval/{nonce}"),
        format!("/approvals/{nonce}"),
    ]
}

/// While a policy-state writer holds the lock, every route that loads the
/// policy answers the retriable busy body: login challenge and assertion,
/// session reads and assets, and consent mutations. No counter, session or
/// approval changes. After the release, the session reads answer again with
/// the same cookie. The consent challenge, the consent assertion and the
/// login assertion then succeed with their same bodies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial]
async fn signed_origin_routes_answer_busy_beside_a_policy_writer() {
    for chain in [
        stellar_agent_core::profile::caip2::Caip2::Mainnet,
        stellar_agent_core::profile::caip2::Caip2::Testnet,
    ] {
        let f = Fixture::on_chain(chain);
        let second_entry = f.fixture.payment(600_000);
        PendingApprovalStore::open(f.fixture.store_path())
            .unwrap()
            .insert(second_entry.clone(), now())
            .unwrap();
        let (handle, mut browser) = f.start(false).await;
        browser.login(1).await;
        let nonce = f.entry.approval_nonce.clone();
        let (csrf, consent) = browser.assertion(&nonce, 2).await;
        let second = &second_entry.approval_nonce;
        let second_page = browser.page(second).await;
        let second_csrf = second_page["csrf"].as_str().unwrap().to_owned();
        let second_challenge = json!({"consent_view_digest": second_page["consent_view_digest"]});
        let other = Browser::new(handle.local_addr(), SIGNED_ORIGIN);
        let login = other.login_body(&fixture_authenticator(), 3).await;
        let counters = f.counter_bytes();
        let stored = serde_json::to_value(f.stored()).unwrap();
        let session = browser.cookie.clone();

        let writer = policy_writer(&f);
        assert_busy(
            other
                .request("POST", "/login/challenge")
                .send()
                .await
                .unwrap(),
            "login challenge",
        )
        .await;
        assert_busy(
            other
                .request("POST", "/login/assertion")
                .json(&login)
                .send()
                .await
                .unwrap(),
            "login assertion",
        )
        .await;
        for path in session_paths(&nonce) {
            assert_busy(browser.request("GET", &path).send().await.unwrap(), &path).await;
        }
        assert_busy(
            browser
                .action(second, &second_csrf, "challenge", &second_challenge)
                .await,
            "consent challenge",
        )
        .await;
        for action in ["assertion", "reject", "revoke", "cancel"] {
            assert_busy(
                browser.action(&nonce, &csrf, action, &consent).await,
                action,
            )
            .await;
        }
        assert_eq!(f.counter_bytes(), counters);
        assert_eq!(serde_json::to_value(f.stored()).unwrap(), stored);
        assert_eq!(browser.cookie, session);
        drop(writer);

        for path in session_paths(&nonce) {
            let status = browser.request("GET", &path).send().await.unwrap().status();
            assert!(
                status == StatusCode::OK || status == StatusCode::TEMPORARY_REDIRECT,
                "{path}: {status}"
            );
        }
        let response = browser
            .action(second, &second_csrf, "challenge", &second_challenge)
            .await;
        assert_eq!(response.status(), StatusCode::OK, "consent challenge");
        let response = browser.action(&nonce, &csrf, "assertion", &consent).await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{}",
            response.text().await.unwrap()
        );
        assert!(f.stored().attestation_blob_b64.is_some());
        assert_eq!(
            other
                .request("POST", "/login/challenge")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let response = other
            .request("POST", "/login/assertion")
            .json(&login)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "login assertion");
        let counters = String::from_utf8(f.counter_bytes()).unwrap();
        assert!(counters.contains("sign_count = 3"), "{counters}");
        handle.shutdown().await.unwrap();
    }
}

/// An invalid, a missing and a rolled-back policy keep their answers on the
/// routes that answer busy beside a writer: the login refuses as an invalid
/// assertion, and a session check drops the session and answers 404.
#[tokio::test]
#[serial_test::serial]
async fn signed_origin_routes_keep_their_answers_for_an_invalid_policy() {
    let mut f = Fixture::new();
    let (handle, mut browser) = f.start(false).await;
    let policy_path = f.fixture.policy_path();
    let older = std::fs::read_to_string(&policy_path).unwrap();
    f.fixture
        .sign_signed_origin_policy(&[&fixture_authenticator()], &f.leaf.pin);
    let current = std::fs::read_to_string(&policy_path).unwrap();
    let hidden = policy_path.with_extension("hidden");
    let nonce = f.entry.approval_nonce.clone();
    let mut count = 0;
    for variant in ["invalid", "missing", "rolled back"] {
        count += 2;
        browser.login(count - 1).await;
        let page = browser.page(&nonce).await;
        let csrf = page["csrf"].as_str().unwrap().to_owned();
        let other = Browser::new(handle.local_addr(), SIGNED_ORIGIN);
        let login = other.login_body(&fixture_authenticator(), count).await;
        let counters = f.counter_bytes();
        match variant {
            "invalid" => std::fs::write(&policy_path, "not a policy").unwrap(),
            "missing" => std::fs::rename(&policy_path, &hidden).unwrap(),
            _ => std::fs::write(&policy_path, &older).unwrap(),
        }
        for response in [
            other
                .request("POST", "/login/challenge")
                .send()
                .await
                .unwrap(),
            other
                .request("POST", "/login/assertion")
                .json(&login)
                .send()
                .await
                .unwrap(),
        ] {
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{variant}");
            assert_eq!(
                response.json::<Value>().await.unwrap(),
                json!({"error": "webauthn_assertion_invalid"}),
                "{variant}"
            );
        }
        let response = browser
            .action(
                &nonce,
                &csrf,
                "challenge",
                &json!({"consent_view_digest": page["consent_view_digest"]}),
            )
            .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{variant}");
        assert_eq!(f.counter_bytes(), counters, "{variant}");
        if variant == "missing" {
            std::fs::rename(&hidden, &policy_path).unwrap();
        }
        std::fs::write(&policy_path, &current).unwrap();
        assert_eq!(
            browser
                .request("GET", "/inbox")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND,
            "{variant}: the refused session stays dropped"
        );
    }
    handle.shutdown().await.unwrap();
}

/// Signs a newer policy, pins it with an advancing load, and restores the
/// older signed policy, which every load then refuses as a rollback.
fn roll_back(f: &mut Fixture) {
    let path = f.fixture.policy_path();
    let older = std::fs::read_to_string(&path).unwrap();
    f.fixture
        .sign_signed_origin_policy(&[&fixture_authenticator()], &f.leaf.pin);
    f.fixture.authority().load_current().unwrap();
    std::fs::write(&path, older).unwrap();
    assert_eq!(
        f.fixture
            .authority()
            .load_current_compare_only()
            .unwrap_err()
            .code(),
        "approval.presence_policy_unavailable"
    );
}

/// The counter file of the fixture, when it exists.
fn counters(f: &Fixture) -> Option<Vec<u8>> {
    std::fs::read(
        RemoteApprovalAuthority::for_profile(f.fixture.name())
            .unwrap()
            .credentials_path(),
    )
    .ok()
}

/// Whether the listener holds a live session.
fn has_session(handle: &RemoteServeHandle) -> bool {
    handle.session_for_test().lock().unwrap().is_some()
}

/// Login family. Under a rolled-back policy and a held writer, the login
/// challenge and assertion answer busy and change nothing. After the
/// release each refuses as an invalid assertion, with no session or counter.
#[tokio::test]
#[serial_test::serial]
async fn a_rolled_back_policy_answers_busy_then_refuses_the_login() {
    let mut f = Fixture::new();
    let (handle, browser) = f.start(false).await;
    let login = browser.login_body(&fixture_authenticator(), 1).await;
    roll_back(&mut f);
    let before = counters(&f);

    let writer = policy_writer(&f);
    let challenge = browser.request("POST", "/login/challenge").send().await;
    assert_busy(challenge.unwrap(), "login challenge").await;
    let assertion = browser.request("POST", "/login/assertion").json(&login);
    assert_busy(assertion.send().await.unwrap(), "login assertion").await;
    assert_eq!(counters(&f), before);
    assert!(!has_session(&handle));
    drop(writer);

    for path in ["/login/challenge", "/login/assertion"] {
        let response = browser
            .request("POST", path)
            .json(&login)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        assert!(!response.headers().contains_key("set-cookie"), "{path}");
        assert_eq!(
            response.json::<Value>().await.unwrap(),
            json!({"error": "webauthn_assertion_invalid"}),
            "{path}"
        );
    }
    assert_eq!(counters(&f), before);
    assert!(!has_session(&handle));
    handle.shutdown().await.unwrap();
}

/// Session family. Under a rolled-back policy and a held writer, every
/// session read and asset answers busy and keeps the session. After the
/// release the first read drops it, and each answers as without a session.
#[tokio::test]
#[serial_test::serial]
async fn a_rolled_back_policy_answers_busy_then_drops_the_session() {
    let mut f = Fixture::new();
    let (handle, mut browser) = f.start(false).await;
    browser.login(1).await;
    let nonce = f.entry.approval_nonce.clone();
    roll_back(&mut f);

    let writer = policy_writer(&f);
    for path in session_paths(&nonce) {
        assert_busy(browser.request("GET", &path).send().await.unwrap(), &path).await;
    }
    assert!(has_session(&handle));
    drop(writer);

    for path in session_paths(&nonce) {
        let response = browser.request("GET", &path).send().await.unwrap();
        let expected = if path.starts_with("/approvals/") {
            StatusCode::OK
        } else {
            StatusCode::NOT_FOUND
        };
        assert_eq!(response.status(), expected, "{path}");
    }
    assert!(!has_session(&handle));
    handle.shutdown().await.unwrap();
}

/// Consent family. Under a rolled-back policy and a held writer, the consent
/// challenge, assertion, rejection and revocation answer busy and change
/// nothing. After the release each refuses at the session check.
#[tokio::test]
#[serial_test::serial]
async fn a_rolled_back_policy_answers_busy_then_refuses_consent() {
    let mut f = Fixture::new();
    let (handle, mut browser) = f.start(false).await;
    browser.login(1).await;
    let nonce = f.entry.approval_nonce.clone();
    let page = browser.page(&nonce).await;
    let challenge = json!({"consent_view_digest": page["consent_view_digest"]});
    let (csrf, consent) = browser.assertion(&nonce, 2).await;
    let actions = [
        ("challenge", &challenge),
        ("assertion", &consent),
        ("reject", &consent),
        ("revoke", &consent),
    ];
    roll_back(&mut f);
    let before = counters(&f);
    let stored = serde_json::to_value(f.stored()).unwrap();

    let writer = policy_writer(&f);
    for (action, body) in actions {
        assert_busy(browser.action(&nonce, &csrf, action, body).await, action).await;
    }
    assert_eq!(counters(&f), before);
    assert_eq!(serde_json::to_value(f.stored()).unwrap(), stored);
    assert!(has_session(&handle));
    drop(writer);

    for (action, body) in actions {
        let response = browser.action(&nonce, &csrf, action, body).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{action}");
    }
    assert_eq!(counters(&f), before);
    assert_eq!(serde_json::to_value(f.stored()).unwrap(), stored);
    assert!(!has_session(&handle));
    handle.shutdown().await.unwrap();
}

/// Ceremony family. Under a rolled-back policy and a held writer, a cancel
/// answers busy. After the release it refuses at the session check, and the
/// ceremony receives no completion.
#[tokio::test]
#[serial_test::serial]
async fn a_rolled_back_policy_answers_busy_then_refuses_the_cancel() {
    let mut f = Fixture::new();
    let (mut handle, mut browser) = f.start(true).await;
    browser.login(1).await;
    let nonce = f.entry.approval_nonce.clone();
    let csrf = browser.page(&nonce).await["csrf"]
        .as_str()
        .unwrap()
        .to_owned();
    let cancel = json!({"reason": "operator_cancel"});
    roll_back(&mut f);

    let writer = policy_writer(&f);
    assert_busy(
        browser.action(&nonce, &csrf, "cancel", &cancel).await,
        "cancel",
    )
    .await;
    assert!(has_session(&handle));
    drop(writer);

    let response = browser.action(&nonce, &csrf, "cancel", &cancel).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(!has_session(&handle));
    let pending = handle
        .take_completion()
        .unwrap()
        .await_presence(Instant::now())
        .await
        .unwrap_err();
    assert_eq!(pending.code(), "approval.presence_expired", "no completion");
    handle.shutdown().await.unwrap();
}

/// A rejection beside a held writer answers busy and leaves the entry and
/// the counter unchanged. After the release, the same body, cookie and CSRF
/// value reject the entry once, without consent, and a replay fails.
#[tokio::test]
#[serial_test::serial]
async fn signed_origin_reject_retries_after_policy_busy() {
    let f = Fixture::new();
    let (handle, mut browser) = f.start(false).await;
    browser.login(1).await;
    let nonce = &f.entry.approval_nonce;
    let (csrf, assertion) = browser.assertion(nonce, 2).await;
    let before = f.counter_bytes();
    let stored = serde_json::to_value(f.stored()).unwrap();

    let writer = policy_writer(&f);
    assert_busy(
        browser.action(nonce, &csrf, "reject", &assertion).await,
        "reject",
    )
    .await;
    assert_eq!(f.counter_bytes(), before);
    assert_eq!(serde_json::to_value(f.stored()).unwrap(), stored);
    drop(writer);

    let response = browser.action(nonce, &csrf, "reject", &assertion).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.json::<Value>().await.unwrap()["status"],
        "rejected"
    );
    let entry = f.stored();
    assert!(matches!(
        entry.kind,
        stellar_agent_core::approval::ApprovalKind::Rejected { .. }
    ));
    assert!(entry.attestation_blob_b64.is_none());
    assert_ne!(f.counter_bytes(), before);
    let after = f.counter_bytes();
    let replay = browser.action(nonce, &csrf, "reject", &assertion).await;
    assert_ne!(replay.status(), StatusCode::OK);
    assert_eq!(f.counter_bytes(), after);
    handle.shutdown().await.unwrap();
}

/// A ceremony cancel beside a held writer answers busy and changes nothing:
/// the challenge and the completion stay pending, so the assertion then
/// completes the ceremony. In a second ceremony, the same cancel body
/// answers busy, then cancels once the writer releases.
#[tokio::test]
#[serial_test::serial]
async fn signed_origin_cancel_retries_after_policy_busy() {
    {
        let f = Fixture::new();
        let (mut handle, mut browser) = f.start(true).await;
        browser.login(1).await;
        let nonce = &f.entry.approval_nonce;
        let (csrf, consent) = browser.assertion(nonce, 2).await;
        let cancel = json!({"reason": "browser_unavailable"});
        let writer = policy_writer(&f);
        assert_busy(
            browser.action(nonce, &csrf, "cancel", &cancel).await,
            "cancel",
        )
        .await;
        drop(writer);
        let response = browser.action(nonce, &csrf, "assertion", &consent).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.json::<Value>().await.unwrap()["status"],
            "presence_verified"
        );
        let presence = handle
            .take_completion()
            .unwrap()
            .await_presence(Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(presence.approval_nonce(), nonce.as_str());
        handle.shutdown().await.unwrap();
    }
    let f = Fixture::new();
    let (mut handle, mut browser) = f.start(true).await;
    browser.login(1).await;
    let nonce = &f.entry.approval_nonce;
    let csrf = browser.page(nonce).await["csrf"]
        .as_str()
        .unwrap()
        .to_owned();
    let cancel = json!({"reason": "operator_cancel"});
    let writer = policy_writer(&f);
    assert_busy(
        browser.action(nonce, &csrf, "cancel", &cancel).await,
        "cancel",
    )
    .await;
    drop(writer);
    let response = browser.action(nonce, &csrf, "cancel", &cancel).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.json::<Value>().await.unwrap(),
        json!({"status": "canceled"})
    );
    let canceled = handle
        .take_completion()
        .unwrap()
        .await_presence(Instant::now() + Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(canceled.code(), "approval.presence_canceled");
    assert!(f.stored().attestation_blob_b64.is_none());
    handle.shutdown().await.unwrap();
}

#[tokio::test]
#[serial_test::serial]
async fn approval_link_path_serves_the_id() {
    let f = Fixture::new();
    let (handle, mut browser) = f.start(true).await;
    let path = format!("/approvals/{}", f.entry.approval_nonce);
    let html = browser
        .request("GET", &path)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(
        island(&html, "login-destination")["destination"],
        format!("/approval/{}", f.entry.approval_nonce)
    );
    assert!(!html.contains("/bootstrap/") && !html.contains("?token="));
    browser.login(1).await;
    let response = browser.request("GET", &path).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = response.headers()["location"].to_str().unwrap();
    assert_eq!(location, format!("/approval/{}", f.entry.approval_nonce));
    let page = browser
        .request("GET", location)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(
        island(&page, "presence-data")["nonce"],
        f.entry.approval_nonce
    );
    handle.shutdown().await.unwrap();
}
