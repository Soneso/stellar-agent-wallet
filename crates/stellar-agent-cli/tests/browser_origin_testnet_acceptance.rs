//! Live protected Testnet browser-origin acceptance with real Chromium WebAuthn
//! (fresh CDP virtual authenticator), signed-origin enrollment, real CLI consent
//! children, direct and queued delivery verification, and isolated controls.
#![allow(
    clippy::panic,
    clippy::print_stdout,
    clippy::too_many_lines,
    reason = "fixed refusal diagnostics, sanitized acceptance evidence, and end-to-end browser steps"
)]

mod acceptance;
#[path = "../src/acceptance_storage.rs"]
mod acceptance_storage;

use acceptance::{
    browser::{
        self, AUTHENTICATOR_MODE, AssertionReuseReport, AttemptPaths, BrowserBackend,
        BrowserSessionDriver, BrowserWaitStep, ENROLL_SESSION_PROOF_KEY, ENROLLMENT_SURFACE,
        EnrolledCredential, EnrollmentFailuresReport, EnrollmentMode, IsolatedControlProfile,
        IsolatedControlReport, LIVE_COMPLETE_EVIDENCE, ManagedBrowser, OBSERVATION_PREFIX,
        OneShotCeremonyHost, OneShotUvOffOutcome, OneShotUvOnOutcome, PageConsentObservation,
        PeerProbeReport, READINESS_CHILD, READINESS_PREFIX, ReadinessPermit, ReadinessRunner,
        RegistrationMutation, RejectAndCancelReport, Route, SeededSubject, StaleListenerReport,
        SystemHost, TlsFiles, TrustAndAdmissionReport, WORKER, acquire_readiness_permit,
        build_mutated_registration_payload, check_expired_bootstrap_reply,
        check_registration_rejection_reply, check_reused_bootstrap_reply,
        execute_oneshot_uv_off_then_fresh_ceremony, initialize_nss_home, refused,
        resolve_consent_handoff_origin,
    },
    consent::{
        self, ConsentSurface, ConsentTarget, ContentionHolder, QueuedRecovery, RunningInboxChild,
        RunningOneShotChild,
    },
    payment_proof::{
        ExpectedPayment, ProvenPayment, funded_accounts, parked_payment, prove_payment,
        read_accounts, settled_payment,
    },
    platform::{self, Adapter, ChildContext, Inputs, Secrets},
    providers::{Environment, RealFactory, Refusal},
};
use chromiumoxide::{
    Page,
    cdp::{
        browser_protocol::web_authn::{
            AddVirtualAuthenticatorParams, AuthenticatorId, AuthenticatorProtocol,
            AuthenticatorTransport, EnableParams, SetUserVerifiedParams,
            VirtualAuthenticatorOptions,
        },
        js_protocol::runtime::EvaluateParams,
    },
};
use futures::StreamExt as _;
use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    process::Command,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use stellar_agent_approval_remote::{
    RemoteServeConfig,
    enroll_listener::{SignedEnrollmentConfig, start_signed_enrollment},
    signed_origin_test_leaf, start_remote_serve,
    test_helpers::{ControlledPages, PeerTrust, peer_request},
};
use stellar_agent_approval_ui::{
    DecisionContext, PageIdentity,
    operator_enroll::{OperatorEnrollAwaitError, start_presence_approval_enroll},
};
use stellar_agent_core::{
    approval::{
        APPROVED_MESSAGE, ApprovalContext, PendingApprovalStore, RemoteApprovalAuthority,
        presence::PRESENCE_RP_ID, subject::SubjectKind,
    },
    profile::{Profile, loader, owner_key::OwnerKeyContext, schema::ProviderRole},
    protected::verified_policy::VerifiedPolicy,
};
use stellar_agent_network::{
    StellarRpcClient,
    friendbot::default_friendbot_url,
    keyring::live::{LivePlatformKeyring, init_platform_keyring_store_live},
    policy_state::{FloorSource, PersistedWindowStore},
    rpc_endpoint::profile_rpc_client,
};
use stellar_agent_test_support::testnet_helpers::friendbot_fund;
use tokio::{sync::Mutex as AsyncMutex, task::JoinHandle};

const STEP_TIMEOUT: Duration = Duration::from_secs(30);
const CHILD_START_TIMEOUT: Duration = Duration::from_secs(30);
const CHILD_STOP_TIMEOUT: Duration = Duration::from_secs(20);
const AUTHORITY_INVALID: &str = "ERR_CERT_AUTHORITY_INVALID";
const CONTROL_RP_ID: &str = "control.example.invalid";
const FOREIGN_RP_HOST: &str = "foreign.example.invalid";
const DEMO_DESTINATION: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
const DEMO_AMOUNT_STROOPS: i64 = 10_000_000;
const DEMO_TTL_MS: u64 = 600_000;
/// What the consent page shows for a canceled ceremony: the authenticator
/// declined user verification, or the operator canceled. A browser without
/// WebAuthn gets another text, which also ends in "no approval is recorded.".
const CEREMONY_CANCELED: &str = "Protected consent is canceled; no approval is recorded.";

/// Counts every WebAuthn assertion request and POST before any click runs.
const DRIVER_COUNTER: &str = r"(() => {
  window.__presenceDriverCalls = 0;
  const credentials = navigator.credentials;
  if (credentials && credentials.get) {
    const get = credentials.get.bind(credentials);
    credentials.get = function (options) {
      window.__presenceDriverCalls += 1;
      return get(options);
    };
  }
  const fetch = window.fetch.bind(window);
  window.fetch = function (input, init) {
    if (init && String(init.method).toUpperCase() === 'POST') {
      window.__presenceDriverCalls += 1;
    }
    return fetch(input, init);
  };
})();";

/// Captures the RP ID and decoded clientDataJSON of every WebAuthn assertion.
const ASSERTION_RECORDER: &str = r"(() => {
  const credentials = navigator.credentials;
  if (!credentials || !credentials.get) { return; }
  const get = credentials.get.bind(credentials);
  credentials.get = function (options) {
    window.__presenceRpId = options && options.publicKey ? options.publicKey.rpId : null;
    window.__presenceUv = options && options.publicKey ? options.publicKey.userVerification : null;
    return get(options).then(function (assertion) {
      window.__presenceClient = JSON.parse(new TextDecoder().decode(assertion.response.clientDataJSON));
      return assertion;
    });
  };
})();";

struct Process;
impl Environment for Process {
    fn get(&self, name: &str) -> Result<String, std::env::VarError> {
        std::env::var(name)
    }
    fn present(&self, name: &str) -> bool {
        std::env::var_os(name).is_some()
    }
}

struct Native(Arc<AtomicBool>);
impl Adapter for Native {
    fn initialize(&self) -> Result<(), Refusal> {
        if std::env::consts::OS != "linux" || keyring_core::get_default_store().is_some() {
            return Err(platform::refused("native", "fresh_linux_process_required"));
        }
        init_platform_keyring_store_live(LivePlatformKeyring::acknowledge_real_platform_keyring())
            .map_err(|_| platform::refused("native", "initialization_failed"))
    }
    fn command(&self, binary: &Path, home: &Path) -> Result<Command, Refusal> {
        let argument = acceptance_storage::child_argument(
            true,
            Some("platform"),
            Some("real-platform-keyring"),
        )
        .map_err(|_| platform::refused("child", "grant_failed"))?
        .ok_or_else(|| platform::refused("child", "grant_missing"))?;
        browser::native_cli_command(binary, home, argument)
    }
    fn primary(&self, profile: &Profile) -> Result<StellarRpcClient, Refusal> {
        stellar_agent_network::rpc_endpoint::profile_rpc_client(
            profile,
            ProviderRole::Primary,
            &profile.rpc_url,
        )
        .map_err(|_| platform::refused("readiness", "client_failed"))
    }
    fn grant(&self) -> &str {
        "--test-live-platform-keyring"
    }
    fn cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
            || std::env::var_os("STELLAR_AGENT_HOME")
                .is_some_and(|home| Path::new(&home).join("cancel-request").exists())
    }
}

/// Live headless Chromium backend plugged into `ManagedBrowser` so every browser
/// resource belongs to the attempt, starts from a cleared allowlisted environment,
/// and retains state after any termination or cleanup failure. Only Chromium's
/// short Unix socket directory lives outside the attempt root.
struct LiveChromiumBackend {
    chromium_path: PathBuf,
    certutil_path: PathBuf,
    resolver_rules: Option<String>,
}

type OwnedBrowser = ManagedBrowser<LiveChromiumBackend>;

impl BrowserBackend for LiveChromiumBackend {
    type Process = browser::ChromiumProcess;
    type Handler = JoinHandle<()>;
    type Page = Page;
    type AuthId = AuthenticatorId;

    fn prepare_nss(
        &self,
        nss_home: &Path,
        tmp_dir: &Path,
        optional_ca_pem: Option<&Path>,
    ) -> Result<(), Refusal> {
        initialize_nss_home(&self.certutil_path, nss_home, tmp_dir, optional_ca_pem)
    }

    fn launch_process<'a>(
        &'a self,
        profile_dir: &'a Path,
        nss_home: &'a Path,
        tmp_dir: &'a Path,
        chromium_tmp_dir: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<(Self::Process, Self::Handler), Refusal>> + 'a>> {
        Box::pin(async move {
            let (browser, mut handler) = browser::launch_chromium_in_attempt(
                &self.chromium_path,
                profile_dir,
                nss_home,
                tmp_dir,
                chromium_tmp_dir,
                self.resolver_rules.as_deref(),
                STEP_TIMEOUT,
            )
            .await?;
            let handler_task = tokio::spawn(async move { while handler.next().await.is_some() {} });
            Ok((browser, handler_task))
        })
    }

    fn open_page<'a>(
        &'a self,
        process: &'a Self::Process,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Page, Refusal>> + 'a>> {
        Box::pin(async move {
            timed(process.browser.new_page("about:blank"))
                .await?
                .map_err(|_| refused("browser", "page_failed"))
        })
    }

    fn install_scripts<'a>(
        &'a self,
        page: &'a Self::Page,
    ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>> {
        Box::pin(async move {
            timed(page.evaluate_on_new_document(DRIVER_COUNTER))
                .await?
                .map_err(|_| refused("browser", "script_install_failed"))?;
            timed(page.evaluate_on_new_document(ASSERTION_RECORDER))
                .await?
                .map_err(|_| refused("browser", "script_install_failed"))?;
            timed(page.execute(EnableParams::default()))
                .await?
                .map_err(|_| refused("browser", "webauthn_enable_failed"))?;
            Ok(())
        })
    }

    fn add_authenticator<'a>(
        &'a self,
        page: &'a Self::Page,
    ) -> Pin<Box<dyn Future<Output = Result<Self::AuthId, Refusal>> + 'a>> {
        Box::pin(async move {
            let auth_options = VirtualAuthenticatorOptions::builder()
                .protocol(AuthenticatorProtocol::Ctap2)
                .transport(AuthenticatorTransport::Internal)
                .has_user_verification(true)
                .is_user_verified(true)
                .has_resident_key(true)
                .automatic_presence_simulation(true)
                .build()
                .map_err(|_| refused("browser", "authenticator_config_failed"))?;
            let authenticator =
                timed(page.execute(AddVirtualAuthenticatorParams::new(auth_options)))
                    .await?
                    .map_err(|_| refused("browser", "authenticator_add_failed"))?
                    .result
                    .authenticator_id
                    .clone();
            Ok(authenticator)
        })
    }

    fn close_process<'a>(
        &'a self,
        process: &'a mut Self::Process,
    ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>> {
        Box::pin(async move {
            match tokio::time::timeout(Duration::from_secs(10), process.browser.close()).await {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(_)) | Err(_) => Err(refused("browser", "close_failed")),
            }
        })
    }

    fn kill_process<'a>(
        &'a self,
        process: &'a mut Self::Process,
    ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>> {
        Box::pin(async move { process.terminate() })
    }

    fn wait_process<'a>(
        &'a self,
        process: &'a mut Self::Process,
    ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>> {
        Box::pin(async move { process.wait(Duration::from_secs(5)).await })
    }

    fn join_handler<'a>(
        &'a self,
        mut handler: Self::Handler,
    ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>> {
        Box::pin(async move {
            match tokio::time::timeout(Duration::from_secs(5), &mut handler).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(refused("browser", "handler_join_failed")),
                Err(_) => {
                    handler.abort();
                    let _ = tokio::time::timeout(Duration::from_secs(2), handler).await;
                    Err(refused("browser", "handler_join_failed"))
                }
            }
        })
    }

    fn drop_terminate(
        &self,
        process: Option<Self::Process>,
        handler: Option<Self::Handler>,
    ) -> bool {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                let mut terminated = true;
                if let Some(mut browser) = process {
                    let kill_ok = browser.terminate().is_ok();
                    let wait_ok = browser.wait(Duration::from_secs(5)).await.is_ok();
                    terminated = kill_ok && wait_ok;
                }
                if let Some(mut handle) = handler {
                    let join_ok = matches!(
                        tokio::time::timeout(Duration::from_secs(5), &mut handle).await,
                        Ok(Ok(()))
                    );
                    if !join_ok {
                        handle.abort();
                        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
                        terminated = false;
                    }
                }
                terminated
            })
        })
    }
}

async fn launch_owned_browser(
    attempt_paths: &AttemptPaths,
    chromium_path: &Path,
    certutil_path: &Path,
    optional_ca_pem: Option<&Path>,
    resolver_rules: Option<&str>,
) -> Result<OwnedBrowser, Refusal> {
    let backend = LiveChromiumBackend {
        chromium_path: chromium_path.to_path_buf(),
        certutil_path: certutil_path.to_path_buf(),
        resolver_rules: resolver_rules.map(str::to_owned),
    };
    ManagedBrowser::launch(backend, attempt_paths, optional_ca_pem)
        .await
        .map_err(browser::LaunchFailure::into_refusal)
}

async fn timed<T>(step: impl Future<Output = T>) -> Result<T, Refusal> {
    tokio::time::timeout(STEP_TIMEOUT, step)
        .await
        .map_err(|_| refused("browser", "step_timeout"))
}

enum NavResult {
    Loaded(String),
    Refused(String),
}

async fn navigate(page: &Page, url: &str) -> Result<NavResult, Refusal> {
    match timed(page.goto(url)).await? {
        Ok(_) => {
            let body = eval_json(page, "document.body ? document.body.innerText : ''")
                .await
                .unwrap_or(serde_json::Value::Null)
                .as_str()
                .unwrap_or_default()
                .to_owned();
            if body.contains(AUTHORITY_INVALID) {
                Ok(NavResult::Refused(body))
            } else {
                Ok(NavResult::Loaded(body))
            }
        }
        Err(error) => Ok(NavResult::Refused(error.to_string())),
    }
}

async fn eval_json(page: &Page, expression: &str) -> Result<serde_json::Value, Refusal> {
    let params = EvaluateParams::builder()
        .expression(expression)
        .await_promise(true)
        .return_by_value(true)
        .build()
        .map_err(|_| refused("browser", "eval_params_failed"))?;
    let result = timed(page.evaluate(params))
        .await?
        .map_err(|_| refused("browser", "eval_failed"))?;
    Ok(result.into_value().unwrap_or(serde_json::Value::Null))
}

async fn eval_string(page: &Page, expression: &str) -> Result<String, Refusal> {
    Ok(eval_json(page, expression)
        .await?
        .as_str()
        .unwrap_or_default()
        .to_owned())
}

async fn wait_for_str(
    page: &Page,
    expression: &str,
    expected: &str,
    step: BrowserWaitStep,
) -> Result<(), Refusal> {
    browser::wait_for_browser_str(
        || eval_json(page, expression),
        expected,
        STEP_TIMEOUT,
        step.code(),
    )
    .await
}

async fn wait_text_contains(page: &Page, id: &str, needle: &str) -> Result<String, Refusal> {
    let deadline = Instant::now() + STEP_TIMEOUT;
    let expr = format!("(document.getElementById('{id}')?.textContent || '')");
    loop {
        if let Ok(text) = eval_string(page, &expr).await
            && text.contains(needle)
        {
            return Ok(text);
        }
        if Instant::now() >= deadline {
            return Err(refused("browser", "text_timeout"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn click_selector(page: &Page, selector: &str) -> Result<(), Refusal> {
    let deadline = Instant::now() + STEP_TIMEOUT;
    let element = loop {
        match timed(page.find_element(selector)).await? {
            Ok(element) => break element,
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(_) => return Err(refused("browser", "element_missing")),
        }
    };
    timed(element.click())
        .await?
        .map_err(|_| refused("browser", "click_failed"))?;
    Ok(())
}

async fn type_selector(page: &Page, selector: &str, text: &str) -> Result<(), Refusal> {
    let deadline = Instant::now() + STEP_TIMEOUT;
    let element = loop {
        match timed(page.find_element(selector)).await? {
            Ok(element) => break element,
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(_) => return Err(refused("browser", "element_missing")),
        }
    };
    timed(element.click())
        .await?
        .map_err(|_| refused("browser", "focus_failed"))?;
    timed(element.type_str(text))
        .await?
        .map_err(|_| refused("browser", "type_failed"))?;
    Ok(())
}

async fn wait_ready_without_ceremony(page: &Page, step: BrowserWaitStep) -> Result<bool, Refusal> {
    wait_for_str(
        page,
        "document.documentElement.getAttribute('data-presence') || ''",
        "ready",
        step,
    )
    .await?;
    let calls = eval_json(page, "window.__presenceDriverCalls || 0")
        .await?
        .as_u64()
        .unwrap_or(1);
    Ok(calls == 0)
}

fn parse_approval_origin(
    origin: &str,
    pin: &[u8; 32],
) -> Result<stellar_agent_core::policy::v1::approval_origin::ApprovalOrigin, Refusal> {
    let mut fields = toml_edit::Table::new();
    fields["approval_origin"] = toml_edit::value(origin);
    fields["approval_cert_spki_sha256"] = toml_edit::value(hex::encode(pin));
    let (parsed, _) = stellar_agent_core::policy::v1::approval_origin::validate_bootstrap(&fields)
        .map_err(|_| refused("origin", "invalid"))?;
    parsed.ok_or_else(|| refused("origin", "missing"))
}

fn free_loopback_port() -> Result<u16, Refusal> {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .map(|addr| addr.port())
        .map_err(|_| refused("network", "ephemeral_port_failed"))
}

fn challenge_script(nonce: &str) -> String {
    format!(
        "(async () => {{ const d = JSON.parse(document.getElementById('presence-data').textContent);\
         const r = await fetch('/approval/{nonce}/challenge', {{ method: 'POST', credentials: 'same-origin',\
         headers: {{ 'Content-Type': 'application/json', 'X-Stellar-Approval-CSRF': d.csrf,\
         'X-Session-Proof': window.sessionStorage.getItem(d.storageKey) || '' }},\
         body: JSON.stringify({{ consent_view_digest: d.consent_view_digest }}) }});\
         let body = null; try {{ body = await r.json(); }} catch (_) {{}} return {{ status: r.status, body }}; }})()"
    )
}

fn get_assertion_script(options: &serde_json::Value) -> String {
    format!(
        "(async () => {{ const o = {options};\
         const dec = v => Uint8Array.from(atob(v.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));\
         const enc = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');\
         try {{ const a = await navigator.credentials.get({{ publicKey: {{ challenge: dec(o.challenge), rpId: o.rp_id,\
           allowCredentials: (o.allow_credentials || []).map(id => ({{ type: 'public-key', id: dec(id) }})),\
           userVerification: 'required', timeout: 10000 }} }});\
           return {{ request_id: o.request_id, credential_id_b64url: enc(a.rawId),\
             authenticator_data_b64url: enc(a.response.authenticatorData),\
             client_data_json_b64url: enc(a.response.clientDataJSON),\
             signature_der_b64url: enc(a.response.signature) }};\
         }} catch (e) {{ return {{ error: e.name }}; }} }})()"
    )
}

fn post_assertion_script(nonce: &str, assertion: &serde_json::Value) -> String {
    format!(
        "(async () => {{ const d = JSON.parse(document.getElementById('presence-data').textContent);\
         const r = await fetch('/approval/{nonce}/assertion', {{ method: 'POST', credentials: 'same-origin',\
         headers: {{ 'Content-Type': 'application/json', 'X-Stellar-Approval-CSRF': d.csrf }},\
         body: JSON.stringify({assertion}) }});\
         let body = null; try {{ body = await r.json(); }} catch (_) {{}} return {{ status: r.status, body }}; }})()"
    )
}

fn post_cookie_only_reject_script(nonce: &str) -> String {
    format!(
        "(async () => {{ const d = JSON.parse(document.getElementById('presence-data').textContent);\
         const r = await fetch('/approval/{nonce}/reject', {{ method: 'POST', credentials: 'same-origin',\
         headers: {{ 'Content-Type': 'application/json', 'X-Stellar-Approval-CSRF': d.csrf }},\
         body: JSON.stringify({{}}) }});\
         let body = null; try {{ body = await r.json(); }} catch (_) {{}} return {{ status: r.status, body }}; }})()"
    )
}

struct NoDurableControl;
impl stellar_agent_approval_ui::decision::ConsentRecording for NoDurableControl {
    fn check_revocation(&self, _: &str) -> Result<(), stellar_agent_core::WalletError> {
        Ok(())
    }
    fn has_protected_origin(&self, _: &str) -> Result<bool, stellar_agent_core::WalletError> {
        Ok(false)
    }
    fn precheck(
        &self,
        _: &stellar_agent_core::approval::PendingApproval,
    ) -> Result<
        Option<stellar_agent_core::audit_log::EvidenceReservation>,
        stellar_agent_core::WalletError,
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
    ) -> Result<(), stellar_agent_core::WalletError> {
        Ok(())
    }
}

/// Live headless-Chromium CDP driver implementing all browser-origin acceptance stages.
struct LiveChromiumDriver {
    chromium_path: PathBuf,
    certutil_path: PathBuf,
    optional_ca_path: Option<PathBuf>,
    attempt_paths: AttemptPaths,
    local_browser: AsyncMutex<Option<OwnedBrowser>>,
    positive_browser: AsyncMutex<Option<OwnedBrowser>>,
}

impl LiveChromiumDriver {
    fn new(
        chromium_path: PathBuf,
        certutil_path: PathBuf,
        optional_ca_path: Option<PathBuf>,
        attempt_paths: AttemptPaths,
    ) -> Self {
        Self {
            chromium_path,
            certutil_path,
            optional_ca_path,
            attempt_paths,
            local_browser: AsyncMutex::new(None),
            positive_browser: AsyncMutex::new(None),
        }
    }

    async fn ensure_local_browser(&self) -> Result<(), Refusal> {
        let mut guard = self.local_browser.lock().await;
        if guard.is_none() {
            *guard = Some(
                launch_owned_browser(
                    &self.attempt_paths,
                    &self.chromium_path,
                    &self.certutil_path,
                    None,
                    None,
                )
                .await?,
            );
        }
        Ok(())
    }

    async fn ensure_positive_browser(&self, route: &Route) -> Result<(), Refusal> {
        let mut guard = self.positive_browser.lock().await;
        if guard.is_none() {
            let rule = route.resolver_rule();
            *guard = Some(
                launch_owned_browser(
                    &self.attempt_paths,
                    &self.chromium_path,
                    &self.certutil_path,
                    self.optional_ca_path.as_deref(),
                    Some(&rule),
                )
                .await?,
            );
        }
        Ok(())
    }

    async fn login_signed_if_needed(
        page: &Page,
        destination_path: &str,
        step: BrowserWaitStep,
    ) -> Result<(), Refusal> {
        let current = eval_string(page, "window.location.pathname").await?;
        if current == destination_path {
            return Ok(());
        }
        if eval_json(page, "Boolean(document.getElementById('login-btn'))")
            .await?
            .as_bool()
            == Some(true)
        {
            click_selector(page, "#login-btn").await?;
        }
        wait_for_str(page, "window.location.pathname", destination_path, step).await
    }
}

impl BrowserSessionDriver for LiveChromiumDriver {
    fn enroll_local_control<'a>(
        &'a self,
        profile_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<EnrolledCredential, Refusal>> + 'a>> {
        Box::pin(async move {
            self.ensure_local_browser().await?;
            let mut enrollment = start_presence_approval_enroll(
                profile_name.to_owned(),
                Some("local-control".to_owned()),
                PageIdentity::neutral(),
            )
            .await
            .map_err(|_| refused("local_enrollment", "start_failed"))?;
            let origin = format!("http://localhost:{}", enrollment.local_addr().port());
            let enroll_url = enrollment.enroll_url().to_owned();
            let result = async {
                let guard = self.local_browser.lock().await;
                let page = guard
                    .as_ref()
                    .ok_or_else(|| refused("browser", "missing"))?
                    .page()?;
                match navigate(page, &enroll_url).await? {
                    NavResult::Loaded(_) => {}
                    NavResult::Refused(_) => {
                        return Err(refused("local_enrollment", "page_refused"));
                    }
                }
                click_selector(page, "#enroll-btn").await?;
                let staged = enrollment
                    .await_completion_until(Instant::now() + STEP_TIMEOUT)
                    .await
                    .map_err(|_| refused("local_enrollment", "registration_failed"))?;
                wait_text_contains(page, "status", "Awaiting confirmation").await?;
                let shown = eval_string(
                    page,
                    "document.getElementById('confirmation-code')?.textContent || ''",
                )
                .await?;
                staged
                    .confirm(&shown, Instant::now())
                    .map_err(|_| refused("local_enrollment", "confirm_failed"))?
                    .into_presence_policy_credential()
                    .map_err(|_| refused("local_enrollment", "export_failed"))
            }
            .await;
            let shutdown = enrollment
                .shutdown()
                .await
                .map_err(|_| refused("local_enrollment", "shutdown_failed"));
            let credential = acceptance::platform::finish_cleanup(result, shutdown)?;
            Ok(EnrolledCredential {
                credential,
                mode: EnrollmentMode::LocalControl,
                origin,
                rp_id: PRESENCE_RP_ID.to_owned(),
                entry_surface: ENROLLMENT_SURFACE,
                authenticator_mode: AUTHENTICATOR_MODE,
            })
        })
    }

    fn enroll_signed_origin<'a>(
        &'a self,
        profile_name: &'a str,
        profile: &'a Profile,
        route: &'a Route,
        _tls: &'a TlsFiles,
    ) -> Pin<Box<dyn Future<Output = Result<EnrolledCredential, Refusal>> + 'a>> {
        Box::pin(async move {
            // Wrong-confirmation controls leave an unlisted resident passkey behind.
            // Signed login discovers every RP credential, so start positive enrollment
            // with a fresh authenticator, page, cookies and storage.
            browser::reset_browser_for_enrollment(&mut *self.positive_browser.lock().await).await?;
            self.ensure_positive_browser(route).await?;
            let captured = Arc::new(StdMutex::new(None::<String>));
            let sink = Arc::clone(&captured);
            let mut handle = start_signed_enrollment(
                SignedEnrollmentConfig::new(
                    profile_name,
                    profile.clone(),
                    route.origin.clone(),
                    route.pin(),
                    Duration::from_secs(300),
                )
                .with_label(Some("signed-acceptance".to_owned())),
                move |code| {
                    if let Ok(mut slot) = sink.lock() {
                        *slot = Some(code.to_owned());
                    }
                },
            )
            .await
            .map_err(|_| refused("signed_enrollment", "start_failed"))?;
            let code = captured
                .lock()
                .ok()
                .and_then(|mut slot| slot.take())
                .ok_or_else(|| refused("signed_enrollment", "code_missing"))?;
            let enroll_url = handle.enroll_url();
            let result = async {
                let guard = self.positive_browser.lock().await;
                let page = guard
                    .as_ref()
                    .ok_or_else(|| refused("browser", "missing"))?
                    .page()?;
                match navigate(page, &enroll_url).await? {
                    NavResult::Loaded(_) => {}
                    NavResult::Refused(_) => {
                        return Err(refused("signed_enrollment", "page_refused"));
                    }
                }
                type_selector(page, "#code-input", &code).await?;
                click_selector(page, "#code-btn").await?;
                wait_for_str(
                    page,
                    "document.getElementById('enroll-btn') ? 'ready' : ''",
                    "ready",
                    BrowserWaitStep::SignedEnrollmentReady,
                )
                .await?;
                click_selector(page, "#enroll-btn").await?;
                let staged = handle
                    .await_completion_until(Instant::now() + STEP_TIMEOUT)
                    .await
                    .map_err(|_| refused("signed_enrollment", "registration_failed"))?;
                wait_text_contains(page, "status", "Awaiting confirmation").await?;
                let shown = eval_string(
                    page,
                    "document.getElementById('confirmation-code')?.textContent || ''",
                )
                .await?;
                staged
                    .confirm(&shown, Instant::now())
                    .map_err(|_| refused("signed_enrollment", "confirm_failed"))?
                    .into_presence_policy_credential()
                    .map_err(|_| refused("signed_enrollment", "export_failed"))
            }
            .await;
            let shutdown = handle
                .shutdown()
                .await
                .map_err(|_| refused("signed_enrollment", "shutdown_failed"));
            let credential = acceptance::platform::finish_cleanup(result, shutdown)?;
            Ok(EnrolledCredential {
                credential,
                mode: EnrollmentMode::SignedRemote,
                origin: route.origin.as_str().to_owned(),
                rp_id: route.origin.rp_id().to_owned(),
                entry_surface: ENROLLMENT_SURFACE,
                authenticator_mode: AUTHENTICATOR_MODE,
            })
        })
    }

    fn verify_enrollment_failures<'a>(
        &'a self,
        profile_name: &'a str,
        profile: &'a Profile,
        route: &'a Route,
        _tls: &'a TlsFiles,
    ) -> Pin<Box<dyn Future<Output = Result<EnrollmentFailuresReport, Refusal>> + 'a>> {
        Box::pin(async move {
            self.ensure_positive_browser(route).await?;
            let policy_path = loader::default_policy_dir()
                .map_err(|_| refused("policy", "directory"))?
                .join(format!("{profile_name}.toml"));
            let policy_before =
                std::fs::read(&policy_path).map_err(|_| refused("policy", "read_failed"))?;

            // 1. Cancellation exports no credential.
            let mut cancelled = start_signed_enrollment(
                SignedEnrollmentConfig::new(
                    profile_name,
                    profile.clone(),
                    route.origin.clone(),
                    route.pin(),
                    Duration::from_secs(60),
                ),
                |_| {},
            )
            .await
            .map_err(|_| refused("enrollment_failures", "cancel_start_failed"))?;
            let cancel_exported_none = matches!(
                cancelled
                    .await_completion_until(Instant::now() + Duration::from_millis(200))
                    .await,
                Err(OperatorEnrollAwaitError::Timeout)
            );
            cancelled
                .shutdown()
                .await
                .map_err(|_| refused("enrollment_failures", "cancel_shutdown_failed"))?;

            // 2. The sixth wrong enrollment code exhausts the ceremony without issuing a session.
            let mut exhausted = start_signed_enrollment(
                SignedEnrollmentConfig::new(
                    profile_name,
                    profile.clone(),
                    route.origin.clone(),
                    route.pin(),
                    Duration::from_secs(60),
                ),
                |_| {},
            )
            .await
            .map_err(|_| refused("enrollment_failures", "exhaust_start_failed"))?;
            let enroll_url = exhausted.enroll_url();
            let guard = self.positive_browser.lock().await;
            let page = guard
                .as_ref()
                .ok_or_else(|| refused("browser", "missing"))?
                .page()?;
            let exhaust_res = async {
                match navigate(page, &enroll_url).await? {
                    NavResult::Loaded(_) => {}
                    NavResult::Refused(_) => {
                        return Err(refused("enrollment_failures", "exhaust_nav_failed"));
                    }
                }
                for _ in 0..6 {
                    let _ = eval_json(
                        page,
                        "(async () => { const r = await fetch('/enroll/code', { method: 'POST', \
                         headers: {'Content-Type': 'application/json'}, \
                         body: JSON.stringify({ code: '00000000' }) }); return r.status; })()",
                    )
                    .await?;
                }
                Ok(matches!(
                    exhausted
                        .await_completion_until(Instant::now() + Duration::from_secs(5))
                        .await,
                    Err(OperatorEnrollAwaitError::CodeExhausted)
                ))
            }
            .await;
            let exhaust_shutdown = exhausted
                .shutdown()
                .await
                .map_err(|_| refused("enrollment_failures", "exhaust_shutdown_failed"));
            let exhausted_code_attempts_refused =
                acceptance::platform::finish_cleanup(exhaust_res, exhaust_shutdown)?;

            // 2b. Expired bootstrap code returns exact HTTP 410 {"error":"code_expired"} and times out.
            let expired_captured = Arc::new(StdMutex::new(None::<String>));
            let expired_sink = Arc::clone(&expired_captured);
            let mut expired_handle = start_signed_enrollment(
                SignedEnrollmentConfig::new(
                    profile_name,
                    profile.clone(),
                    route.origin.clone(),
                    route.pin(),
                    Duration::from_millis(250),
                ),
                move |code| {
                    if let Ok(mut slot) = expired_sink.lock() {
                        *slot = Some(code.to_owned());
                    }
                },
            )
            .await
            .map_err(|_| refused("enrollment_failures", "expired_start_failed"))?;
            let expired_code = expired_captured
                .lock()
                .ok()
                .and_then(|mut slot| slot.take())
                .ok_or_else(|| refused("enrollment_failures", "expired_code_missing"))?;
            let expired_url = expired_handle.enroll_url();
            let expired_res = async {
                match navigate(page, &expired_url).await? {
                    NavResult::Loaded(_) => {}
                    NavResult::Refused(_) => {
                        return Err(refused("enrollment_failures", "expired_nav_failed"));
                    }
                }
                tokio::time::sleep(Duration::from_millis(400)).await;
                let reply = eval_json(
                    page,
                    &format!(
                        "(async () => {{ const r = await fetch('/enroll/code', {{ method: 'POST', \
                         headers: {{'Content-Type': 'application/json'}}, \
                         body: JSON.stringify({{ code: '{expired_code}' }}) }}); \
                         let body = null; try {{ body = await r.json(); }} catch (_) {{}} \
                         return {{ status: r.status, body }}; }})()"
                    ),
                )
                .await?;
                let status = reply["status"].as_u64().unwrap_or(0) as u16;
                let timed_out = matches!(
                    expired_handle
                        .await_completion_until(Instant::now() + Duration::from_secs(5))
                        .await,
                    Err(OperatorEnrollAwaitError::Timeout)
                );
                Ok(check_expired_bootstrap_reply(status, &reply["body"]) && timed_out)
            }
            .await;
            let expired_shutdown = expired_handle
                .shutdown()
                .await
                .map_err(|_| refused("enrollment_failures", "expired_shutdown_failed"));
            let expired_bootstrap_refused =
                acceptance::platform::finish_cleanup(expired_res, expired_shutdown)?;

            // 3. Reused bootstrap code, authenticated single-field-mutated registration payloads,
            //    and wrong confirmation code.
            let captured = Arc::new(StdMutex::new(None::<String>));
            let sink = Arc::clone(&captured);
            let mut wrong_confirm_handle = start_signed_enrollment(
                SignedEnrollmentConfig::new(
                    profile_name,
                    profile.clone(),
                    route.origin.clone(),
                    route.pin(),
                    Duration::from_secs(120),
                )
                .with_label(Some("wrong-confirm".to_owned())),
                move |code| {
                    if let Ok(mut slot) = sink.lock() {
                        *slot = Some(code.to_owned());
                    }
                },
            )
            .await
            .map_err(|_| refused("enrollment_failures", "confirm_start_failed"))?;
            let code = captured
                .lock()
                .ok()
                .and_then(|mut slot| slot.take())
                .ok_or_else(|| refused("enrollment_failures", "code_missing"))?;
            let enroll_url = wrong_confirm_handle.enroll_url();
            let confirm_res = async {
                match navigate(page, &enroll_url).await? {
                    NavResult::Loaded(_) => {}
                    NavResult::Refused(_) => {
                        return Err(refused("enrollment_failures", "confirm_nav_failed"));
                    }
                }
                type_selector(page, "#code-input", &code).await?;
                click_selector(page, "#code-btn").await?;
                wait_for_str(
                    page,
                    "document.getElementById('enroll-btn') ? 'ready' : ''",
                    "ready",
                    BrowserWaitStep::EnrollmentFailureReady,
                )
                .await?;
                // Reusing the already-consumed enrollment code yields exact 403 code_invalid.
                let reuse_reply = eval_json(
                    page,
                    &format!(
                        "(async () => {{ const r = await fetch('/enroll/code', {{ method: 'POST', \
                         headers: {{'Content-Type': 'application/json'}}, \
                         body: JSON.stringify({{ code: '{code}' }}) }}); \
                         let body = null; try {{ body = await r.json(); }} catch (_) {{}} \
                         return {{ status: r.status, body }}; }})()"
                    ),
                )
                .await?;
                let reuse_status = reuse_reply["status"].as_u64().unwrap_or(0) as u16;
                let reused_bootstrap_refused =
                    check_reused_bootstrap_reply(reuse_status, &reuse_reply["body"]);

                // Authenticate with the real enrollment sessionStorage proof key, obtain the real
                // registration challenge, and assert exact 400 registration_invalid for each mutation.
                let chal_reply = eval_json(
                    page,
                    &format!(
                        "(async () => {{ const d = JSON.parse(document.getElementById('enroll-data').textContent);\
                         const proof = window.sessionStorage.getItem('{ENROLL_SESSION_PROOF_KEY}') || '';\
                         const r = await fetch('/enroll/challenge', {{ method: 'POST', credentials: 'same-origin',\
                         headers: {{'Content-Type': 'application/json', 'X-Stellar-Approval-CSRF': d.csrfToken,\
                         'X-Session-Proof': proof}}, body: '{{}}' }});\
                         let body = null; try {{ body = await r.json(); }} catch (_) {{}}\
                         return {{ status: r.status, has_proof: proof.length > 0, body }}; }})()"
                    ),
                )
                .await?;
                if chal_reply["status"].as_u64() != Some(200)
                    || chal_reply["has_proof"].as_bool() != Some(true)
                {
                    return Err(refused("enrollment_failures", "challenge_failed"));
                }
                let challenge_b64url = chal_reply["body"]["challenge"]
                    .as_str()
                    .ok_or_else(|| refused("enrollment_failures", "challenge_missing"))?
                    .to_owned();

                let mut mutation_results = [false; 4];
                for (slot, mutation) in [
                    RegistrationMutation::WrongChallenge,
                    RegistrationMutation::WrongOrigin,
                    RegistrationMutation::WrongRp,
                    RegistrationMutation::MissingUv,
                ]
                .into_iter()
                .enumerate()
                {
                    let payload = build_mutated_registration_payload(
                        &challenge_b64url,
                        route.origin.as_str(),
                        route.origin.rp_id(),
                        mutation,
                    )?;
                    let reg_reply = eval_json(
                        page,
                        &format!(
                            "(async () => {{ const d = JSON.parse(document.getElementById('enroll-data').textContent);\
                             const proof = window.sessionStorage.getItem('{ENROLL_SESSION_PROOF_KEY}') || '';\
                             const r = await fetch('/enroll/credential', {{ method: 'POST', credentials: 'same-origin',\
                             headers: {{'Content-Type': 'application/json', 'X-Stellar-Approval-CSRF': d.csrfToken,\
                             'X-Session-Proof': proof}}, body: JSON.stringify({payload}) }});\
                             let body = null; try {{ body = await r.json(); }} catch (_) {{}}\
                             return {{ status: r.status, body }}; }})()"
                        ),
                    )
                    .await?;
                    let status = reg_reply["status"].as_u64().unwrap_or(0) as u16;
                    mutation_results[slot] =
                        check_registration_rejection_reply(status, &reg_reply["body"]);
                }

                // Now complete a real browser registration and supply a mismatched confirmation code.
                click_selector(page, "#enroll-btn").await?;
                let staged = wrong_confirm_handle
                    .await_completion_until(Instant::now() + STEP_TIMEOUT)
                    .await
                    .map_err(|_| refused("enrollment_failures", "staging_failed"))?;
                let wrong_confirmation_refused = staged
                    .confirm("0000-0000-0000-0000", Instant::now())
                    .is_err();
                Ok((
                    reused_bootstrap_refused,
                    mutation_results,
                    wrong_confirmation_refused,
                ))
            }
            .await;
            let confirm_shutdown = wrong_confirm_handle
                .shutdown()
                .await
                .map_err(|_| refused("enrollment_failures", "confirm_shutdown_failed"));
            let (
                reused_bootstrap_refused,
                [
                    bad_registration_wrong_challenge_refused,
                    bad_registration_wrong_origin_refused,
                    bad_registration_wrong_rp_refused,
                    bad_registration_missing_uv_refused,
                ],
                wrong_confirmation_refused,
            ) = acceptance::platform::finish_cleanup(confirm_res, confirm_shutdown)?;

            let policy_after =
                std::fs::read(&policy_path).map_err(|_| refused("policy", "read_failed"))?;
            let no_policy_written = policy_before == policy_after;
            Ok(EnrollmentFailuresReport {
                cancel_exported_none,
                wrong_confirmation_refused,
                reused_bootstrap_refused,
                expired_bootstrap_refused,
                exhausted_code_attempts_refused,
                bad_registration_wrong_challenge_refused,
                bad_registration_wrong_origin_refused,
                bad_registration_wrong_rp_refused,
                bad_registration_missing_uv_refused,
                no_policy_written,
            })
        })
    }

    fn verify_trust_and_admission<'a>(
        &'a self,
        profile_name: &'a str,
        profile: &'a Profile,
        route: &'a Route,
        tls: &'a TlsFiles,
        trust: &'a PeerTrust,
    ) -> Pin<Box<dyn Future<Output = Result<TrustAndAdmissionReport, Refusal>> + 'a>> {
        Box::pin(async move {
            // 1. Pin mismatch with browser-trusted material refuses prebind BEFORE starting a browser.
            let mut wrong_pin = route.pin();
            wrong_pin[0] ^= 0xff;
            let prebind_err = start_signed_enrollment(
                SignedEnrollmentConfig::new(
                    profile_name,
                    profile.clone(),
                    route.origin.clone(),
                    wrong_pin,
                    Duration::from_secs(60),
                ),
                |_| {},
            )
            .await
            .is_err();
            let prebind_refusal_started_no_browser = self.positive_browser.lock().await.is_none();

            // 2. Positive trusted page on an independent ephemeral port proves browser trust
            //    and independent backend port preservation without ignoring certificate errors:
            //    `browser::launch_chromium` connects with `browser::chromium_handler_config`.
            self.ensure_positive_browser(route).await?;
            let chain_bytes = std::fs::read(tls.chain_path())
                .map_err(|_| refused("trust", "chain_read_failed"))?;
            let key_bytes =
                std::fs::read(tls.key_path()).map_err(|_| refused("trust", "key_read_failed"))?;
            let controlled = ControlledPages::start_pem(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                chain_bytes,
                key_bytes,
                "<!doctype html><p>trusted-positive-control</p>".to_owned(),
            )
            .await
            .map_err(|_| refused("trust", "positive_control_start_failed"))?;
            let alt_port = controlled.address().port();
            let guard = self.positive_browser.lock().await;
            let page = guard
                .as_ref()
                .ok_or_else(|| refused("browser", "missing"))?
                .page()?;
            let positive_res = async {
                let peer = peer_request(
                    &route.endpoint_for_backend("127.0.0.1", alt_port),
                    trust,
                    &route.pin(),
                    "/",
                    "",
                )
                .await
                .map_err(|_| refused("trust", "peer_probe_failed"))?;
                let positive_url = format!("https://{}:{alt_port}/", route.origin.rp_id());
                let positive_trusted_loaded = match navigate(page, &positive_url).await? {
                    NavResult::Loaded(body) => {
                        body.contains("trusted-positive-control") && !peer.leaf_der.is_empty()
                    }
                    NavResult::Refused(_) => false,
                };
                Ok((
                    positive_trusted_loaded,
                    alt_port != route.bind.port() && positive_trusted_loaded,
                ))
            }
            .await;
            let controlled_shutdown = controlled
                .shutdown()
                .await
                .map_err(|_| refused("trust", "positive_control_shutdown_failed"));
            let (positive_trusted_loaded, independent_backend_port_preserved) =
                acceptance::platform::finish_cleanup(positive_res, controlled_shutdown)?;

            // 3. Untrusted chain with matching wallet pin refuses browser TLS validation.
            let untrusted_leaf = signed_origin_test_leaf(route.origin.rp_id());
            let mut untrusted_dir = self.attempt_paths.create_private_dir("untrusted-leaf-")?;
            let untrusted_chain = untrusted_dir.path().join("chain.pem");
            let untrusted_key = untrusted_dir.path().join("key.pem");
            TlsFiles::write_new(&untrusted_chain, untrusted_leaf.chain_pem().as_bytes())?;
            TlsFiles::write_new(&untrusted_key, untrusted_leaf.key_pem.as_bytes())?;
            let untrusted_port = free_loopback_port()?;
            let untrusted_origin = parse_approval_origin(
                &format!("https://{}:{untrusted_port}", route.origin.rp_id()),
                &untrusted_leaf.pin,
            )?;
            let mut untrusted_profile = profile.clone();
            untrusted_profile.remote_approval = Some(
                serde_json::from_value(serde_json::json!({
                    "enabled": true,
                    "bind": format!("127.0.0.1:{untrusted_port}"),
                    "rp_id": route.origin.rp_id(),
                    "cert_path": untrusted_chain,
                    "key_path": untrusted_key,
                }))
                .map_err(|_| refused("trust", "untrusted_profile_failed"))?,
            );
            let mut untrusted_handle = start_signed_enrollment(
                SignedEnrollmentConfig::new(
                    profile_name,
                    untrusted_profile,
                    untrusted_origin,
                    untrusted_leaf.pin,
                    Duration::from_secs(60),
                ),
                |_| {},
            )
            .await
            .map_err(|_| refused("trust", "untrusted_start_failed"))?;
            let untrusted_res = async {
                Ok(
                    match navigate(page, &untrusted_handle.enroll_url()).await? {
                        NavResult::Refused(text) => text.contains(AUTHORITY_INVALID),
                        NavResult::Loaded(_) => false,
                    } && matches!(
                        untrusted_handle
                            .await_completion_until(Instant::now() + Duration::from_millis(200))
                            .await,
                        Err(OperatorEnrollAwaitError::Timeout)
                    ),
                )
            }
            .await;
            let untrusted_shutdown = untrusted_handle
                .shutdown()
                .await
                .map_err(|_| refused("trust", "untrusted_shutdown_failed"));
            let untrusted_chain_with_valid_pin_refused_tls =
                match (untrusted_res, untrusted_shutdown) {
                    (Ok(ok), Ok(())) => {
                        untrusted_dir.remove_now()?;
                        ok
                    }
                    (Err(primary), Ok(())) => {
                        return acceptance::platform::finish_cleanup(
                            Err(primary),
                            untrusted_dir.remove_now(),
                        );
                    }
                    (Err(primary), Err(teardown)) => {
                        untrusted_dir.disarm();
                        return acceptance::platform::finish_cleanup(
                            Err(primary),
                            Err::<(), _>(teardown),
                        );
                    }
                    (Ok(_), Err(teardown)) => {
                        untrusted_dir.disarm();
                        return Err(teardown.teardown());
                    }
                };

            Ok(TrustAndAdmissionReport {
                positive_trusted_loaded,
                untrusted_chain_with_valid_pin_refused_tls,
                pin_mismatch_with_trusted_cert_refused_prebind: prebind_err,
                prebind_refusal_started_no_browser,
                independent_backend_port_preserved,
            })
        })
    }

    fn probe_live_headers<'a>(
        &'a self,
        permit: ReadinessPermit,
        profile_name: &'a str,
        _profile: &'a Profile,
        route: &'a Route,
        trust: &'a PeerTrust,
        adapter: &'a dyn Adapter,
        context: &'a ChildContext<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<PeerProbeReport, Refusal>> + 'a>> {
        Box::pin(async move {
            let command = consent::consent_command(
                adapter,
                context,
                profile_name,
                &ConsentSurface::SignedInbox,
            )?;
            let inbox = RunningInboxChild::start(
                &self.attempt_paths,
                permit,
                command,
                &ConsentSurface::SignedInbox,
                CHILD_START_TIMEOUT,
            )?;
            let result =
                browser::probe_live_listener_headers(&route.endpoint(), &route.pin(), trust).await;
            let stop = inbox.stop_and_join(CHILD_STOP_TIMEOUT);
            acceptance::platform::finish_cleanup(result, stop)
        })
    }

    fn verify_isolated_controls<'a>(
        &'a self,
        live_route: &'a Route,
        live_policy: &'a VerifiedPolicy,
    ) -> Pin<Box<dyn Future<Output = Result<IsolatedControlReport, Refusal>> + 'a>> {
        Box::pin(async move {
            // Separate attempt-owned files, separate generated CA, separate Chromium process,
            // separate NSS DB, isolated protected Testnet control profile inside the worker's
            // existing native keyring/storage, and isolated resolver rules that NEVER map live RP.
            let mut control_dir = self.attempt_paths.create_private_dir("isolated-control-")?;
            let control_leaf = signed_origin_test_leaf(CONTROL_RP_ID);
            let foreign_leaf = signed_origin_test_leaf(FOREIGN_RP_HOST);
            let control_chain = control_dir.path().join("control-chain.pem");
            let control_key = control_dir.path().join("control-key.pem");
            let control_ca = control_dir.path().join("control-ca.pem");
            let foreign_chain = control_dir.path().join("foreign-chain.pem");
            let foreign_key = control_dir.path().join("foreign-key.pem");
            TlsFiles::write_new(&control_chain, control_leaf.chain_pem().as_bytes())?;
            TlsFiles::write_new(&control_key, control_leaf.key_pem.as_bytes())?;
            TlsFiles::write_new(
                &control_ca,
                format!("{}{}", control_leaf.issuer_pem, foreign_leaf.issuer_pem).as_bytes(),
            )?;
            TlsFiles::write_new(&foreign_chain, foreign_leaf.chain_pem().as_bytes())?;
            TlsFiles::write_new(&foreign_key, foreign_leaf.key_pem.as_bytes())?;

            let control_rules =
                format!("MAP {CONTROL_RP_ID} 127.0.0.1, MAP {FOREIGN_RP_HOST} 127.0.0.1");
            let resolver_rules_isolated_to_control =
                !control_rules.contains(live_route.origin.rp_id());
            let isolated = launch_owned_browser(
                &self.attempt_paths,
                &self.chromium_path,
                &self.certutil_path,
                Some(&control_ca),
                Some(&control_rules),
            )
            .await?;

            let mut control_profile_opt: Option<IsolatedControlProfile> = None;
            let body_res: Result<IsolatedControlReport, Refusal> = async {
                // Positive browser still retains its own route untouched while isolated browser runs.
                let positive_route_retained_during_controls =
                    self.positive_browser.lock().await.is_some();

                // 1. Foreign-RP page requests live RP ID -> browser SecurityError (needs no live credential).
                let foreign_page_server = ControlledPages::start(
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                    &foreign_leaf,
                    "<!doctype html><p>foreign-rp-control</p>".to_owned(),
                )
                .await
                .map_err(|_| refused("isolated_controls", "foreign_server_failed"))?;
                let foreign_rp_url = format!(
                    "https://{FOREIGN_RP_HOST}:{}/",
                    foreign_page_server.address().port()
                );
                let iso_page = isolated.page()?;
                let foreign_rp_res = async {
                    match navigate(iso_page, &foreign_rp_url).await? {
                        NavResult::Loaded(_) => {}
                        NavResult::Refused(_) => {
                            return Err(refused("isolated_controls", "foreign_rp_nav_failed"));
                        }
                    }
                    let live_rp_options = serde_json::json!({
                        "request_id": "foreign-rp-check",
                        "challenge": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        "rp_id": live_route.origin.rp_id(),
                        "allow_credentials": [],
                    });
                    let foreign_rp_reply =
                        eval_json(iso_page, &get_assertion_script(&live_rp_options)).await?;
                    Ok(foreign_rp_reply["error"].as_str() == Some("SecurityError"))
                }
                .await;
                let foreign_shutdown = foreign_page_server
                    .shutdown()
                    .await
                    .map_err(|_| refused("isolated_controls", "foreign_server_shutdown_failed"));
                let foreign_rp_security_error =
                    acceptance::platform::finish_cleanup(foreign_rp_res, foreign_shutdown)?;

                // 2. Isolated control listener provisioned inside the worker's existing native
                //    keyring store and STELLAR_AGENT_HOME (never replacing process native state).
                let control_port = free_loopback_port()?;
                let control_origin_str = format!("https://{CONTROL_RP_ID}:{control_port}");
                let control_origin = parse_approval_origin(&control_origin_str, &control_leaf.pin)?;
                control_profile_opt = Some(IsolatedControlProfile::create(
                    self.attempt_paths.home(),
                    control_port,
                    CONTROL_RP_ID,
                    &control_chain,
                    &control_key,
                    &control_origin_str,
                    &control_leaf.pin,
                )?);
                let control_profile = control_profile_opt
                    .as_mut()
                    .ok_or_else(|| refused("isolated_controls", "profile_missing"))?;
                let captured = Arc::new(StdMutex::new(None::<String>));
                let sink = Arc::clone(&captured);
                let mut enroll_handle = start_signed_enrollment(
                    SignedEnrollmentConfig::new(
                        control_profile.name(),
                        control_profile.profile().clone(),
                        control_origin,
                        control_leaf.pin,
                        Duration::from_secs(120),
                    )
                    .with_label(Some("isolated-control".to_owned())),
                    move |code| {
                        if let Ok(mut slot) = sink.lock() {
                            *slot = Some(code.to_owned());
                        }
                    },
                )
                .await
                .map_err(|_| refused("isolated_controls", "control_enroll_start_failed"))?;
                let code = captured
                    .lock()
                    .ok()
                    .and_then(|mut slot| slot.take())
                    .ok_or_else(|| refused("isolated_controls", "control_code_missing"))?;
                let enroll_res = async {
                    match navigate(iso_page, &enroll_handle.enroll_url()).await? {
                        NavResult::Loaded(_) => {}
                        NavResult::Refused(_) => {
                            return Err(refused("isolated_controls", "control_enroll_nav_failed"));
                        }
                    }
                    type_selector(iso_page, "#code-input", &code).await?;
                    click_selector(iso_page, "#code-btn").await?;
                    wait_for_str(
                        iso_page,
                        "document.getElementById('enroll-btn') ? 'ready' : ''",
                        "ready",
                        BrowserWaitStep::IsolatedEnrollmentReady,
                    )
                    .await?;
                    click_selector(iso_page, "#enroll-btn").await?;
                    let staged = enroll_handle
                        .await_completion_until(Instant::now() + STEP_TIMEOUT)
                        .await
                        .map_err(|_| refused("isolated_controls", "control_enroll_failed"))?;
                    wait_text_contains(iso_page, "status", "Awaiting confirmation").await?;
                    let shown = eval_string(
                        iso_page,
                        "document.getElementById('confirmation-code')?.textContent || ''",
                    )
                    .await?;
                    staged
                        .confirm(&shown, Instant::now())
                        .map_err(|_| refused("isolated_controls", "control_confirm_failed"))?
                        .into_presence_policy_credential()
                        .map_err(|_| refused("isolated_controls", "control_export_failed"))
                }
                .await;
                let enroll_shutdown = enroll_handle
                    .shutdown()
                    .await
                    .map_err(|_| refused("isolated_controls", "control_enroll_shutdown_failed"));
                let control_cred =
                    acceptance::platform::finish_cleanup(enroll_res, enroll_shutdown)?;

                control_profile.sign_with_credential(
                    &control_cred,
                    &control_origin_str,
                    &control_leaf.pin,
                )?;
                let control_policy = control_profile.current_policy()?;
                let control_credential_enrolled_and_listed =
                    control_policy.protections().is_some_and(|m| {
                        m.approval_credentials.iter().any(|c| {
                            c.credential_id_b64url() == control_cred.credential_id_b64url()
                        })
                    }) && live_policy.protections().is_some_and(|m| {
                        m.approval_credentials.iter().all(|c| {
                            c.credential_id_b64url() != control_cred.credential_id_b64url()
                        })
                    });

                let now = stellar_agent_core::timefmt::now_unix_ms()
                    .map_err(|_| refused("clock", "failed"))?;
                let same_origin_entry = control_profile.payment(600_000)?;
                let foreign_origin_entry = control_profile.payment(600_000)?;
                {
                    let mut store = PendingApprovalStore::open(control_profile.store_path())
                        .map_err(|_| refused("isolated_controls", "store_failed"))?;
                    store
                        .insert(same_origin_entry.clone(), now)
                        .map_err(|_| refused("isolated_controls", "insert_failed"))?;
                    store
                        .insert(foreign_origin_entry.clone(), now)
                        .map_err(|_| refused("isolated_controls", "insert_failed"))?;
                }
                let current = control_profile
                    .authority()?
                    .load_current()
                    .map_err(|_| refused("isolated_controls", "authority_failed"))?;
                let loaded_profile = current.profile();
                let remote = loaded_profile
                    .remote_approval
                    .as_ref()
                    .ok_or_else(|| refused("isolated_controls", "remote_missing"))?;
                let decision = DecisionContext::new(
                    ApprovalContext::from_profile(control_profile.name(), loaded_profile),
                    control_profile.store_path(),
                    loaded_profile.attestation_key_id.clone(),
                    OwnerKeyContext::for_profile(control_profile.name(), loaded_profile),
                    stellar_agent_approval_ui::decision::shared_writer(Arc::new(StdMutex::new(
                        control_profile.audit_writer()?,
                    ))),
                    None,
                )
                .with_presence_authority(control_profile.authority()?)
                .with_consent_recording(Arc::new(NoDurableControl));
                let serve_config = RemoteServeConfig::from_profile(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), control_port),
                    remote,
                    RemoteApprovalAuthority::for_profile(control_profile.name())
                        .map_err(|_| refused("isolated_controls", "remote_authority_failed"))?,
                    decision,
                )
                .await
                .map_err(|_| refused("isolated_controls", "control_config_failed"))?;
                let control_handle = start_remote_serve(serve_config)
                    .await
                    .map_err(|_| refused("isolated_controls", "control_serve_failed"))?;
                let control_store_path = control_profile.store_path();

                let serve_res: Result<(bool, bool, String), Refusal> = async {
                    // Same-origin positive control proves the control passkey works at its own origin.
                    let same_url = format!(
                        "{control_origin_str}/approvals/{}",
                        same_origin_entry.approval_nonce
                    );
                    let _ = navigate(iso_page, &same_url).await?;
                    Self::login_signed_if_needed(
                        iso_page,
                        &format!("/approval/{}", same_origin_entry.approval_nonce),
                        BrowserWaitStep::IsolatedSameOriginLogin,
                    )
                    .await?;
                    let _ = wait_ready_without_ceremony(
                        iso_page,
                        BrowserWaitStep::IsolatedSameOriginReady,
                    )
                    .await?;
                    click_selector(iso_page, "#presence-approve").await?;
                    wait_text_contains(iso_page, "presence-result", APPROVED_MESSAGE).await?;
                    let control_same_origin_verified =
                        PendingApprovalStore::open(control_store_path)
                            .map_err(|_| refused("isolated_controls", "store_failed"))?
                            .get(&same_origin_entry.approval_nonce)
                            .is_some_and(|r| r.attestation_blob_b64.is_some());

                    // Foreign-origin same-RP assertion produced on another port, then submitted to control listener.
                    let same_rp_other_port = ControlledPages::start(
                        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                        &control_leaf,
                        "<!doctype html><p>same-rp-foreign-origin</p>".to_owned(),
                    )
                    .await
                    .map_err(|_| refused("isolated_controls", "other_port_failed"))?;
                    let other_res: Result<(bool, String), Refusal> = async {
                        let _ = navigate(
                            iso_page,
                            &format!(
                                "{control_origin_str}/approval/{}",
                                foreign_origin_entry.approval_nonce
                            ),
                        )
                        .await?;
                        let _ = wait_ready_without_ceremony(
                            iso_page,
                            BrowserWaitStep::IsolatedForeignChallengeReady,
                        )
                        .await?;
                        let challenge_reply = eval_json(
                            iso_page,
                            &challenge_script(&foreign_origin_entry.approval_nonce),
                        )
                        .await?;
                        if challenge_reply["status"].as_u64() != Some(200) {
                            return Err(refused("isolated_controls", "challenge_failed"));
                        }
                        let foreign_origin_url = format!(
                            "https://{CONTROL_RP_ID}:{}/",
                            same_rp_other_port.address().port()
                        );
                        let _ = navigate(iso_page, &foreign_origin_url).await?;
                        let produced =
                            eval_json(iso_page, &get_assertion_script(&challenge_reply["body"]))
                                .await?;
                        let control_foreign_origin_assertion_produced =
                            produced.get("error").is_none()
                                && produced.get("signature_der_b64url").is_some();
                        let _ = navigate(
                            iso_page,
                            &format!(
                                "{control_origin_str}/approval/{}",
                                foreign_origin_entry.approval_nonce
                            ),
                        )
                        .await?;
                        let _ = wait_ready_without_ceremony(
                            iso_page,
                            BrowserWaitStep::IsolatedForeignSubmissionReady,
                        )
                        .await?;
                        let refused_reply = eval_json(
                            iso_page,
                            &post_assertion_script(&foreign_origin_entry.approval_nonce, &produced),
                        )
                        .await?;
                        let control_foreign_origin_error = refused_reply["body"]["error"]
                            .as_str()
                            .unwrap_or_default()
                            .to_owned();
                        Ok((
                            control_foreign_origin_assertion_produced,
                            control_foreign_origin_error,
                        ))
                    }
                    .await;
                    let other_shutdown = same_rp_other_port
                        .shutdown()
                        .await
                        .map_err(|_| refused("isolated_controls", "other_port_shutdown_failed"));
                    let (control_foreign_origin_assertion_produced, control_foreign_origin_error) =
                        acceptance::platform::finish_cleanup(other_res, other_shutdown)?;
                    Ok((
                        control_same_origin_verified,
                        control_foreign_origin_assertion_produced,
                        control_foreign_origin_error,
                    ))
                }
                .await;
                let control_shutdown = control_handle
                    .shutdown()
                    .await
                    .map_err(|_| refused("isolated_controls", "control_serve_shutdown_failed"));
                let (
                    control_same_origin_verified,
                    control_foreign_origin_assertion_produced,
                    control_foreign_origin_error,
                ) = acceptance::platform::finish_cleanup(serve_res, control_shutdown)?;

                Ok(IsolatedControlReport {
                    label: "isolated-control",
                    separate_browser_process: true,
                    separate_nss_profile: true,
                    resolver_rules_isolated_to_control,
                    positive_route_retained_during_controls,
                    foreign_rp_security_error,
                    control_credential_id: control_cred.credential_id_b64url().to_owned(),
                    control_credential_enrolled_and_listed,
                    control_same_origin_verified,
                    control_foreign_origin_assertion_produced,
                    control_foreign_origin_error,
                })
            }
            .await;

            // Confirm every control child's termination before deleting its state.
            let browser_shutdown = isolated.close_and_join().await;
            let state_cleanup = if browser_shutdown.is_ok()
                && !body_res.as_ref().is_err_and(|error| error.cleanup_failed)
                && !self.attempt_paths.cleanup_failed()
            {
                let profile_res = match control_profile_opt {
                    Some(control_profile) => control_profile.cleanup(),
                    None => Ok(()),
                };
                match profile_res {
                    Ok(()) => control_dir.remove_now(),
                    Err(error) => {
                        control_dir.disarm();
                        Err(error.teardown())
                    }
                }
            } else {
                if let Some(mut control_profile) = control_profile_opt {
                    control_profile.retain_on_failed_termination();
                }
                control_dir.disarm();
                Ok(())
            };
            acceptance::platform::finish_cleanup(body_res, browser_shutdown.and(state_cleanup))
        })
    }

    fn drive_consent<'a>(
        &'a self,
        permit: ReadinessPermit,
        surface: &'a ConsentSurface,
        profile_name: &'a str,
        profile: &'a Profile,
        _policy: &'a VerifiedPolicy,
        pending_path: &'a Path,
        target: &'a ConsentTarget<'a>,
        expected_signed_origin: Option<&'a str>,
        adapter: &'a dyn Adapter,
        context: &'a ChildContext<'a>,
        readiness: &'a dyn ReadinessRunner,
        env: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<PageConsentObservation, Refusal>> + 'a>> {
        Box::pin(async move {
            let is_signed = matches!(
                surface,
                ConsentSurface::SignedInbox | ConsentSurface::SignedOneShot { .. }
            );
            let is_inbox = matches!(
                surface,
                ConsentSurface::LocalInbox | ConsentSurface::SignedInbox
            );
            let detail_path = format!("/approval/{}", target.approval_nonce);

            if !is_inbox {
                struct LiveOneShotHost<'h> {
                    driver: &'h LiveChromiumDriver,
                    surface: &'h ConsentSurface,
                    profile_name: &'h str,
                    pending_path: &'h Path,
                    target: &'h ConsentTarget<'h>,
                    adapter: &'h dyn Adapter,
                    context: &'h ChildContext<'h>,
                    is_signed: bool,
                    detail_path: String,
                }

                impl<'h> OneShotCeremonyHost for LiveOneShotHost<'h> {
                    type Ceremony = RunningOneShotChild;

                    fn start_ceremony<'b>(
                        &'b self,
                        permit: ReadinessPermit,
                    ) -> Pin<Box<dyn Future<Output = Result<(Self::Ceremony, String), Refusal>> + 'b>>
                    {
                        Box::pin(async move {
                            let command = consent::consent_command(
                                self.adapter,
                                self.context,
                                self.profile_name,
                                self.surface,
                            )?;
                            let child = RunningOneShotChild::start(
                                &self.driver.attempt_paths,
                                permit,
                                command,
                                self.surface,
                                CHILD_START_TIMEOUT,
                            )?;
                            let handoff_url = child.handoff_url().to_owned();
                            Ok((child, handoff_url))
                        })
                    }

                    fn inspect_and_cancel_uv_off<'b>(
                        &'b self,
                        ceremony: Self::Ceremony,
                    ) -> Pin<Box<dyn Future<Output = Result<OneShotUvOffOutcome, Refusal>> + 'b>>
                    {
                        Box::pin(async move {
                            let handoff_url = ceremony.handoff_url().to_owned();
                            let page_res = async {
                                let browser_guard = if self.is_signed {
                                    self.driver.positive_browser.lock().await
                                } else {
                                    self.driver.local_browser.lock().await
                                };
                                let browser_ref = browser_guard
                                    .as_ref()
                                    .ok_or_else(|| refused("browser", "missing"))?;
                                let page = browser_ref.page()?;
                                let auth_id = browser_ref.authenticator()?.clone();
                                match navigate(page, &handoff_url).await? {
                                    NavResult::Loaded(_) => {}
                                    NavResult::Refused(_) => {
                                        return Err(refused("consent", "page_refused"));
                                    }
                                }
                                if self.is_signed {
                                    LiveChromiumDriver::login_signed_if_needed(
                                        page,
                                        &self.detail_path,
                                        BrowserWaitStep::OneshotUvOffSignedLogin,
                                    )
                                    .await?;
                                } else {
                                    wait_for_str(
                                        page,
                                        "window.location.pathname",
                                        &self.detail_path,
                                        BrowserWaitStep::OneshotUvOffLocalRedirect,
                                    )
                                    .await?;
                                }
                                let idle_calls_zero = wait_ready_without_ceremony(
                                    page,
                                    BrowserWaitStep::OneshotUvOffReady,
                                )
                                .await?;
                                let body_text = eval_string(
                                    page,
                                    "document.body.innerText || document.body.textContent || ''",
                                )
                                .await?;
                                let subject_and_amount_matched =
                                    consent::rendered_page_matches_pending(
                                        &body_text,
                                        self.pending_path,
                                        self.target,
                                    )?;
                                // Cancel one-shot ceremony with UV off.
                                timed(
                                    page.execute(SetUserVerifiedParams::new(
                                        auth_id.clone(),
                                        false,
                                    )),
                                )
                                .await?
                                .map_err(|_| refused("browser", "uv_toggle_failed"))?;
                                let click_res = async {
                                    click_selector(page, "#presence-approve").await?;
                                    wait_text_contains(page, "presence-result", CEREMONY_CANCELED)
                                        .await?;
                                    Ok(())
                                }
                                .await;
                                let restore_uv =
                                    timed(page.execute(SetUserVerifiedParams::new(auth_id, true)))
                                        .await
                                        .and_then(|res| {
                                            res.map_err(|_| refused("browser", "uv_toggle_failed"))
                                        });
                                match (click_res, restore_uv) {
                                    (Ok(()), Ok(_)) => {
                                        Ok((idle_calls_zero, subject_and_amount_matched))
                                    }
                                    (Err(primary), cleanup) => {
                                        acceptance::platform::finish_cleanup(Err(primary), cleanup)
                                    }
                                    (Ok(()), Err(uv_err)) => Err(uv_err),
                                }
                            }
                            .await;
                            let (idle_calls_zero, subject_and_amount_matched) = match page_res {
                                Ok(values) => values,
                                Err(primary) => {
                                    return acceptance::platform::finish_cleanup(
                                        Err(primary),
                                        ceremony.interrupt_and_wait(CHILD_STOP_TIMEOUT),
                                    );
                                }
                            };
                            let outcome = ceremony.wait_and_parse(CHILD_STOP_TIMEOUT)?;
                            // Confirm the cancelled ceremony's listener is closed and cannot yield consent.
                            let closed_cannot_yield_consent = {
                                let browser_guard = if self.is_signed {
                                    self.driver.positive_browser.lock().await
                                } else {
                                    self.driver.local_browser.lock().await
                                };
                                let page = browser_guard
                                    .as_ref()
                                    .ok_or_else(|| refused("browser", "missing"))?
                                    .page()?;
                                let probe = eval_json(
                                    page,
                                    &format!(
                                        "(async () => {{ try {{ const r = await fetch('/approval/{}/assertion', {{ method: 'POST' }}); \
                                         return {{ ok: r.ok, status: r.status }}; }} catch (_) {{ return {{ closed: true }}; }} }})()",
                                        self.target.approval_nonce
                                    ),
                                )
                                .await?;
                                probe["closed"].as_bool() == Some(true)
                                    || probe["ok"].as_bool() == Some(false)
                            };
                            Ok(OneShotUvOffOutcome {
                                idle_calls_zero,
                                subject_and_amount_matched,
                                exit_success: outcome.exit_success,
                                ok: outcome.ok,
                                attested: outcome.attested,
                                error_code: outcome.error_code,
                                closed_cannot_yield_consent,
                            })
                        })
                    }

                    fn inspect_and_approve_uv_on<'b>(
                        &'b self,
                        ceremony: Self::Ceremony,
                        _handoff_origin: &'b str,
                    ) -> Pin<Box<dyn Future<Output = Result<OneShotUvOnOutcome, Refusal>> + 'b>>
                    {
                        Box::pin(async move {
                            let handoff_url = ceremony.handoff_url().to_owned();
                            let page_res = async {
                                let browser_guard = if self.is_signed {
                                    self.driver.positive_browser.lock().await
                                } else {
                                    self.driver.local_browser.lock().await
                                };
                                let browser_ref = browser_guard
                                    .as_ref()
                                    .ok_or_else(|| refused("browser", "missing"))?;
                                let page = browser_ref.page()?;
                                let auth_id = browser_ref.authenticator()?.clone();
                                timed(page.execute(SetUserVerifiedParams::new(auth_id, true)))
                                    .await?
                                    .map_err(|_| refused("browser", "uv_toggle_failed"))?;
                                match navigate(page, &handoff_url).await? {
                                    NavResult::Loaded(_) => {}
                                    NavResult::Refused(_) => {
                                        return Err(refused("consent", "page_refused"));
                                    }
                                }
                                if self.is_signed {
                                    LiveChromiumDriver::login_signed_if_needed(
                                        page,
                                        &self.detail_path,
                                        BrowserWaitStep::OneshotUvOnSignedLogin,
                                    )
                                    .await?;
                                } else {
                                    wait_for_str(
                                        page,
                                        "window.location.pathname",
                                        &self.detail_path,
                                        BrowserWaitStep::OneshotUvOnLocalRedirect,
                                    )
                                    .await?;
                                }
                                let idle_calls_zero = wait_ready_without_ceremony(
                                    page,
                                    BrowserWaitStep::OneshotUvOnReady,
                                )
                                .await?;
                                let body_text = eval_string(
                                    page,
                                    "document.body.innerText || document.body.textContent || ''",
                                )
                                .await?;
                                let subject_and_amount_matched =
                                    consent::rendered_page_matches_pending(
                                        &body_text,
                                        self.pending_path,
                                        self.target,
                                    )?;
                                click_selector(page, "#presence-approve").await?;
                                wait_text_contains(page, "presence-result", "Presence verified")
                                    .await?;
                                let rp_id_observed =
                                    eval_string(page, "window.__presenceRpId || ''").await?;
                                let uv_required_get_invoked =
                                    eval_string(page, "window.__presenceUv || ''").await?
                                        == "required";
                                let origin_observed = eval_string(
                                    page,
                                    "(window.__presenceClient && window.__presenceClient.origin) || ''",
                                )
                                .await?;
                                Ok((
                                    idle_calls_zero,
                                    subject_and_amount_matched,
                                    uv_required_get_invoked,
                                    origin_observed,
                                    rp_id_observed,
                                ))
                            }
                            .await;
                            let (
                                idle_calls_zero,
                                subject_and_amount_matched,
                                uv_required_get_invoked,
                                origin_observed,
                                rp_id_observed,
                            ) = match page_res {
                                Ok(values) => values,
                                Err(primary) => {
                                    return acceptance::platform::finish_cleanup(
                                        Err(primary),
                                        ceremony.interrupt_and_wait(CHILD_STOP_TIMEOUT),
                                    );
                                }
                            };
                            let outcome = ceremony.wait_and_parse(CHILD_STOP_TIMEOUT)?;
                            Ok(OneShotUvOnOutcome {
                                idle_calls_zero,
                                subject_and_amount_matched,
                                uv_required_get_invoked,
                                origin_observed,
                                rp_id_observed,
                                exit_success: outcome.exit_success,
                                ok: outcome.ok,
                                attested: outcome.attested,
                            })
                        })
                    }
                }

                let host = LiveOneShotHost {
                    driver: self,
                    surface,
                    profile_name,
                    pending_path,
                    target,
                    adapter,
                    context,
                    is_signed,
                    detail_path,
                };
                return execute_oneshot_uv_off_then_fresh_ceremony(
                    &host,
                    permit,
                    expected_signed_origin,
                    profile,
                    profile_name,
                    pending_path,
                    target.approval_nonce,
                    context,
                    readiness,
                    env,
                )
                .await;
            }

            // Persistent inbox consent (local or signed): UV-off refusal leaves the pending entry
            // eligible on the inbox listener, then reload + UV-on approval succeeds.
            let command = consent::consent_command(adapter, context, profile_name, surface)?;
            let inbox_child = RunningInboxChild::start(
                &self.attempt_paths,
                permit,
                command,
                surface,
                CHILD_START_TIMEOUT,
            )?;
            let handoff_url = inbox_child.handoff_url().to_owned();
            let handoff_origin =
                resolve_consent_handoff_origin(&handoff_url, expected_signed_origin)?;

            let page_res = async {
                let browser_guard = if is_signed {
                    self.positive_browser.lock().await
                } else {
                    self.local_browser.lock().await
                };
                let browser_ref = browser_guard
                    .as_ref()
                    .ok_or_else(|| refused("browser", "missing"))?;
                let page = browser_ref.page()?;
                let auth_id = browser_ref.authenticator()?.clone();

                let nav_target = if is_signed {
                    format!("{handoff_url}/approvals/{}", target.approval_nonce)
                } else {
                    handoff_url
                };
                match navigate(page, &nav_target).await? {
                    NavResult::Loaded(_) => {}
                    NavResult::Refused(_) => return Err(refused("consent", "page_refused")),
                }
                if is_signed {
                    Self::login_signed_if_needed(
                        page,
                        &detail_path,
                        BrowserWaitStep::InboxSignedLogin,
                    )
                    .await?;
                } else {
                    wait_for_str(
                        page,
                        "window.location.pathname",
                        "/inbox",
                        BrowserWaitStep::InboxLocalRedirect,
                    )
                    .await?;
                    let origin = eval_string(page, "window.location.origin").await?;
                    match navigate(page, &format!("{origin}{detail_path}")).await? {
                        NavResult::Loaded(_) => {}
                        NavResult::Refused(_) => return Err(refused("consent", "detail_refused")),
                    }
                }

                let idle_calls_zero =
                    wait_ready_without_ceremony(page, BrowserWaitStep::InboxReady).await?;
                let body_text = eval_string(
                    page,
                    "document.body.innerText || document.body.textContent || ''",
                )
                .await?;
                let subject_and_amount_matched =
                    consent::rendered_page_matches_pending(&body_text, pending_path, target)?;

                // UV-off control refuses without recording consent.
                timed(page.execute(SetUserVerifiedParams::new(auth_id.clone(), false)))
                    .await?
                    .map_err(|_| refused("browser", "uv_toggle_failed"))?;
                let uv_flow = async {
                    click_selector(page, "#presence-approve").await?;
                    wait_text_contains(page, "presence-result", CEREMONY_CANCELED).await?;
                    let uv_off_refused_without_consent = consent::verify_no_consent_recorded(
                        profile,
                        profile_name,
                        pending_path,
                        target.approval_nonce,
                    )
                    .is_ok();

                    // Reload and complete UV-on approval.
                    timed(page.reload())
                        .await?
                        .map_err(|_| refused("browser", "reload_failed"))?;
                    timed(page.execute(SetUserVerifiedParams::new(auth_id.clone(), true)))
                        .await?
                        .map_err(|_| refused("browser", "uv_toggle_failed"))?;
                    let _ =
                        wait_ready_without_ceremony(page, BrowserWaitStep::InboxUvOnReady).await?;
                    click_selector(page, "#presence-approve").await?;
                    wait_text_contains(page, "presence-result", APPROVED_MESSAGE).await?;
                    let rp_id_observed = eval_string(page, "window.__presenceRpId || ''").await?;
                    let uv_required_get_invoked =
                        eval_string(page, "window.__presenceUv || ''").await? == "required";
                    let origin_observed = eval_string(
                        page,
                        "(window.__presenceClient && window.__presenceClient.origin) || ''",
                    )
                    .await?;
                    Ok((
                        uv_off_refused_without_consent,
                        uv_required_get_invoked,
                        origin_observed,
                        rp_id_observed,
                    ))
                }
                .await;
                if uv_flow.is_err() {
                    let _ = timed(page.execute(SetUserVerifiedParams::new(auth_id, true))).await;
                }
                let (
                    uv_off_refused_without_consent,
                    uv_required_get_invoked,
                    origin_observed,
                    rp_id_observed,
                ) = uv_flow?;
                Ok(PageConsentObservation {
                    idle_calls_zero,
                    subject_and_amount_matched,
                    uv_required_get_invoked,
                    uv_off_refused_without_consent,
                    handoff_origin,
                    origin_observed,
                    rp_id_observed,
                })
            }
            .await;

            let stop = inbox_child.stop_and_join(CHILD_STOP_TIMEOUT);
            acceptance::platform::finish_cleanup(page_res, stop)
        })
    }

    fn verify_queued_recovery<'a>(
        &'a self,
        profile_name: &'a str,
        profile: &'a Profile,
        policy: &'a VerifiedPolicy,
        pending_path: &'a Path,
        target: &'a ConsentTarget<'a>,
        adapter: &'a dyn Adapter,
        context: &'a ChildContext<'a>,
        readiness: &'a dyn ReadinessRunner,
        env: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<QueuedRecovery, Refusal>> + 'a>> {
        Box::pin(async move {
            // Acquire readiness BEFORE holding the audit writer lock so the readiness child
            // completes cleanly without lock contention.
            let (_, permit) =
                acquire_readiness_permit(readiness, context, profile_name, env).await?;
            let holder = ContentionHolder::acquire(profile, profile_name)?;
            let surface = ConsentSurface::SignedOneShot {
                nonce: target.approval_nonce.to_owned(),
            };
            let command = match consent::consent_command(adapter, context, profile_name, &surface) {
                Ok(cmd) => cmd,
                Err(error) => {
                    holder.release();
                    return Err(error);
                }
            };
            let oneshot = match RunningOneShotChild::start(
                &self.attempt_paths,
                permit,
                command,
                &surface,
                CHILD_START_TIMEOUT,
            ) {
                Ok(child) => child,
                Err(error) => {
                    holder.release();
                    return Err(error);
                }
            };
            let handoff_url = oneshot.handoff_url().to_owned();
            let detail_path = format!("/approval/{}", target.approval_nonce);
            let drive_res = async {
                let guard = self.positive_browser.lock().await;
                let page = guard
                    .as_ref()
                    .ok_or_else(|| refused("browser", "missing"))?
                    .page()?;
                match navigate(page, &handoff_url).await? {
                    NavResult::Loaded(_) => {}
                    NavResult::Refused(_) => {
                        return Err(refused("queued_recovery", "page_refused"));
                    }
                }
                Self::login_signed_if_needed(
                    page,
                    &detail_path,
                    BrowserWaitStep::QueuedRecoveryLogin,
                )
                .await?;
                let _ =
                    wait_ready_without_ceremony(page, BrowserWaitStep::QueuedRecoveryReady).await?;
                click_selector(page, "#presence-approve").await?;
                wait_text_contains(page, "presence-result", "Presence verified").await?;
                Ok(())
            }
            .await;
            if let Err(primary) = drive_res {
                let teardown = oneshot.interrupt_and_wait(CHILD_STOP_TIMEOUT);
                holder.release();
                return acceptance::platform::finish_cleanup(Err(primary), teardown);
            }
            let outcome = match oneshot.wait_and_parse(CHILD_STOP_TIMEOUT) {
                Ok(outcome) => outcome,
                Err(error) => {
                    holder.release();
                    return Err(error);
                }
            };
            if !outcome.exit_success
                || !outcome.ok
                || !outcome.attested
                || outcome.audit.as_deref() != Some("queued")
            {
                holder.release();
                return Err(refused("queued_recovery", "oneshot_not_queued"));
            }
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
        profile: &'a Profile,
        policy: &'a VerifiedPolicy,
        pending_path: &'a Path,
        adapter: &'a dyn Adapter,
        context: &'a ChildContext<'a>,
        readiness: &'a dyn ReadinessRunner,
        env: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<RejectAndCancelReport, Refusal>> + 'a>> {
        Box::pin(async move {
            let reject_subject = consent::build_and_seed_payment(
                profile_name,
                profile,
                policy,
                pending_path,
                DEMO_DESTINATION,
                DEMO_AMOUNT_STROOPS,
                DEMO_TTL_MS,
                true,
            )?;
            let cancel_subject = consent::build_and_seed_payment(
                profile_name,
                profile,
                policy,
                pending_path,
                DEMO_DESTINATION,
                DEMO_AMOUNT_STROOPS,
                DEMO_TTL_MS,
                true,
            )?;

            // 1. Cookie/CSRF-only reject fails; authenticated passkey reject persists a rejection tombstone.
            let (_, inbox_permit) =
                acquire_readiness_permit(readiness, context, profile_name, env).await?;
            let inbox_cmd = consent::consent_command(
                adapter,
                context,
                profile_name,
                &ConsentSurface::SignedInbox,
            )?;
            let inbox = RunningInboxChild::start(
                &self.attempt_paths,
                inbox_permit,
                inbox_cmd,
                &ConsentSurface::SignedInbox,
                CHILD_START_TIMEOUT,
            )?;
            let inbox_origin = inbox.handoff_url().to_owned();
            let inbox_res = async {
                let guard = self.positive_browser.lock().await;
                let page = guard
                    .as_ref()
                    .ok_or_else(|| refused("browser", "missing"))?
                    .page()?;
                let detail_path = format!("/approval/{}", reject_subject.entry.approval_nonce);
                match navigate(
                    page,
                    &format!(
                        "{inbox_origin}/approvals/{}",
                        reject_subject.entry.approval_nonce
                    ),
                )
                .await?
                {
                    NavResult::Loaded(_) => {}
                    NavResult::Refused(_) => {
                        return Err(refused("reject_and_cancel", "inbox_nav_failed"));
                    }
                }
                Self::login_signed_if_needed(
                    page,
                    &detail_path,
                    BrowserWaitStep::AuthenticatedRejectLogin,
                )
                .await?;
                let _ =
                    wait_ready_without_ceremony(page, BrowserWaitStep::AuthenticatedRejectReady)
                        .await?;
                let unauth = eval_json(
                    page,
                    &post_cookie_only_reject_script(&reject_subject.entry.approval_nonce),
                )
                .await?;
                let cookie_only_reject_refused =
                    unauth["status"].as_u64().is_some_and(|s| s >= 400)
                        && consent::verify_no_consent_recorded(
                            profile,
                            profile_name,
                            pending_path,
                            &reject_subject.entry.approval_nonce,
                        )
                        .is_ok();
                click_selector(page, "#presence-reject").await?;
                // A refusal reads `Not recorded: rejected`; only an accepted
                // rejection shows its status.
                wait_text_contains(page, "presence-result", "Status: rejected").await?;
                Ok(cookie_only_reject_refused)
            }
            .await;
            let inbox_stop = inbox.stop_and_join(CHILD_STOP_TIMEOUT);
            let cookie_only_reject_refused =
                acceptance::platform::finish_cleanup(inbox_res, inbox_stop)?;
            let authenticated_reject_recorded_no_consent =
                consent::verify_rejected_without_consent(
                    profile,
                    profile_name,
                    pending_path,
                    &reject_subject.entry.approval_nonce,
                )
                .is_ok();

            // 2. One-shot cancel leaves no fabricated rejection or consent.
            let (_, oneshot_permit) =
                acquire_readiness_permit(readiness, context, profile_name, env).await?;
            let oneshot_surface = ConsentSurface::SignedOneShot {
                nonce: cancel_subject.entry.approval_nonce.clone(),
            };
            let oneshot_cmd =
                consent::consent_command(adapter, context, profile_name, &oneshot_surface)?;
            let oneshot = RunningOneShotChild::start(
                &self.attempt_paths,
                oneshot_permit,
                oneshot_cmd,
                &oneshot_surface,
                CHILD_START_TIMEOUT,
            )?;
            let oneshot_url = oneshot.handoff_url().to_owned();
            let cancel_nav = async {
                let guard = self.positive_browser.lock().await;
                let page = guard
                    .as_ref()
                    .ok_or_else(|| refused("browser", "missing"))?
                    .page()?;
                let detail_path = format!("/approval/{}", cancel_subject.entry.approval_nonce);
                match navigate(page, &oneshot_url).await? {
                    NavResult::Loaded(_) => {}
                    NavResult::Refused(_) => {
                        return Err(refused("reject_and_cancel", "oneshot_nav_failed"));
                    }
                }
                Self::login_signed_if_needed(
                    page,
                    &detail_path,
                    BrowserWaitStep::OneshotCancelLogin,
                )
                .await?;
                let _ =
                    wait_ready_without_ceremony(page, BrowserWaitStep::OneshotCancelReady).await?;
                click_selector(page, "#presence-cancel").await?;
                wait_text_contains(page, "presence-result", CEREMONY_CANCELED).await?;
                Ok(())
            }
            .await;
            if let Err(primary) = cancel_nav {
                return acceptance::platform::finish_cleanup(
                    Err(primary),
                    oneshot.interrupt_and_wait(CHILD_STOP_TIMEOUT),
                );
            }
            let cancel_outcome = oneshot.wait_and_parse(CHILD_STOP_TIMEOUT)?;
            let oneshot_cancel_no_fabricated_reject_or_consent = !cancel_outcome.exit_success
                && !cancel_outcome.ok
                && !cancel_outcome.attested
                && cancel_outcome.error_code.as_deref() == Some("approval.presence_canceled")
                && consent::verify_no_consent_recorded(
                    profile,
                    profile_name,
                    pending_path,
                    &cancel_subject.entry.approval_nonce,
                )
                .is_ok();

            // 3. `approve --yes` is never a passkey substitute.
            let (_, yes_permit) =
                acquire_readiness_permit(readiness, context, profile_name, env).await?;
            let yes_flag_refused_without_consent = consent::assert_yes_refused(
                yes_permit,
                adapter,
                context,
                profile,
                profile_name,
                pending_path,
                &cancel_subject.entry.approval_nonce,
            )
            .is_ok();

            Ok(RejectAndCancelReport {
                cookie_only_reject_refused,
                authenticated_reject_recorded_no_consent,
                oneshot_cancel_no_fabricated_reject_or_consent,
                yes_flag_refused_without_consent,
            })
        })
    }

    fn verify_stale_listener<'a>(
        &'a self,
        profile_name: &'a str,
        profile: &'a Profile,
        _inputs: &'a Inputs,
        secrets: &'a Secrets,
        route: &'a Route,
        _tls: &'a TlsFiles,
        pending_path: &'a Path,
        adapter: &'a dyn Adapter,
        context: &'a ChildContext<'a>,
        readiness: &'a dyn ReadinessRunner,
        env: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<StaleListenerReport, Refusal>> + 'a>> {
        Box::pin(async move {
            let policy = platform::verified_installation_policy(profile, profile_name)?;
            let subject = consent::build_and_seed_payment(
                profile_name,
                profile,
                &policy,
                pending_path,
                DEMO_DESTINATION,
                DEMO_AMOUNT_STROOPS,
                DEMO_TTL_MS,
                true,
            )?;
            let (_, initial_permit) =
                acquire_readiness_permit(readiness, context, profile_name, env).await?;
            let inbox_cmd = consent::consent_command(
                adapter,
                context,
                profile_name,
                &ConsentSurface::SignedInbox,
            )?;
            let inbox = RunningInboxChild::start(
                &self.attempt_paths,
                initial_permit,
                inbox_cmd,
                &ConsentSurface::SignedInbox,
                CHILD_START_TIMEOUT,
            )?;
            let inbox_origin = inbox.handoff_url().to_owned();
            let detail_path = format!("/approval/{}", subject.entry.approval_nonce);
            let original_pin = route.pin_hex();
            let stale_res = async {
                {
                    let guard = self.positive_browser.lock().await;
                    let page = guard
                        .as_ref()
                        .ok_or_else(|| refused("browser", "missing"))?
                        .page()?;
                    match navigate(
                        page,
                        &format!("{inbox_origin}/approvals/{}", subject.entry.approval_nonce),
                    )
                    .await?
                    {
                        NavResult::Loaded(_) => {}
                        NavResult::Refused(_) => {
                            return Err(refused("stale_listener", "inbox_nav_failed"));
                        }
                    }
                    Self::login_signed_if_needed(
                        page,
                        &detail_path,
                        BrowserWaitStep::StaleListenerLogin,
                    )
                    .await?;
                    let _ = wait_ready_without_ceremony(page, BrowserWaitStep::StaleListenerReady)
                        .await?;
                }

                let sign_args: Vec<String> = [
                    "profile",
                    "sign-policy",
                    "--profile",
                    profile_name,
                    "--secret-env",
                    platform::OWNER_SEED,
                ]
                .map(str::to_owned)
                .into();

                // 1. Same-pin policy re-sign: session gate stays alive, challenge refuses stale listener.
                adapter.invoke(
                    context,
                    "resign_same_pin",
                    &sign_args,
                    Some((platform::OWNER_SEED, secrets.owner())),
                    None,
                )?;
                let same_pin_resign_refused_stale_listener = {
                    let guard = self.positive_browser.lock().await;
                    let page = guard
                        .as_ref()
                        .ok_or_else(|| refused("browser", "missing"))?
                        .page()?;
                    let reply =
                        eval_json(page, &challenge_script(&subject.entry.approval_nonce)).await?;
                    reply["body"]["error"].as_str() == Some("approval.listener_policy_stale")
                };

                // 2. Changed pin: running listener returns redacted 404 on authenticated route.
                let policy_path = loader::default_policy_dir()
                    .map_err(|_| refused("policy", "directory"))?
                    .join(format!("{profile_name}.toml"));
                let mut altered_pin_bytes = route.pin();
                altered_pin_bytes[0] ^= 0xff;
                let altered_pin = hex::encode(altered_pin_bytes);
                let current_toml = std::fs::read_to_string(&policy_path)
                    .map_err(|_| refused("policy", "read_failed"))?;
                let changed_toml = current_toml.replace(&original_pin, &altered_pin);
                std::fs::write(&policy_path, &changed_toml)
                    .map_err(|_| refused("policy", "write_failed"))?;
                adapter.invoke(
                    context,
                    "resign_changed_pin",
                    &sign_args,
                    Some((platform::OWNER_SEED, secrets.owner())),
                    None,
                )?;
                let changed_pin_returned_redacted_404 = {
                    let guard = self.positive_browser.lock().await;
                    let page = guard
                        .as_ref()
                        .ok_or_else(|| refused("browser", "missing"))?
                        .page()?;
                    let status = eval_json(
                        page,
                        &format!("(async () => (await fetch('{detail_path}')).status)()"),
                    )
                    .await?
                    .as_u64();
                    status == Some(404)
                };

                // 3. Restore original pin + re-sign, check profile drift invalidates listener, then restore.
                let restored_toml = std::fs::read_to_string(&policy_path)
                    .map_err(|_| refused("policy", "read_failed"))?
                    .replace(&altered_pin, &original_pin);
                std::fs::write(&policy_path, &restored_toml)
                    .map_err(|_| refused("policy", "write_failed"))?;
                adapter.invoke(
                    context,
                    "resign_restored_pin",
                    &sign_args,
                    Some((platform::OWNER_SEED, secrets.owner())),
                    None,
                )?;
                let profile_path = loader::default_profile_dir()
                    .map_err(|_| refused("profile", "directory"))?
                    .join(format!("{profile_name}.toml"));
                let saved_profile = std::fs::read_to_string(&profile_path)
                    .map_err(|_| refused("profile", "read_failed"))?;
                let drifted = saved_profile.replacen("enabled = true", "enabled = false", 1);
                std::fs::write(&profile_path, drifted)
                    .map_err(|_| refused("profile", "write_failed"))?;
                let profile_drift_invalidated_listener = {
                    let guard = self.positive_browser.lock().await;
                    let page = guard
                        .as_ref()
                        .ok_or_else(|| refused("browser", "missing"))?
                        .page()?;
                    let status = eval_json(
                        page,
                        &format!("(async () => (await fetch('{detail_path}')).status)()"),
                    )
                    .await?
                    .as_u64();
                    status == Some(404)
                };
                std::fs::write(&profile_path, saved_profile)
                    .map_err(|_| refused("profile", "write_failed"))?;
                Ok((
                    same_pin_resign_refused_stale_listener,
                    changed_pin_returned_redacted_404,
                    profile_drift_invalidated_listener,
                ))
            }
            .await;
            let inbox_stop = inbox.stop_and_join(CHILD_STOP_TIMEOUT);
            let (
                same_pin_resign_refused_stale_listener,
                changed_pin_returned_redacted_404,
                profile_drift_invalidated_listener,
            ) = acceptance::platform::finish_cleanup(stale_res, inbox_stop)?;

            // 4. Restarted listener under current restored signed policy starts ONLY after
            //    its own fresh readiness check and succeeds.
            let fresh_policy = platform::verified_installation_policy(profile, profile_name)?;
            let fresh_subject = consent::build_and_seed_payment(
                profile_name,
                profile,
                &fresh_policy,
                pending_path,
                DEMO_DESTINATION,
                DEMO_AMOUNT_STROOPS,
                DEMO_TTL_MS,
                true,
            )?;
            let credential_id = fresh_policy
                .protections()
                .and_then(|m| m.approval_credentials.first())
                .map(|c| c.credential_id_b64url().to_owned())
                .ok_or_else(|| refused("stale_listener", "credential_missing"))?;
            let target =
                fresh_subject.target(route.origin.as_str(), Some(&original_pin), &credential_id);
            let (_, restart_permit) =
                acquire_readiness_permit(readiness, context, profile_name, env).await?;
            let observed = self
                .drive_consent(
                    restart_permit,
                    &ConsentSurface::SignedInbox,
                    profile_name,
                    profile,
                    &fresh_policy,
                    pending_path,
                    &target,
                    Some(route.origin.as_str()),
                    adapter,
                    context,
                    readiness,
                    env,
                )
                .await?;
            observed.validate(Some(route.origin.as_str()), route.origin.rp_id())?;
            let verified = consent::verify_delivered_consent(
                profile,
                profile_name,
                pending_path,
                &fresh_policy,
                &target,
            )?;
            Ok(StaleListenerReport {
                same_pin_resign_refused_stale_listener,
                changed_pin_returned_redacted_404,
                profile_drift_invalidated_listener,
                restarted_listener_succeeded: verified.delivered,
            })
        })
    }

    fn verify_assertion_reuse<'a>(
        &'a self,
        profile_name: &'a str,
        profile: &'a Profile,
        policy: &'a VerifiedPolicy,
        _route: &'a Route,
        pending_path: &'a Path,
        adapter: &'a dyn Adapter,
        context: &'a ChildContext<'a>,
        readiness: &'a dyn ReadinessRunner,
        env: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<AssertionReuseReport, Refusal>> + 'a>> {
        Box::pin(async move {
            let first = consent::build_and_seed_payment(
                profile_name,
                profile,
                policy,
                pending_path,
                DEMO_DESTINATION,
                DEMO_AMOUNT_STROOPS,
                DEMO_TTL_MS,
                true,
            )?;
            let second = consent::build_and_seed_payment(
                profile_name,
                profile,
                policy,
                pending_path,
                DEMO_DESTINATION,
                DEMO_AMOUNT_STROOPS,
                DEMO_TTL_MS,
                true,
            )?;
            let (_, permit) =
                acquire_readiness_permit(readiness, context, profile_name, env).await?;
            let inbox_cmd = consent::consent_command(
                adapter,
                context,
                profile_name,
                &ConsentSurface::SignedInbox,
            )?;
            let inbox = RunningInboxChild::start(
                &self.attempt_paths,
                permit,
                inbox_cmd,
                &ConsentSurface::SignedInbox,
                CHILD_START_TIMEOUT,
            )?;
            let inbox_origin = inbox.handoff_url().to_owned();
            let reuse_res = async {
                let guard = self.positive_browser.lock().await;
                let page = guard
                    .as_ref()
                    .ok_or_else(|| refused("browser", "missing"))?
                    .page()?;
                let first_detail = format!("/approval/{}", first.entry.approval_nonce);
                match navigate(
                    page,
                    &format!("{inbox_origin}/approvals/{}", first.entry.approval_nonce),
                )
                .await?
                {
                    NavResult::Loaded(_) => {}
                    NavResult::Refused(_) => {
                        return Err(refused("assertion_reuse", "inbox_nav_failed"));
                    }
                }
                Self::login_signed_if_needed(
                    page,
                    &first_detail,
                    BrowserWaitStep::AssertionReuseLogin,
                )
                .await?;
                let _ =
                    wait_ready_without_ceremony(page, BrowserWaitStep::AssertionReuseFirstReady)
                        .await?;
                let challenge_reply =
                    eval_json(page, &challenge_script(&first.entry.approval_nonce)).await?;
                let assertion =
                    eval_json(page, &get_assertion_script(&challenge_reply["body"])).await?;
                let first_post = eval_json(
                    page,
                    &post_assertion_script(&first.entry.approval_nonce, &assertion),
                )
                .await?;
                let replay_same = eval_json(
                    page,
                    &post_assertion_script(&first.entry.approval_nonce, &assertion),
                )
                .await?;
                match navigate(
                    page,
                    &format!("{inbox_origin}/approval/{}", second.entry.approval_nonce),
                )
                .await?
                {
                    NavResult::Loaded(_) => {}
                    NavResult::Refused(_) => {
                        return Err(refused("assertion_reuse", "second_nav_failed"));
                    }
                }
                let _ =
                    wait_ready_without_ceremony(page, BrowserWaitStep::AssertionReuseSecondReady)
                        .await?;
                let replay_other = eval_json(
                    page,
                    &post_assertion_script(&second.entry.approval_nonce, &assertion),
                )
                .await?;
                Ok(first_post["status"].as_u64() == Some(200)
                    && replay_same["status"].as_u64().is_some_and(|s| s >= 400)
                    && replay_other["status"].as_u64().is_some_and(|s| s >= 400))
            }
            .await;
            let inbox_stop = inbox.stop_and_join(CHILD_STOP_TIMEOUT);
            let replayed_assertion_refused =
                acceptance::platform::finish_cleanup(reuse_res, inbox_stop)?;
            let first_rows = consent::count_attested_audit_rows(
                &profile.audit_log_path,
                &first.entry.approval_nonce,
            )?;
            let no_duplicate_authority = first_rows == 1
                && consent::verify_no_consent_recorded(
                    profile,
                    profile_name,
                    pending_path,
                    &second.entry.approval_nonce,
                )
                .is_ok();
            Ok(AssertionReuseReport {
                replayed_assertion_refused,
                no_duplicate_authority,
            })
        })
    }

    fn verify_payment<'a>(
        &'a self,
        profile_name: &'a str,
        profile: &'a Profile,
        payment: ExpectedPayment<'a>,
        route: &'a Route,
        credential_id: &'a str,
        pending_path: &'a Path,
        adapter: &'a dyn Adapter,
        context: &'a ChildContext<'a>,
        readiness: &'a dyn ReadinessRunner,
        env: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<ProvenPayment, Refusal>> + 'a>> {
        Box::pin(async move {
            let failed = |category| refused("payment", category);
            let friendbot = default_friendbot_url(profile.chain_id)
                .ok_or_else(|| failed("funding_unavailable"))?;
            for account in [payment.source, payment.destination] {
                friendbot_fund(&format!("{friendbot}?addr={account}"))
                    .await
                    .map_err(|_| failed("funding_failed"))?;
            }
            let primary = adapter.primary(profile)?;
            let oracle = profile
                .oracle_provider_url
                .as_ref()
                .and_then(|url| {
                    profile_rpc_client(profile, ProviderRole::Oracle, url.as_str()).ok()
                })
                .ok_or_else(|| failed("oracle_client_failed"))?;
            let before = funded_accounts([&primary, &oracle], &payment)
                .await
                .map_err(failed)?;
            let surface = ConsentSurface::pay(&payment);

            // The policy's floor accepts only a balance read closed 300 s after
            // the first write of the window, which the seeded approvals made.
            let window = PersistedWindowStore::for_profile(profile_name);
            consent::wait_for_floor(adapter, async || {
                FloorSource::read(
                    &primary,
                    payment.source,
                    &window,
                    profile,
                    stellar_agent_network::operational::readiness_deadline(),
                    false,
                )
                .await
                .map(drop)
                .map_err(Into::into)
            })
            .await?;

            // Without consent the command ends unsigned.
            let (_, permit) =
                acquire_readiness_permit(readiness, context, profile_name, env).await?;
            let waiting = RunningOneShotChild::start(
                &self.attempt_paths,
                permit,
                consent::consent_command(adapter, context, profile_name, &surface)?,
                &surface,
                consent::payment_limit(profile),
            )?
            .interrupt_and_wait(CHILD_STOP_TIMEOUT)?;
            let parked = parked_payment(profile_name, profile, &payment).map_err(failed)?;
            consent::verify_no_consent_recorded(
                profile,
                profile_name,
                pending_path,
                &parked.nonce,
            )?;
            if waiting.error_code.as_deref() != Some("approval.presence_canceled") {
                let category = waiting.payment_category();
                return Err(failed(category.unwrap_or("not_refused_without_consent")));
            }
            if waiting.exit_success
                || waiting.ok
                || read_accounts(&primary, &payment).await.map_err(failed)? != before
            {
                return Err(failed("not_refused_without_consent"));
            }

            // The expected subject comes from the request, not from the record.
            let policy = self.check_policy_fresh(profile, profile_name).await?;
            let intent = consent::payment_intent(
                profile,
                &policy,
                payment.destination,
                payment.amount_stroops,
            )?;
            let pin_hex = route.pin_hex();
            browser::deliver_consent_for_caller_nonce(
                &ConsentSurface::SignedOneShot {
                    nonce: parked.nonce.clone(),
                },
                profile_name,
                profile,
                pending_path,
                &ConsentTarget {
                    approval_nonce: &parked.nonce,
                    operation_id: parked.operation_id,
                    expected_subject_kind: SubjectKind::IntentDigest,
                    expected_subject: *intent.digest().as_bytes(),
                    expected_origin: route.origin.as_str(),
                    expected_pin_hex: Some(&pin_hex),
                    expected_credential_id: credential_id,
                    expected_intent: Some(&intent),
                    approval_ttl_ms: parked.rule_ttl_ms,
                },
                Some(route.origin.as_str()),
                route.origin.rp_id(),
                env,
                context,
                adapter,
                readiness,
                self,
            )
            .await?;

            consent::send_payment(
                adapter,
                context,
                profile_name,
                &surface,
                consent::payment_limit(profile),
            )?;
            let sent = |category| refused("payment_sent", category);
            let endpoints = [&primary, &oracle];
            let (proven, after, max_time) = prove_payment(
                profile_name,
                profile,
                endpoints,
                &payment,
                &parked.nonce,
                before,
            )
            .await
            .map_err(sent)?;

            let now = stellar_agent_core::timefmt::now_unix_ms()
                .map_err(|_| sent("clock_unavailable"))?;
            let margin = stellar_agent_network::policy_state::RECOVERY_EXPIRY_MARGIN_SECS;
            let wait = max_time.saturating_add(margin).saturating_sub(now / 1000);
            if wait
                > stellar_agent_network::checked::resolve::PROTECTED_CLASSIC_DEADLINE_SECONDS
                    + margin
            {
                return Err(sent("deadline_invalid"));
            }
            for _ in 0..wait {
                if adapter.cancelled() {
                    return Err(sent("cancelled"));
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            consent::settle_and_replay(
                adapter,
                context,
                profile_name,
                payment,
                &proven,
                STEP_TIMEOUT,
                async || {
                    for endpoint in endpoints {
                        if read_accounts(endpoint, &payment).await? != after {
                            return Err("replay_changed_accounts");
                        }
                    }
                    let name = profile_name.to_owned();
                    let profile = profile.clone();
                    let id = payment.business_id.to_owned();
                    let proof = proven.clone();
                    tokio::task::spawn_blocking(move || {
                        settled_payment(&name, &profile, &id, &proof)
                    })
                    .await
                    .map_err(|_| "snapshot_failed")?
                },
            )
            .await?;
            Ok(proven)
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

    fn stop_and_cleanup<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>> {
        Box::pin(async move {
            let local = self.local_browser.lock().await.take();
            let positive = self.positive_browser.lock().await.take();
            let mut failed = self
                .attempt_paths
                .cleanup_failed()
                .then(|| refused("cleanup", "termination_unconfirmed").teardown());
            if let Some(browser) = local
                && let Err(error) = browser.close_and_join().await
            {
                failed = Some(error);
            }
            if let Some(browser) = positive
                && let Err(error) = browser.close_and_join().await
            {
                failed = failed.or(Some(error));
            }
            match failed {
                Some(error) => Err(error),
                None => Ok(()),
            }
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protected_testnet_browser_origin_delivers_consent() {
    // Every underlying panic is reported through the fixed attempt protocol.
    std::panic::set_hook(Box::new(|_| {}));
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = cancelled.clone();
    let signal = tokio::spawn(async move {
        #[cfg(unix)]
        {
            let terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate());
            let hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup());
            match (terminate, hangup) {
                (Ok(mut terminate), Ok(mut hangup)) => {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {},
                        _ = terminate.recv() => {},
                        _ = hangup.recv() => {},
                    }
                }
                _ => {
                    // A missing cancellation listener cannot permit acceptance.
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        flag.store(true, Ordering::SeqCst);
    });
    let result = browser::entry(
        &Process,
        &RealFactory,
        &Native(cancelled),
        &SystemHost,
        Path::new(env!("CARGO_BIN_EXE_stellar-agent")),
        true,
        LiveChromiumDriver::new,
    )
    .await;
    signal.abort();
    let _ = signal.await;
    match result {
        Ok(result) if std::env::var_os(READINESS_CHILD).is_some() => {
            println!("\n{READINESS_PREFIX}{result}");
        }
        Ok(result) if std::env::var_os(WORKER).is_some() => {
            println!("\n{OBSERVATION_PREFIX}{result}");
        }
        Ok(mut result) => {
            result["evidence"] = LIVE_COMPLETE_EVIDENCE.into();
            println!("{result}");
        }
        Err(error) => {
            if std::env::var(WORKER).as_deref() == Ok("fresh-owned-home")
                && let Some(home) = std::env::var_os("STELLAR_AGENT_HOME")
                && let Ok(bytes) = serde_json::to_vec(&error)
            {
                let _ = std::fs::write(Path::new(&home).join("failure.json"), bytes);
            }
            println!(
                "browser prerequisite failed: role={} field={} code={} cleanup_failed={}",
                error.role, error.field, error.category, error.cleanup_failed
            );
            panic!("browser prerequisite failed");
        }
    }
}
