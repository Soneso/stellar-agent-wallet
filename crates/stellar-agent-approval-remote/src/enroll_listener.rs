//! The TLS listener that enrolls an approval credential for a policy that is not yet signed.
//!
//! The owner adds the confirmed credential to the policy and signs it; enrollment alone grants nothing.
//! The listener writes no profile, policy, credential store or keyring item.
//! `stellar_agent_approval_ui::operator_enroll` runs the ceremony.
//!
//! The origin and the certificate pin come from the caller, never from the profile or a request.
//!
//! # Order of the startup checks
//!
//! Every check precedes the bind, and the first failure decides the refusal:
//!
//! 1. The requested profile name is not the name stored in the profile: `profile.name_mismatch`.
//! 2. The profile is not protected, or its passphrase is not that of its chain:
//!    `approval.presence_policy_unavailable`.
//! 3. The profile has no enabled `[remote_approval]` table:
//!    `internal.unexpected_state` naming `approve.remote_not_configured`.
//! 4. The profile's `rp_id` is not the host of the origin: `approval.origin_profile_mismatch`.
//! 5. `bind` or `rp_id` is invalid: `internal.unexpected_state` naming `approve.remote_config_invalid`.
//! 6. [`crate::tls::select_tls`] refuses the configured TLS pair or its pin. No certificate is generated.
//!
//! An occupied socket then refuses with `approval.listener_busy`; no other port is tried.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum_server::tls_rustls::RustlsConfig;
use stellar_agent_approval_ui::operator_enroll::{
    OperatorEnrollAwaitError, PendingOperatorEnrollment, PresenceApprovalEnrollment,
    SignedEnrollmentCeremony, signed_presence_approval_enroll,
};
use stellar_agent_core::policy::v1::approval_origin::ApprovalOrigin;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_core::{ApprovalFailure, WalletError};

use crate::{
    ListenerServer, PageIdentity, RemoteServeStartError, origin_layers, validate_remote_config,
};

/// What [`start_signed_enrollment`] serves.
#[non_exhaustive]
pub struct SignedEnrollmentConfig {
    profile_name: String,
    profile: Profile,
    origin: ApprovalOrigin,
    cert_spki_sha256: [u8; 32],
    timeout: Duration,
    label_prefill: Option<String>,
    page_identity: PageIdentity,
}

impl SignedEnrollmentConfig {
    /// A configuration with no label pre-fill and the neutral page identity.
    ///
    /// `origin` and `cert_spki_sha256` must come from one validated policy body.
    /// The enrollment code lives for `timeout`, but at most ten minutes.
    /// The wait has its own limit, the `deadline` of [`SignedEnrollmentHandle::await_completion_until`].
    #[must_use]
    pub fn new(
        profile_name: impl Into<String>,
        profile: Profile,
        origin: ApprovalOrigin,
        cert_spki_sha256: [u8; 32],
        timeout: Duration,
    ) -> Self {
        Self {
            profile_name: profile_name.into(),
            profile,
            origin,
            cert_spki_sha256,
            timeout,
            label_prefill: None,
            page_identity: PageIdentity::neutral(),
        }
    }

    /// Sets the text that the page's label field starts with.
    #[must_use = "builder setters return the updated configuration by value"]
    pub fn with_label(mut self, label_prefill: Option<String>) -> Self {
        self.label_prefill = label_prefill;
        self
    }

    /// Sets the identity the pages announce.
    #[must_use = "builder setters return the updated configuration by value"]
    pub fn with_page_identity(mut self, page_identity: PageIdentity) -> Self {
        self.page_identity = page_identity;
        self
    }
}

/// Handle to a running enrollment listener.
///
/// Dropping it stops the listener, which then releases its socket. A canceled task that owns it does the same.
/// `Debug` omits the enrollment code.
pub struct SignedEnrollmentHandle {
    local_addr: SocketAddr,
    public_origin: String,
    ceremony: SignedEnrollmentCeremony,
    server: ListenerServer,
}

impl std::fmt::Debug for SignedEnrollmentHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedEnrollmentHandle")
            .field("local_addr", &self.local_addr)
            .field("public_origin", &self.public_origin)
            .finish_non_exhaustive()
    }
}

impl SignedEnrollmentHandle {
    /// Observes the listener task; completion means its listener was dropped.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn listener_tasks(&self) -> [tokio::task::AbortHandle; 1] {
        [self.server.abort_handle()]
    }

    /// The bound socket address, with the assigned port when the configured port is 0.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The signed origin, with its canonical port.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn public_origin(&self) -> &str {
        &self.public_origin
    }

    /// The page URL, which carries no secret.
    #[must_use]
    pub fn enroll_url(&self) -> String {
        self.ceremony.enroll_url().to_owned()
    }

    /// The enrollment code the startup callback receives.
    #[cfg(feature = "test-helpers")]
    #[must_use]
    pub fn enrollment_code(&self) -> &str {
        self.ceremony.enrollment_code()
    }

    /// A trigger that stops the server at once while the ceremony waits, so a
    /// test can end it as a failed server does.
    #[cfg(feature = "test-helpers")]
    pub fn stop_trigger(&self) -> impl Fn() + Send + Sync + 'static {
        self.server.stop_trigger()
    }

    /// How long the enrollment code lives.
    #[cfg(feature = "test-helpers")]
    #[must_use]
    pub fn code_lifetime(&self) -> Duration {
        self.ceremony.code_lifetime()
    }

    /// Waits for the verified registration until `deadline`, or until the unused enrollment code expires.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`SignedEnrollmentCeremony::await_completion_until`].
    pub async fn await_completion_until(
        &mut self,
        deadline: Instant,
    ) -> Result<PendingOperatorEnrollment<PresenceApprovalEnrollment>, OperatorEnrollAwaitError>
    {
        self.ceremony.await_completion_until(deadline).await
    }

    /// Stops the listener and waits for its task, which releases the socket.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic string when the task does not end within the
    /// shutdown deadline or panicked.
    pub async fn shutdown(self) -> Result<(), String> {
        self.server.shutdown().await
    }
}

/// Starts the enrollment listener and passes the enrollment code to `on_code` once.
///
/// The code opens the enrollment session, so the caller shows it only at its own terminal.
/// A refused start never calls `on_code`.
///
/// # Errors
///
/// Refuses before the bind in the order of the module documentation, or when the socket cannot be bound or set up.
///
/// # Panics
///
/// Panics when the operating system supplies no randomness, or outside a Tokio runtime
/// when it reaches the spawn of the server task.
pub async fn start_signed_enrollment(
    config: SignedEnrollmentConfig,
    on_code: impl FnOnce(&str),
) -> Result<SignedEnrollmentHandle, RemoteServeStartError> {
    if let Some(error) = stellar_agent_core::profile::name::profile_name_mismatch_refusal(
        &config.profile,
        &config.profile_name,
    ) {
        return Err(WalletError::Validation(
            stellar_agent_core::error::ValidationError::ProfileNameMismatch {
                detail: error.to_string(),
            },
        )
        .into());
    }
    if !config.profile.protection_requirements().is_protected()
        || config.profile.network_passphrase != config.profile.chain_id.network_passphrase()
    {
        return Err(WalletError::Approval(ApprovalFailure::PresencePolicyUnavailable).into());
    }
    let remote = config
        .profile
        .remote_approval
        .as_ref()
        .filter(|remote| remote.enabled)
        .ok_or_else(|| {
            WalletError::Internal(stellar_agent_core::error::InternalError::UnexpectedState {
                detail: "approve.remote_not_configured: profile has no enabled \
                         [remote_approval] block; enable it before signed-origin enrollment"
                    .to_owned(),
            })
        })?;
    if remote.rp_id != config.origin.rp_id() {
        return Err(WalletError::Approval(ApprovalFailure::OriginProfileMismatch).into());
    }
    let bind_addr = validate_remote_config(&remote.bind, &remote.rp_id).map_err(|error| {
        WalletError::Internal(stellar_agent_core::error::InternalError::UnexpectedState {
            detail: format!("approve.remote_config_invalid: {error}"),
        })
    })?;
    let (_tls, rustls_config): (_, RustlsConfig) =
        crate::tls::select_tls(&config.profile_name, remote, Some(&config.cert_spki_sha256))
            .await?;

    let std_listener = std::net::TcpListener::bind(bind_addr).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AddrInUse {
            RemoteServeStartError::Policy(WalletError::Approval(ApprovalFailure::ListenerBusy))
        } else {
            RemoteServeStartError::Bind { kind: error.kind() }
        }
    })?;
    std_listener
        .set_nonblocking(true)
        .map_err(|error| RemoteServeStartError::Bind { kind: error.kind() })?;
    let local_addr = std_listener
        .local_addr()
        .map_err(|error| RemoteServeStartError::Bind { kind: error.kind() })?;

    let origin = config.origin.as_str().to_owned();
    let (router, ceremony) = signed_presence_approval_enroll(
        &config.origin,
        config.profile_name.clone(),
        config.label_prefill,
        config.page_identity,
        config.timeout,
    );
    let server = ListenerServer::spawn(
        "enrollment listener",
        std_listener,
        rustls_config,
        origin_layers(router, &origin),
    );
    tracing::info!(local_addr = %local_addr, origin = %origin, "signed-origin enrollment listener started");
    on_code(ceremony.enrollment_code());
    Ok(SignedEnrollmentHandle {
        local_addr,
        public_origin: origin,
        ceremony,
        server,
    })
}

#[cfg(all(test, feature = "test-helpers"))]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "listener assertions"
    )]
    use super::*;
    use crate::test_helpers::{PinnedLeaf, pinned_leaf};
    use stellar_agent_approval_ui::operator_enroll::EnrollmentPurpose;
    use stellar_agent_approval_ui::operator_enroll::test_support::{
        EnrollmentClient, SoftwareRegistrar, signed_origin_request,
    };
    use stellar_agent_core::approval::protected_fixtures::{
        ProtectedConsentFixture, SIGNED_ORIGIN, SIGNED_RP_ID,
    };

    /// A mainnet profile whose `[remote_approval]` table binds loopback
    /// port 0 and names a pinned leaf for the signed host. The listener
    /// picks the port, and a test reads it from the running handle. The
    /// signed origin comes from a policy body with that leaf's pin.
    struct Setup {
        fixture: ProtectedConsentFixture,
        leaf: PinnedLeaf,
        _files: tempfile::TempDir,
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn signed_enrollment_scope_errors_precede_remote_configuration() {
        use stellar_agent_core::profile::ProtectionSetting;
        let mut fixture = ProtectedConsentFixture::on_chain(
            "bootstrap",
            stellar_agent_core::profile::caip2::Caip2::Testnet,
        );
        fixture.sign_signed_origin_policy(
            &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
            &[7; 32],
        );
        let origin = fixture
            .current_policy()
            .protections()
            .unwrap()
            .approval_origin
            .clone()
            .unwrap();
        for defect in ["name", "standard", "passphrase", "valid"] {
            let builder = Profile::builder_testnet_named("bootstrap", "s", "a", "n", "a");
            let mut profile = if defect == "standard" {
                builder.build()
            } else {
                builder
                    .protections(ProtectionSetting::MainnetEquivalent)
                    .build()
            };
            if defect == "passphrase" {
                profile.network_passphrase = "other network".into();
            }
            let name = if defect == "name" {
                "other"
            } else {
                "bootstrap"
            };
            let error = start_signed_enrollment(
                SignedEnrollmentConfig::new(
                    name,
                    profile,
                    origin.clone(),
                    [7; 32],
                    Duration::from_secs(30),
                ),
                |_| panic!("scope/configuration refusal released a code"),
            )
            .await
            .unwrap_err()
            .into_wallet_error();
            assert_eq!(
                error.code(),
                match defect {
                    "name" => "profile.name_mismatch",
                    "standard" | "passphrase" => "approval.presence_policy_unavailable",
                    _ => "internal.unexpected_state",
                },
                "{defect}: {error}"
            );
        }
    }

    impl Setup {
        fn new() -> Self {
            let files = tempfile::tempdir().unwrap();
            let leaf = pinned_leaf(SIGNED_RP_ID, &rcgen::PKCS_ECDSA_P256_SHA256);
            let cert = files.path().join("cert.pem");
            let key = files.path().join("key.pem");
            std::fs::write(&cert, leaf.chain_pem()).unwrap();
            std::fs::write(&key, &leaf.key_pem).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            let mut fixture = ProtectedConsentFixture::with_profile("enroll-listener", |profile| {
                profile.remote_approval = Some(
                    serde_json::from_value(serde_json::json!({
                        "enabled": true, "bind": "127.0.0.1:0", "rp_id": SIGNED_RP_ID,
                        "cert_path": cert, "key_path": key,
                    }))
                    .unwrap(),
                );
            });
            fixture.sign_signed_origin_policy(
                &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
                &leaf.pin,
            );
            Self {
                fixture,
                leaf,
                _files: files,
            }
        }

        fn origin(&self) -> ApprovalOrigin {
            self.fixture
                .current_policy()
                .protections()
                .unwrap()
                .approval_origin
                .clone()
                .unwrap()
        }

        fn config(&self, pin: [u8; 32]) -> SignedEnrollmentConfig {
            SignedEnrollmentConfig::new(
                self.fixture.name(),
                self.fixture.profile().clone(),
                self.origin(),
                pin,
                Duration::from_secs(300),
            )
        }

        /// The configuration with its `[remote_approval]` bind set to `addr`.
        fn config_at(&self, pin: [u8; 32], addr: SocketAddr) -> SignedEnrollmentConfig {
            let mut config = self.config(pin);
            config.profile.remote_approval.as_mut().unwrap().bind = addr.to_string();
            config
        }

        async fn start(&self) -> SignedEnrollmentHandle {
            start_signed_enrollment(self.config(self.leaf.pin), |_| {})
                .await
                .unwrap()
        }

        async fn request(
            &self,
            addr: SocketAddr,
            method: &str,
            path: &str,
            headers: &[(&str, &str)],
            body: Option<&str>,
        ) -> stellar_agent_approval_ui::operator_enroll::test_support::HttpReply {
            signed_origin_request(
                addr,
                SIGNED_ORIGIN,
                &self.leaf.cert_pem,
                method,
                path,
                headers,
                body,
            )
            .await
            .unwrap()
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn signed_enrollment_checks_bootstrap_scope_before_tls_or_bind() {
        let setup = Setup::new();
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let held_addr = held.local_addr().unwrap();
        for defect in ["name", "standard", "passphrase", "rp"] {
            let mut config = setup.config_at([0; 32], held_addr);
            let expected = match defect {
                "name" => {
                    config.profile_name = "another-profile".into();
                    "profile.name_mismatch"
                }
                "standard" => {
                    config.profile.chain_id = stellar_agent_core::profile::caip2::Caip2::Testnet;
                    config.profile.network_passphrase =
                        config.profile.chain_id.network_passphrase().into();
                    "approval.presence_policy_unavailable"
                }
                "passphrase" => {
                    config.profile.network_passphrase = "wrong network".into();
                    "approval.presence_policy_unavailable"
                }
                _ => {
                    config.profile.remote_approval.as_mut().unwrap().rp_id =
                        "other.example.invalid".into();
                    "approval.origin_profile_mismatch"
                }
            };
            let mut delivered = false;
            let error = start_signed_enrollment(config, |_| delivered = true)
                .await
                .unwrap_err()
                .into_wallet_error();
            assert_eq!(error.code(), expected, "{defect}: {error}");
            assert!(!delivered);
        }
    }

    /// A leaf whose key differs from the pin refuses with the pin code
    /// before the bind, also while the configured socket is held.
    #[tokio::test]
    #[serial_test::serial]
    async fn signed_enrollment_refuses_pin_mismatch_before_bind() {
        let setup = Setup::new();
        let other = pinned_leaf(SIGNED_RP_ID, &rcgen::PKCS_ECDSA_P256_SHA256);
        let mut delivered = false;
        let error = start_signed_enrollment(setup.config(other.pin), |_| delivered = true)
            .await
            .unwrap_err()
            .into_wallet_error();
        assert_eq!(error.code(), "approval.cert_pin_mismatch");
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let held_addr = held.local_addr().unwrap();
        let error = start_signed_enrollment(setup.config_at(other.pin, held_addr), |_| {
            delivered = true;
        })
        .await
        .unwrap_err()
        .into_wallet_error();
        assert_eq!(
            error.code(),
            "approval.cert_pin_mismatch",
            "the pin refusal precedes the busy socket"
        );
        drop(held);
        assert!(!delivered, "no code leaves a refused startup");
    }

    /// The security headers of `reply`: every header except those that
    /// describe the body or the connection.
    fn security_headers(
        reply: &stellar_agent_approval_ui::operator_enroll::test_support::HttpReply,
    ) -> Vec<(String, String)> {
        let mut headers: Vec<(String, String)> = reply
            .headers
            .iter()
            .filter(|(name, _)| {
                ![
                    "content-type",
                    "content-length",
                    "date",
                    "transfer-encoding",
                    "connection",
                    "set-cookie",
                ]
                .contains(&name.as_str())
            })
            .cloned()
            .collect();
        headers.sort();
        headers
    }

    /// Only `Host: <signed authority>` reaches the router, and a POST needs
    /// the exact signed `Origin`. The backend authority and forwarded
    /// headers grant nothing. Both refusals carry every security header a
    /// served page carries.
    #[tokio::test]
    #[serial_test::serial]
    async fn signed_enrollment_admits_only_the_signed_host_and_origin() {
        let setup = Setup::new();
        let handle = setup.start().await;
        let addr = handle.local_addr();
        assert_ne!(addr.port(), 8443);
        let served = setup.request(addr, "GET", "/enroll", &[], None).await;
        assert_eq!(served.status, 200);
        let page_headers = security_headers(&served);
        for name in [
            "content-security-policy",
            "cache-control",
            "x-content-type-options",
            "x-frame-options",
            "referrer-policy",
        ] {
            assert!(
                page_headers.iter().any(|(header, _)| header == name),
                "the page carries {name}: {page_headers:?}"
            );
        }
        let backend = format!("127.0.0.1:{}", addr.port());
        let backend_host = format!("{SIGNED_RP_ID}:{}", addr.port());
        for host in [
            "foreign.example",
            SIGNED_RP_ID,
            backend.as_str(),
            backend_host.as_str(),
        ] {
            let reply = setup
                .request(
                    addr,
                    "GET",
                    "/enroll",
                    &[
                        ("host", host),
                        ("x-forwarded-host", "approve.example.invalid:8443"),
                        ("forwarded", "host=approve.example.invalid:8443;proto=https"),
                    ],
                    None,
                )
                .await;
            assert_eq!(reply.status, 421, "{host}");
            assert_eq!(security_headers(&reply), page_headers, "421 for {host}");
        }
        let code_body = serde_json::json!({ "code": handle.enrollment_code() }).to_string();
        for origin in [
            Some("https://foreign.example"),
            Some("http://approve.example.invalid:8443"),
            Some("https://approve.example.invalid"),
            None,
        ] {
            let mut headers = vec![
                ("content-type", "application/json"),
                ("x-forwarded-proto", "https"),
                ("x-forwarded-host", "approve.example.invalid:8443"),
            ];
            if let Some(origin) = origin {
                headers.push(("origin", origin));
            }
            let reply = setup
                .request(addr, "POST", "/enroll/code", &headers, Some(&code_body))
                .await;
            assert_eq!(reply.status, 403, "{origin:?}");
            assert!(reply.set_cookie.is_none());
            assert_eq!(security_headers(&reply), page_headers, "403 for {origin:?}");
        }
        let page = setup
            .request(
                addr,
                "GET",
                "/enroll",
                &[("x-forwarded-host", "foreign.example")],
                None,
            )
            .await;
        assert_eq!(page.status, 200);
        assert!(page.body.contains(&format!("<code>{SIGNED_ORIGIN}</code>")));
        assert!(!page.body.contains("foreign.example"));
        let client = EnrollmentClient::connect_signed(
            addr,
            SIGNED_ORIGIN,
            &setup.leaf.cert_pem,
            handle.enrollment_code(),
        )
        .await
        .expect("the untouched code still opens the session");
        assert!(!client.cookie().is_empty());
        handle.shutdown().await.unwrap();
    }

    /// The listener verifies registrations for the signed RP and origin
    /// only: the localhost RP, the backend-port origin, the HTTP origin and
    /// a cross-origin response refuse; the signed registration passes.
    #[tokio::test]
    #[serial_test::serial]
    async fn signed_enrollment_registers_for_the_signed_rp_only() {
        use base64::Engine as _;
        let setup = Setup::new();
        let mut handle = setup.start().await;
        let addr = handle.local_addr();
        let client = EnrollmentClient::connect_signed(
            addr,
            SIGNED_ORIGIN,
            &setup.leaf.cert_pem,
            handle.enrollment_code(),
        )
        .await
        .unwrap();
        let options = client.challenge().await.unwrap().json();
        assert_eq!(options["rp_id"], SIGNED_RP_ID);
        let challenge: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(options["challenge"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let signed = SoftwareRegistrar::new([0x41; 32], vec![0x6b; 18]).with_rp_id(SIGNED_RP_ID);
        let localhost = SoftwareRegistrar::new([0x41; 32], vec![0x6b; 18]);
        let backend_origin = format!("https://{SIGNED_RP_ID}:{}", addr.port());
        for (name, builder) in [
            ("localhost RP", localhost.builder(&challenge, SIGNED_ORIGIN)),
            ("backend port", signed.builder(&challenge, &backend_origin)),
            (
                "HTTP origin",
                signed.builder(&challenge, "http://approve.example.invalid:8443"),
            ),
            (
                "cross origin",
                signed
                    .builder(&challenge, SIGNED_ORIGIN)
                    .cross_origin(Some(true)),
            ),
        ] {
            let reply = client.post_credential(&builder.json()).await.unwrap();
            assert_eq!(reply.status, 400, "{name}: {reply:?}");
            assert_eq!(reply.json()["error"], "registration_invalid", "{name}");
        }
        let valid = signed.builder(&challenge, SIGNED_ORIGIN);
        let reply = client.post_credential(&valid.json()).await.unwrap();
        assert_eq!(reply.status, 200, "{reply:?}");
        let pending = handle
            .await_completion_until(std::time::Instant::now() + Duration::from_secs(10))
            .await
            .unwrap();
        let credential = pending
            .confirm(
                &valid.confirmation_code_for(EnrollmentPurpose::PresenceApproval),
                std::time::Instant::now(),
            )
            .unwrap()
            .into_presence_policy_credential()
            .unwrap();
        assert_eq!(credential.credential_id(), signed.credential_id());
        handle.shutdown().await.unwrap();
    }

    /// The public startup hands the code to the callback once, after the
    /// bind; the test accessor agrees; a registration completes the wait;
    /// shutdown releases the socket. `Debug` carries no code.
    #[tokio::test]
    #[serial_test::serial]
    async fn signed_enrollment_handle_completes_and_shuts_down() {
        let setup = Setup::new();
        let mut delivered = Vec::new();
        let mut handle = start_signed_enrollment(setup.config(setup.leaf.pin), |code| {
            delivered.push(code.to_owned());
        })
        .await
        .unwrap();
        assert_eq!(delivered, [handle.enrollment_code().to_owned()]);
        assert_eq!(handle.public_origin(), SIGNED_ORIGIN);
        assert_eq!(handle.enroll_url(), format!("{SIGNED_ORIGIN}/enroll"));
        let addr = handle.local_addr();
        assert_eq!(addr.ip(), std::net::Ipv4Addr::LOCALHOST);
        assert_ne!(addr.port(), 0);
        assert!(!format!("{handle:?}").contains(handle.enrollment_code()));
        let client = EnrollmentClient::connect_signed(
            addr,
            SIGNED_ORIGIN,
            &setup.leaf.cert_pem,
            &delivered[0],
        )
        .await
        .unwrap();
        let registrar = SoftwareRegistrar::new([0x42; 32], vec![0x6c; 18]).with_rp_id(SIGNED_RP_ID);
        let (reply, _) = client.register_response(&registrar, "phone").await.unwrap();
        assert_eq!(reply.status, 200, "{reply:?}");
        let pending = handle
            .await_completion_until(std::time::Instant::now() + Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(pending.label(), "phone");
        let tasks = handle.listener_tasks();
        handle.shutdown().await.unwrap();
        assert!(tasks[0].is_finished(), "listener stopped after shutdown");
    }

    /// Waits for the listener task to finish, for at most five seconds.
    async fn released_within_bound(tasks: &[tokio::task::AbortHandle]) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if tasks.iter().all(tokio::task::AbortHandle::is_finished) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    /// A listener stops and frees its socket when its handle is dropped right
    /// after startup and when the task that owns the handle is aborted,
    /// without an explicit shutdown.
    async fn assert_drop_and_abort_release_the_socket<H: Send + 'static>(
        dropped: H,
        aborted: H,
        tasks: impl Fn(&H) -> [tokio::task::AbortHandle; 1],
    ) {
        let listener = tasks(&dropped);
        tokio::task::yield_now().await;
        assert!(
            !listener[0].is_finished(),
            "listener is running before drop"
        );
        drop(dropped);
        assert!(
            released_within_bound(&listener).await,
            "a dropped handle releases the socket within five seconds"
        );

        let listener = tasks(&aborted);
        let owner = tokio::spawn(async move {
            let _held = aborted;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        assert!(
            !listener[0].is_finished(),
            "listener is running before abort"
        );
        owner.abort();
        assert!(owner.await.unwrap_err().is_cancelled());
        assert!(
            released_within_bound(&listener).await,
            "an aborted owner task releases the socket within five seconds"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn signed_enrollment_handle_drop_and_abort_release_the_socket() {
        let setup = Setup::new();
        assert_drop_and_abort_release_the_socket(
            setup.start().await,
            setup.start().await,
            SignedEnrollmentHandle::listener_tasks,
        )
        .await;
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn remote_serve_handle_drop_and_abort_release_the_socket() {
        use stellar_agent_core::approval::{ApprovalContext, PendingApprovalStore};
        let setup = Setup::new();
        let fixture = &setup.fixture;
        let entry = fixture.payment(600_000);
        PendingApprovalStore::open(fixture.store_path())
            .unwrap()
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        let start = || async {
            crate::start_remote_presence(stellar_agent_approval_ui::presence::PresenceConfig {
                business_id: None,
                intent: None,
                entry: entry.clone(),
                context: ApprovalContext::from_profile(fixture.name(), fixture.profile()),
                authority: fixture.authority(),
                store_path: fixture.store_path(),
                page_identity: PageIdentity::neutral(),
            })
            .await
            .unwrap()
        };
        assert_drop_and_abort_release_the_socket(
            start().await,
            start().await,
            crate::RemoteServeHandle::listener_tasks,
        )
        .await;
    }

    /// The enrollment listener offers only HTTP/1.1 over ALPN: a client that
    /// offers `h2` and `http/1.1` gets `http/1.1` and the code form, and a
    /// client that offers only `h2` fails the handshake.
    #[tokio::test]
    #[serial_test::serial]
    async fn signed_enrollment_offers_only_http1_over_alpn() {
        use crate::test_helpers::{alpn_get, alpn_handshake};
        let setup = Setup::new();
        let handle = setup.start().await;
        let port = handle.local_addr().port();
        let reply = alpn_get(
            port,
            SIGNED_RP_ID,
            &setup.leaf.issuer_pem,
            &[b"h2", b"http/1.1"],
            SIGNED_ORIGIN.trim_start_matches("https://"),
            "/enroll",
        )
        .await
        .unwrap();
        assert_eq!(reply.protocol.as_deref(), Some(&b"http/1.1"[..]));
        assert!(
            reply.response.starts_with("HTTP/1.1 200")
                && reply.response.contains("id=\"code-input\""),
            "{}",
            reply.response
        );
        let h2_only = alpn_handshake(port, SIGNED_RP_ID, &setup.leaf.issuer_pem, &[b"h2"]).await;
        assert!(h2_only.is_err(), "an h2-only client negotiated {h2_only:?}");
        handle.shutdown().await.unwrap();
    }
}
