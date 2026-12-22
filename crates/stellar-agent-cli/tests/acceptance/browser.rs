//! Browser-origin acceptance orchestration, runner-local TLS materialization,
//! reusable enrollment/consent entries, isolated controls, and sanitized evidence.

use super::{
    consent::{
        self, ConsentSurface, ConsentTarget, QueuedRecovery, VerifiedConsent,
        credential_fingerprint,
    },
    payment_proof::{ExpectedPayment, ProvenPayment},
    platform::{self, Adapter, AttemptFailure, ChildContext, EntryFailure, Inputs, OwnedEntries},
    providers::{self, ClientFactory, Environment, Manifest, Refusal},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    io::Write as _,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    process::{Command, Stdio},
    time::Duration,
};
use stellar_agent_approval_remote::test_helpers::{
    PeerEndpoint, PeerTrust, peer_request, split_strict_ca_pem, validate_optional_ca,
    validate_pinned_pair,
};
use stellar_agent_core::{
    approval::{
        ClassicIntent, PendingApproval,
        presence::{MAINNET_APPROVAL_RP_ID, MainnetApprovalCredential},
        subject::SubjectKind,
    },
    mainnet::verified_policy::VerifiedPolicy,
    policy::v1::approval_origin::ApprovalOrigin,
    profile::{Profile, caip2::Caip2, loader},
};
use zeroize::{Zeroize as _, Zeroizing};

pub(crate) const WORKER: &str = "ACCEPTANCE_BROWSER_WORKER";
pub(crate) const TLS_DIR: &str = "ACCEPTANCE_BROWSER_TLS_DIR";
pub(crate) const ATTEMPT_ROOT: &str = "ACCEPTANCE_BROWSER_ATTEMPT_ROOT";
pub(crate) const CHROMIUM_TMP: &str = "ACCEPTANCE_BROWSER_CHROMIUM_TMP";
pub(crate) const READINESS_CHILD: &str = "ACCEPTANCE_BROWSER_READINESS_CHILD";
pub(crate) const READINESS_PROFILE: &str = "ACCEPTANCE_BROWSER_READINESS_PROFILE";
pub(crate) const LIVE_TEST_NAME: &str = "protected_testnet_browser_origin_delivers_consent";
pub(crate) const AUTHENTICATOR_MODE: &str = "virtual";
pub(crate) const ROUTE_MODE: &str = "runner-loopback-v1";
pub(crate) const ROUTE_EVIDENCE: &str = "runner-local-configured-origin";
pub(crate) const ENROLLMENT_SURFACE: &str = "library-enrollment";
pub(crate) const OFFLINE_EVIDENCE: &str = "browser-origin-offline";
pub(crate) const LIVE_COMPLETE_EVIDENCE: &str = "protected-testnet-browser-origin-delivered";
pub(crate) const READINESS_PREFIX: &str = "BROWSER_READINESS_OBSERVATION ";
pub(crate) const OBSERVATION_PREFIX: &str = "BROWSER_OBSERVATION ";
pub(crate) const ENROLL_SESSION_PROOF_KEY: &str =
    "stellar-agent-mainnet-approval-enroll-session-proof";
// Certificates and a private key fit comfortably below this worker file bound.
const MAX_BUNDLE_BYTES: usize = 262_144;
// Maximum byte length of a sanitized acceptance diagnostic code field.
pub(crate) const MAX_DIAGNOSTIC_CODE_BYTES: usize = 96;
/// Mask isolating Unix user/group/other permission bits (`rwxrwxrwx`),
/// excluding file type and special mode bits.
pub(crate) const PERMISSION_BITS_MASK: u32 = 0o777;
/// Mask isolating Unix permission bits including setuid, setgid, and sticky
/// bits, excluding file type bits.
pub(crate) const MODE_BITS_MASK: u32 = 0o7777;

pub(crate) fn refused(field: &'static str, category: &'static str) -> Refusal {
    Refusal::new("browser", field, category)
}

// One list keeps the site variants, fixed codes and exhaustive test inputs together.
macro_rules! browser_wait_steps {
    ($($variant:ident => $code:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug)]
        pub(crate) enum BrowserWaitStep {
            $($variant),+
        }

        impl BrowserWaitStep {
            pub(crate) const ALL: [Self; [$(stringify!($variant)),+].len()] =
                [$(Self::$variant),+];

            pub(crate) const fn code(self) -> &'static str {
                match self {
                    $(Self::$variant => $code),+
                }
            }
        }
    };
}

browser_wait_steps! {
    SignedEnrollmentReady => "wait_signed_enrollment_ready",
    EnrollmentFailureReady => "wait_enrollment_failure_ready",
    IsolatedEnrollmentReady => "wait_isolated_enrollment_ready",
    IsolatedSameOriginLogin => "wait_isolated_same_origin_login",
    IsolatedSameOriginReady => "wait_isolated_same_origin_ready",
    IsolatedForeignChallengeReady => "wait_isolated_foreign_challenge_ready",
    IsolatedForeignSubmissionReady => "wait_isolated_foreign_submission_ready",
    OneshotUvOffSignedLogin => "wait_oneshot_uv_off_signed_login",
    OneshotUvOffLocalRedirect => "wait_oneshot_uv_off_local_redirect",
    OneshotUvOffReady => "wait_oneshot_uv_off_ready",
    OneshotUvOnSignedLogin => "wait_oneshot_uv_on_signed_login",
    OneshotUvOnLocalRedirect => "wait_oneshot_uv_on_local_redirect",
    OneshotUvOnReady => "wait_oneshot_uv_on_ready",
    InboxSignedLogin => "wait_inbox_signed_login",
    InboxLocalRedirect => "wait_inbox_local_redirect",
    InboxReady => "wait_inbox_ready",
    InboxUvOnReady => "wait_inbox_uv_on_ready",
    QueuedRecoveryLogin => "wait_queued_recovery_login",
    QueuedRecoveryReady => "wait_queued_recovery_ready",
    AuthenticatedRejectLogin => "wait_authenticated_reject_login",
    AuthenticatedRejectReady => "wait_authenticated_reject_ready",
    OneshotCancelLogin => "wait_oneshot_cancel_login",
    OneshotCancelReady => "wait_oneshot_cancel_ready",
    StaleListenerLogin => "wait_stale_listener_login",
    StaleListenerReady => "wait_stale_listener_ready",
    AssertionReuseLogin => "wait_assertion_reuse_login",
    AssertionReuseFirstReady => "wait_assertion_reuse_first_ready",
    AssertionReuseSecondReady => "wait_assertion_reuse_second_ready",
}

/// Poll a browser value without exposing the expression or its result in a refusal.
pub(crate) async fn wait_for_browser_str<F, Fut>(
    mut evaluate: F,
    expected: &str,
    timeout: Duration,
    timeout_code: &'static str,
) -> Result<(), Refusal>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<serde_json::Value, Refusal>>,
{
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Ok(value) = evaluate().await
            && value.as_str() == Some(expected)
        {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(refused("browser", timeout_code));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn required(
    env: &impl Environment,
    slot: &str,
    field: &'static str,
) -> Result<Zeroizing<String>, Refusal> {
    let value = Zeroizing::new(
        env.get(slot)
            .map_err(|_| refused(field, "missing_or_non_unicode"))?,
    );
    if value.trim().is_empty() {
        return Err(refused(field, "empty"));
    }
    Ok(value)
}

/// The signed route of the generated pin; it validates before any TLS file exists.
#[derive(Clone)]
pub(crate) struct Route {
    pub(crate) origin: ApprovalOrigin,
    pub(crate) bind: SocketAddr,
    pub(crate) configuration: String,
    pub(crate) environment: String,
    authority: String,
    pin: [u8; 32],
}

impl Route {
    fn validate_tls(manifest: &Manifest) -> Result<(), Refusal> {
        let tls = &manifest.remote.tls;
        if tls.reference != super::ephemeral::TLS_MODE
            || !tls.no_secret
            || !tls.secret_refs.is_empty()
        {
            return Err(refused("tls_setup", "unsupported"));
        }
        Ok(())
    }

    pub(crate) fn validate(manifest: &Manifest, pin: [u8; 32]) -> Result<Self, Refusal> {
        let remote = &manifest.remote;
        if remote.reference != ROUTE_MODE {
            return Err(refused("route", "unsupported"));
        }
        let mut fields = toml_edit::Table::new();
        fields["approval_origin"] = toml_edit::value(&remote.origin);
        fields["approval_cert_spki_sha256"] = toml_edit::value(hex::encode(pin));
        let (origin, _) =
            stellar_agent_core::policy::v1::approval_origin::validate_bootstrap(&fields)
                .map_err(|_| refused("origin", "invalid"))?;
        let origin = origin.ok_or_else(|| refused("origin", "missing"))?;
        let url = url::Url::parse(&remote.origin).map_err(|_| refused("origin", "invalid"))?;
        let port = url
            .port()
            .filter(|port| *port >= 1024)
            .ok_or_else(|| refused("origin", "explicit_unprivileged_port_required"))?;
        if remote.rp != origin.rp_id() {
            return Err(refused("rp", "origin_mismatch"));
        }
        Self::validate_tls(manifest)?;
        Ok(Self {
            origin,
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            configuration: manifest.configuration.clone(),
            environment: manifest.environment.clone(),
            authority: url[url::Position::BeforeHost..url::Position::AfterPort].into(),
            pin,
        })
    }

    /// Binds the validated platform configuration and its generated SPKI pin to the
    /// provider manifest's remote origin and RP.
    pub(crate) fn validate_for_platform(inputs: &Inputs) -> Result<Self, Refusal> {
        if inputs.origin_mode() != "signed" {
            return Err(refused("origin_mode", "signed_required"));
        }
        let expected_origin = inputs
            .approval_origin()
            .ok_or_else(|| refused("origin", "platform_missing"))?;
        if expected_origin != inputs.providers.remote.origin {
            return Err(refused("origin", "platform_mismatch"));
        }
        if inputs.rp_id() != inputs.providers.remote.rp {
            return Err(refused("rp", "platform_mismatch"));
        }
        let pin = inputs
            .approval_pin()
            .ok_or_else(|| refused("pin", "missing"))?;
        Self::validate(&inputs.providers, pin)
    }

    pub(crate) fn pin(&self) -> [u8; 32] {
        self.pin
    }

    pub(crate) fn pin_hex(&self) -> String {
        hex::encode(self.pin)
    }

    pub(crate) fn authority(&self) -> &str {
        &self.authority
    }

    pub(crate) fn endpoint(&self) -> PeerEndpoint<'_> {
        self.endpoint_for_backend("127.0.0.1", self.bind.port())
    }

    /// Preserves signed SNI and HTTP authority independently of the dial target.
    pub(crate) fn endpoint_for_backend<'a>(
        &'a self,
        dial_host: &'a str,
        dial_port: u16,
    ) -> PeerEndpoint<'a> {
        PeerEndpoint {
            dial_host,
            dial_port,
            server_name: self.origin.rp_id(),
            authority: &self.authority,
        }
    }

    pub(crate) fn resolver_rule(&self) -> String {
        format!("MAP {} 127.0.0.1", self.origin.rp_id())
    }
}

pub(crate) struct Pair(stellar_agent_approval_remote::ProvisionedTls);
impl Pair {
    pub(crate) fn check(
        chain: &[u8],
        key: &[u8],
        ca: Option<&[u8]>,
        pin: &[u8; 32],
    ) -> Result<(), Refusal> {
        let pair = Self(stellar_agent_approval_remote::ProvisionedTls {
            cert_pem: chain.to_vec(),
            key_pem: key.to_vec(),
            fingerprint_sha256_hex: String::new(),
        });
        validate_pinned_pair(&pair.0, pin)
            .map_err(|_| refused("tls_bundle", "pair_or_pin_invalid"))?;
        if let Some(ca) = ca {
            validate_optional_ca(ca).map_err(|_| refused("tls_bundle", "ca_invalid"))?;
        }
        Ok(())
    }
}
impl Drop for Pair {
    fn drop(&mut self) {
        self.0.key_pem.zeroize();
        self.0.cert_pem.zeroize();
    }
}

/// This directory is owned only after exclusive creation succeeds.
/// Call close after all listeners and browser/consent children have joined.
pub(crate) struct TlsFiles {
    directory: PathBuf,
    has_ca: bool,
    owned: bool,
}

/// Opened worker TLS files plus optional zeroizing CA PEM bytes.
pub(crate) type WorkerTlsOpen = (TlsFiles, Option<Zeroizing<Vec<u8>>>);

impl TlsFiles {
    /// Writes the generated chain, key and CA into a fresh `0700` directory as
    /// `0600` files the parent owns.
    pub(crate) fn create(
        directory: &Path,
        generated: &super::ephemeral::GeneratedTls,
    ) -> Result<Self, Refusal> {
        let parent = directory
            .parent()
            .ok_or_else(|| refused("tls_directory", "invalid"))?;
        let metadata = std::fs::symlink_metadata(parent)
            .map_err(|_| refused("tls_directory", "parent_unavailable"))?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(refused("tls_directory", "parent_invalid"));
        }
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder
            .create(directory)
            .map_err(|_| refused("tls_directory", "fresh_required"))?;
        let owned = Self {
            directory: directory.to_owned(),
            has_ca: true,
            owned: true,
        };
        Self::write_new(
            &directory.join("chain.pem"),
            generated.leaf().chain_pem().as_bytes(),
        )?;
        Self::write_new(
            &directory.join("key.pem"),
            generated.leaf().key_pem.as_bytes(),
        )?;
        Self::write_new(
            &directory.join("ca.pem"),
            generated.leaf().issuer_pem.as_bytes(),
        )?;
        Ok(owned)
    }

    /// Opens parent-materialized PEM files inside an isolated worker that holds no
    /// stored-material slot, rechecking symlinks, permissions, pin, and CA.
    pub(crate) fn open_worker_files(
        directory: &Path,
        pin: &[u8; 32],
        env: &impl Environment,
    ) -> Result<WorkerTlsOpen, Refusal> {
        super::ephemeral::refuse_retired_slots(env)?;
        let dir_meta = std::fs::symlink_metadata(directory)
            .map_err(|_| refused("tls_directory", "unavailable"))?;
        if !dir_meta.is_dir() || dir_meta.file_type().is_symlink() {
            return Err(refused("tls_directory", "invalid"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if (dir_meta.mode() & 0o077) != 0 {
                return Err(refused("tls_directory", "permissions_invalid"));
            }
        }
        let read_regular = |name: &str| -> Result<Zeroizing<Vec<u8>>, Refusal> {
            let path = directory.join(name);
            let meta =
                std::fs::symlink_metadata(&path).map_err(|_| refused("tls_file", "unavailable"))?;
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err(refused("tls_file", "invalid"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if (meta.mode() & 0o077) != 0 {
                    return Err(refused("tls_file", "permissions_invalid"));
                }
            }
            let bytes = Zeroizing::new(
                std::fs::read(&path).map_err(|_| refused("tls_file", "read_failed"))?,
            );
            if bytes.len() > MAX_BUNDLE_BYTES {
                return Err(refused("tls_file", "too_large"));
            }
            Ok(bytes)
        };
        let chain = read_regular("chain.pem")?;
        let key = read_regular("key.pem")?;
        let ca_path = directory.join("ca.pem");
        let ca = if std::fs::symlink_metadata(&ca_path).is_ok() {
            let bytes = read_regular("ca.pem")?;
            Some(bytes)
        } else {
            None
        };
        Pair::check(&chain, &key, ca.as_deref().map(Vec::as_slice), pin)?;
        Ok((
            Self {
                directory: directory.to_owned(),
                has_ca: ca.is_some(),
                owned: false,
            },
            ca,
        ))
    }

    pub(crate) fn write_new(path: &Path, value: &[u8]) -> Result<(), Refusal> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .map_err(|_| refused("tls_file", "fresh_required"))?;
        file.write_all(value)
            .map_err(|_| refused("tls_file", "write_failed"))?;
        file.sync_all()
            .map_err(|_| refused("tls_file", "write_failed"))
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }

    pub(crate) fn chain_path(&self) -> PathBuf {
        self.directory.join("chain.pem")
    }

    pub(crate) fn key_path(&self) -> PathBuf {
        self.directory.join("key.pem")
    }

    pub(crate) fn ca_path(&self) -> Option<PathBuf> {
        self.has_ca.then(|| self.directory.join("ca.pem"))
    }

    pub(crate) fn configure(&self, profile: &mut Profile, route: &Route) -> Result<(), Refusal> {
        profile.remote_approval = Some(
            serde_json::from_value(serde_json::json!({
                "enabled": true,
                "bind": route.bind.to_string(),
                "rp_id": route.origin.rp_id(),
                "cert_path": self.chain_path(),
                "key_path": self.key_path(),
            }))
            .map_err(|_| refused("profile", "remote_configuration_invalid"))?,
        );
        Ok(())
    }

    pub(crate) fn close(mut self) -> Result<(), Refusal> {
        if !self.owned {
            return Ok(());
        }
        let result = std::fs::remove_dir_all(&self.directory)
            .map_err(|_| refused("tls_cleanup", "failed").teardown());
        // Finalization reports failure; Drop must not retry against a reused path.
        self.owned = false;
        result
    }

    /// Disarms drop-time deletion after any termination or cleanup failure.
    pub(crate) fn retain_on_failed_termination(mut self) {
        self.owned = false;
    }
}

/// An owned private (`0700`) directory allocated strictly under the attempt root.
/// Never created under the system temporary directory directly; deletion is disarmed
/// after any resource termination or cleanup failure so retained state survives Drop.
pub(crate) struct OwnedAttemptDir {
    path: PathBuf,
    delete_on_drop: bool,
    cleanup_failed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl OwnedAttemptDir {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn disarm(&mut self) {
        self.delete_on_drop = false;
    }

    pub(crate) fn remove_now(mut self) -> Result<(), Refusal> {
        self.delete_on_drop = false;
        if self
            .cleanup_failed
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(refused("cleanup", "termination_unconfirmed").teardown());
        }
        if self.path.exists() {
            std::fs::remove_dir_all(&self.path).map_err(|_| {
                self.cleanup_failed
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                refused("attempt_dir", "remove_failed").teardown()
            })?;
        }
        if self.path.exists() {
            self.cleanup_failed
                .store(true, std::sync::atomic::Ordering::SeqCst);
            return Err(refused("attempt_dir", "remains").teardown());
        }
        Ok(())
    }
}

impl Drop for OwnedAttemptDir {
    fn drop(&mut self) {
        if self.delete_on_drop
            && !self
                .cleanup_failed
                .load(std::sync::atomic::Ordering::SeqCst)
            && std::fs::remove_dir_all(&self.path).is_err()
        {
            self.cleanup_failed
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

fn create_private_dir_exact(path: &Path) -> Result<(), Refusal> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|_| refused("attempt_dir", "create_failed"))
}

/// Canonical layout of one attempt's owned root:
/// - `root`: owned attempt root (`0700`), parent of credential and session files
/// - `home`: marked `STELLAR_AGENT_HOME` wallet sandbox under `root`
/// - `runtime`: `0700` directory under `root` holding browser profiles, NSS homes,
///   clean-env launchers, generated test keys, control certs, and non-Chromium `TMPDIR`
/// - `chromium_tmp`: Unix browser socket directory (`0700`) directly under `/tmp`
#[derive(Clone, Debug)]
pub(crate) struct AttemptPaths {
    root: PathBuf,
    home: PathBuf,
    runtime: PathBuf,
    chromium_tmp: Option<PathBuf>,
    cleanup_failed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl AttemptPaths {
    pub(crate) fn from_attempt_root(root: &Path, home: &Path) -> Result<Self, Refusal> {
        if !root.is_absolute() || !home.is_absolute() {
            return Err(refused("attempt_root", "absolute_required"));
        }
        let canon_root = root
            .canonicalize()
            .map_err(|_| refused("attempt_root", "unavailable"))?;
        let canon_home = home
            .canonicalize()
            .map_err(|_| refused("home", "unavailable"))?;
        if !canon_home.starts_with(&canon_root) {
            return Err(refused("attempt_root", "home_outside_root"));
        }
        let runtime = canon_root.join("runtime");
        if let Ok(meta) = std::fs::symlink_metadata(&runtime) {
            if !meta.is_dir() || meta.file_type().is_symlink() {
                return Err(refused("attempt_root", "runtime_invalid"));
            }
        } else {
            create_private_dir_exact(&runtime)?;
        }
        let tmp = runtime.join("tmp");
        if let Ok(meta) = std::fs::symlink_metadata(&tmp) {
            if !meta.is_dir() || meta.file_type().is_symlink() {
                return Err(refused("attempt_root", "tmp_invalid"));
            }
        } else {
            create_private_dir_exact(&tmp)?;
        }
        Ok(Self {
            root: canon_root,
            home: canon_home,
            runtime,
            chromium_tmp: None,
            cleanup_failed: std::sync::Arc::default(),
        })
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn cleanup_failed(&self) -> bool {
        self.cleanup_failed
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn record_cleanup_failure(&self) {
        self.cleanup_failed
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn home(&self) -> &Path {
        &self.home
    }

    pub(crate) fn runtime(&self) -> &Path {
        &self.runtime
    }

    pub(crate) fn tmp_dir(&self) -> PathBuf {
        self.runtime.join("tmp")
    }

    /// Chromium alone uses a short parent-owned directory for its Unix sockets.
    pub(crate) fn chromium_tmp_dir(&self) -> PathBuf {
        self.chromium_tmp.clone().unwrap_or_else(|| self.tmp_dir())
    }

    #[cfg(unix)]
    pub(crate) fn chromium_tmp_from_env(env: &impl Environment) -> Result<PathBuf, Refusal> {
        let directory = PathBuf::from(required(env, CHROMIUM_TMP, "chromium_tmp")?.as_str());
        let uid = stellar_agent_core::approval::process_uid_for_attestation()
            .map_err(|_| refused("chromium_tmp", "owner_unavailable"))?;
        Self::validate_chromium_tmp(&directory, &uid)?;
        Ok(directory)
    }

    #[cfg(unix)]
    pub(crate) fn validate_chromium_tmp(directory: &Path, uid: &str) -> Result<(), Refusal> {
        use std::os::unix::fs::MetadataExt as _;
        let suffix = directory
            .to_str()
            .and_then(|path| path.strip_prefix("/tmp/sa-"))
            .unwrap_or_default();
        if suffix.len() != 12
            || !suffix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(refused("chromium_tmp", "invalid"));
        }
        let metadata = std::fs::symlink_metadata(directory)
            .map_err(|_| refused("chromium_tmp", "unavailable"))?;
        if metadata.is_symlink()
            || !metadata.is_dir()
            || metadata.mode() & 0o7777 != 0o700
            || metadata.uid().to_string() != uid
        {
            return Err(refused("chromium_tmp", "invalid"));
        }
        Ok(())
    }

    /// Creates a fresh private (`0700`) subdirectory inside `attempt_root/runtime`.
    pub(crate) fn create_private_dir(&self, prefix: &str) -> Result<OwnedAttemptDir, Refusal> {
        if !self.runtime.is_dir() {
            create_private_dir_exact(&self.runtime)?;
        }
        let name = format!("{prefix}{}", uuid::Uuid::new_v4().simple());
        let path = self.runtime.join(name);
        create_private_dir_exact(&path)?;
        let canonical = path
            .canonicalize()
            .map_err(|_| refused("attempt_dir", "unavailable"))?;
        if !canonical.starts_with(&self.root) {
            let cleanup = std::fs::remove_dir_all(&path).map_err(|_| {
                self.record_cleanup_failure();
                refused("attempt_dir", "remove_failed").teardown()
            });
            return platform::finish_cleanup(Err(refused("attempt_dir", "escaped_root")), cleanup);
        }
        Ok(OwnedAttemptDir {
            path: canonical,
            delete_on_drop: true,
            cleanup_failed: self.cleanup_failed.clone(),
        })
    }

    /// Removes `attempt_root/runtime` after confirmed termination and no earlier cleanup failure.
    pub(crate) fn cleanup_runtime(&self) -> Result<(), Refusal> {
        if self.cleanup_failed() {
            return Err(refused("cleanup", "termination_unconfirmed").teardown());
        }
        if self.runtime.exists() {
            std::fs::remove_dir_all(&self.runtime).map_err(|_| {
                self.record_cleanup_failure();
                refused("runtime_cleanup", "failed").teardown()
            })?;
        }
        if self.runtime.exists() {
            self.record_cleanup_failure();
            return Err(refused("runtime_cleanup", "remains").teardown());
        }
        Ok(())
    }
}

/// Parent-owned attempt root directory holding `home/`, `tls/`, `runtime/`, and session state.
pub(crate) struct OwnedAttemptRoot {
    paths: AttemptPaths,
    delete_on_drop: bool,
    #[cfg(unix)]
    chromium_tmp_identity: Option<std::fs::Metadata>,
}

impl OwnedAttemptRoot {
    pub(crate) fn temporary() -> Result<Self, Refusal> {
        let base = std::env::temp_dir()
            .canonicalize()
            .map_err(|_| refused("attempt_root", "temp_unavailable"))?;
        // The short prefix limits the length of the session's Unix socket paths.
        let id = uuid::Uuid::new_v4().simple().to_string();
        let root = base.join(format!("sa-att-{}", &id[..12]));
        create_private_dir_exact(&root)?;
        let home = root.join("home");
        if let Err(error) = create_private_dir_exact(&home) {
            return platform::finish_cleanup(
                Err(error),
                std::fs::remove_dir_all(&root)
                    .map_err(|_| refused("attempt_root", "remove_failed").teardown()),
            );
        }
        if stellar_agent_test_support::sandbox::mark_sandbox(&home).is_err() {
            return platform::finish_cleanup(
                Err(refused("home", "unavailable")),
                std::fs::remove_dir_all(&root)
                    .map_err(|_| refused("attempt_root", "remove_failed").teardown()),
            );
        }
        let paths = match AttemptPaths::from_attempt_root(&root, &home) {
            Ok(paths) => paths,
            Err(error) => {
                return platform::finish_cleanup(
                    Err(error),
                    std::fs::remove_dir_all(&root)
                        .map_err(|_| refused("attempt_root", "remove_failed").teardown()),
                );
            }
        };
        Ok(Self {
            paths,
            delete_on_drop: true,
            #[cfg(unix)]
            chromium_tmp_identity: None,
        })
    }

    /// Adds the short Chromium socket directory only for Unix browser attempts.
    pub(crate) fn browser() -> Result<Self, Refusal> {
        let owner = Self::temporary()?;
        #[cfg(unix)]
        let owner = owner.with_chromium_tmp(|directory| std::fs::symlink_metadata(directory))?;
        Ok(owner)
    }

    /// Captures the created directory's identity, preserving cleanup failure on capture errors.
    #[cfg(unix)]
    pub(crate) fn with_chromium_tmp(
        mut self,
        metadata: impl FnOnce(&Path) -> std::io::Result<std::fs::Metadata>,
    ) -> Result<Self, Refusal> {
        let id = uuid::Uuid::new_v4().simple().to_string();
        let directory = Path::new("/tmp").join(format!("sa-{}", &id[..12]));
        create_private_dir_exact(&directory)?;
        self.paths.chromium_tmp = Some(directory.clone());
        match metadata(&directory) {
            Ok(identity) => self.chromium_tmp_identity = Some(identity),
            Err(_) => {
                return platform::finish_cleanup(
                    Err(refused("chromium_tmp", "unavailable")),
                    self.remove_now(),
                );
            }
        }
        Ok(self)
    }

    pub(crate) fn paths(&self) -> &AttemptPaths {
        &self.paths
    }

    pub(crate) fn tls_dir(&self) -> PathBuf {
        self.paths.root.join("tls")
    }

    pub(crate) fn retain_on_failed_termination(&mut self) {
        self.delete_on_drop = false;
    }

    pub(crate) fn remove_now(mut self) -> Result<(), Refusal> {
        self.delete_on_drop = false;
        let result = self.cleanup();
        if result.is_err() {
            self.paths.record_cleanup_failure();
        }
        result
    }

    fn cleanup(&self) -> Result<(), Refusal> {
        if self.paths.cleanup_failed() {
            return Err(refused("cleanup", "termination_unconfirmed").teardown());
        }
        #[cfg(unix)]
        if let Some(directory) = &self.paths.chromium_tmp {
            use std::os::unix::fs::MetadataExt as _;
            let failure = || refused("cleanup", "chromium_tmp_remove_failed").teardown();
            match std::fs::symlink_metadata(directory) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(failure()),
                Ok(metadata) => {
                    let original = self.chromium_tmp_identity.as_ref().ok_or_else(failure)?;
                    if metadata.is_symlink()
                        || !metadata.is_dir()
                        || metadata.mode() & 0o7777 != 0o700
                        || metadata.uid() != original.uid()
                        || metadata.dev() != original.dev()
                        || metadata.ino() != original.ino()
                    {
                        return Err(failure());
                    }
                    std::fs::remove_dir_all(directory).map_err(|_| failure())?;
                }
            }
        }
        if self.paths.root.exists() {
            std::fs::remove_dir_all(&self.paths.root)
                .map_err(|_| refused("cleanup", "attempt_root_remove_failed").teardown())?;
        }
        if self.paths.root.exists() {
            return Err(refused("cleanup", "state_remains").teardown());
        }
        Ok(())
    }
}

impl Drop for OwnedAttemptRoot {
    fn drop(&mut self) {
        if self.delete_on_drop && !self.paths.cleanup_failed() && self.cleanup().is_err() {
            self.paths.record_cleanup_failure();
        }
    }
}

/// Failure during staged browser launch, preserving the primary launch failure while
/// reporting whether rollback teardown of already-created resources also failed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LaunchFailure {
    pub(crate) primary: Refusal,
    pub(crate) cleanup_failed: bool,
}

/// Owns the OS process independently of the CDP connection, including launch timeout.
pub(crate) struct ChromiumProcess {
    pub(crate) browser: chromiumoxide::Browser,
    child: Option<platform::ChildOwner>,
}

impl ChromiumProcess {
    pub(crate) fn terminate(&mut self) -> Result<(), Refusal> {
        let result = self.child.as_mut().map_or(Ok(()), |child| {
            let result = platform::stop_child(&mut child.0);
            child.1 = result.is_ok();
            result
        });
        if result.is_ok() {
            self.child = None;
        }
        result
    }

    pub(crate) async fn wait(&mut self, timeout: Duration) -> Result<(), Refusal> {
        let deadline = std::time::Instant::now() + timeout;
        while let Some(child) = self.child.as_mut() {
            match child.0.try_wait() {
                Ok(Some(_)) => {
                    child.1 = true;
                    self.child = None;
                }
                Ok(None) if std::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Ok(None) => {
                    return platform::finish_cleanup(
                        Err(refused("browser", "wait_timeout")),
                        self.terminate(),
                    );
                }
                Err(_) => {
                    return platform::finish_cleanup(
                        Err(refused("browser", "wait_failed").teardown()),
                        self.terminate(),
                    );
                }
            }
        }
        Ok(())
    }
}

impl Drop for ChromiumProcess {
    fn drop(&mut self) {
        // Explicit teardown reports failures. A stage panic is a primary failure: the attempt
        // owner removes owned state after a clean `stop_and_cleanup` and retains it only when
        // a termination or cleanup fails.
        let _ = self.terminate();
    }
}

/// The CDP handler config keeps certificate errors fatal on every target.
///
/// chromiumoxide's default config ignores HTTPS errors, so every connection uses this one.
pub(crate) fn chromium_handler_config() -> chromiumoxide::handler::HandlerConfig {
    chromiumoxide::handler::HandlerConfig {
        ignore_https_errors: false,
        ..chromiumoxide::handler::HandlerConfig::default()
    }
}

/// Stages the launcher inside the root and directs Chromium's sockets to its short directory.
pub(crate) async fn launch_chromium_in_attempt(
    executable: &Path,
    profile_dir: &Path,
    nss_home: &Path,
    tmp_dir: &Path,
    chromium_tmp_dir: &Path,
    resolver_rules: Option<&str>,
    timeout: Duration,
) -> Result<(ChromiumProcess, chromiumoxide::Handler), Refusal> {
    let launcher_path = tmp_dir.join(format!("chromium-launch-{}", uuid::Uuid::new_v4().simple()));
    let launcher = write_chromium_clean_env_launcher(
        &launcher_path,
        executable,
        nss_home,
        profile_dir,
        chromium_tmp_dir,
    )?;
    launch_chromium(
        &launcher,
        profile_dir,
        chromium_tmp_dir,
        resolver_rules,
        timeout,
    )
    .await
}

/// Owns Chromium before awaiting its bounded CDP handshake and reaps it on failure.
pub(crate) async fn launch_chromium(
    executable: &Path,
    profile_dir: &Path,
    tmp_dir: &Path,
    resolver_rules: Option<&str>,
    timeout: Duration,
) -> Result<(ChromiumProcess, chromiumoxide::Handler), Refusal> {
    let mut command = Command::new(executable);
    apply_minimal_runtime_env(&mut command, Some(tmp_dir));
    command
        .args([
            "--headless=new",
            "--no-sandbox",
            "--remote-debugging-port=0",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--no-first-run",
        ])
        .arg(format!("--user-data-dir={}", profile_dir.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(rules) = resolver_rules {
        command.arg(format!("--host-resolver-rules={rules}"));
    }
    let mut child = platform::ChildOwner(
        command
            .spawn()
            .map_err(|_| refused("browser", "launch_failed"))?,
        false,
    );
    let handshake = async {
        loop {
            if child
                .0
                .try_wait()
                .map_err(|_| refused("browser", "wait_failed").teardown())?
                .is_some()
            {
                return Err(refused("browser", "exited_before_ready"));
            }
            if let Ok(port_file) = std::fs::read_to_string(profile_dir.join("DevToolsActivePort")) {
                let mut lines = port_file.lines();
                if let (Some(port), Some(path)) = (lines.next(), lines.next()) {
                    let port: u16 = port
                        .parse()
                        .map_err(|_| refused("browser", "debug_port_invalid"))?;
                    if port == 0 || !path.starts_with("/devtools/browser/") {
                        return Err(refused("browser", "debug_port_invalid"));
                    }
                    return chromiumoxide::Browser::connect_with_config(
                        format!("ws://127.0.0.1:{port}{path}"),
                        chromium_handler_config(),
                    )
                    .await
                    .map_err(|_| refused("browser", "connect_failed"));
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let result = tokio::time::timeout(timeout, handshake)
        .await
        .map_err(|_| refused("browser", "step_timeout"))
        .and_then(|result| result);
    match result {
        Ok((browser, handler)) => Ok((
            ChromiumProcess {
                browser,
                child: Some(child),
            },
            handler,
        )),
        Err(primary) => {
            let cleanup = platform::stop_child(&mut child.0);
            child.1 = cleanup.is_ok();
            platform::finish_cleanup(Err(primary), cleanup)
        }
    }
}

impl LaunchFailure {
    pub(crate) fn into_refusal(mut self) -> Refusal {
        self.primary.cleanup_failed |= self.cleanup_failed;
        self.primary
    }
}

/// Fallible browser lifecycle backend implemented by live Chromium CDP and offline tests.
pub(crate) trait BrowserBackend {
    type Process;
    type Handler;
    type Page;
    type AuthId: Clone;

    fn prepare_nss(
        &self,
        nss_home: &Path,
        tmp_dir: &Path,
        optional_ca_pem: Option<&Path>,
    ) -> Result<(), Refusal>;

    #[allow(
        clippy::type_complexity,
        reason = "boxed async trait method returning process and handler"
    )]
    fn launch_process<'a>(
        &'a self,
        profile_dir: &'a Path,
        nss_home: &'a Path,
        tmp_dir: &'a Path,
        chromium_tmp_dir: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<(Self::Process, Self::Handler), Refusal>> + 'a>>;

    fn open_page<'a>(
        &'a self,
        process: &'a Self::Process,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Page, Refusal>> + 'a>>;

    fn install_scripts<'a>(
        &'a self,
        page: &'a Self::Page,
    ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>>;

    fn add_authenticator<'a>(
        &'a self,
        page: &'a Self::Page,
    ) -> Pin<Box<dyn Future<Output = Result<Self::AuthId, Refusal>> + 'a>>;

    fn close_process<'a>(
        &'a self,
        process: &'a mut Self::Process,
    ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>>;

    fn kill_process<'a>(
        &'a self,
        process: &'a mut Self::Process,
    ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>>;

    fn wait_process<'a>(
        &'a self,
        process: &'a mut Self::Process,
    ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>>;

    fn join_handler<'a>(
        &'a self,
        handler: Self::Handler,
    ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>>;

    /// Best-effort synchronous drop termination returning true only when termination is confirmed.
    fn drop_terminate(
        &self,
        process: Option<Self::Process>,
        handler: Option<Self::Handler>,
    ) -> bool;
}

/// Owns every browser resource immediately as each fallible launch step returns,
/// propagates close/kill/wait/join failures, and deletes owned dirs only after termination.
pub(crate) struct ManagedBrowser<B: BrowserBackend> {
    paths: AttemptPaths,
    backend: B,
    process: Option<B::Process>,
    handler: Option<B::Handler>,
    page: Option<B::Page>,
    authenticator: Option<B::AuthId>,
    profile_dir: Option<OwnedAttemptDir>,
    nss_home: Option<OwnedAttemptDir>,
}

/// Discard negative-control browser state before enrolling the positive credential.
pub(crate) async fn reset_browser_for_enrollment<B: BrowserBackend>(
    browser: &mut Option<ManagedBrowser<B>>,
) -> Result<(), Refusal> {
    if let Some(previous) = browser.take() {
        previous.close_and_join().await?;
    }
    Ok(())
}

impl<B: BrowserBackend> ManagedBrowser<B> {
    pub(crate) async fn launch(
        backend: B,
        attempt_paths: &AttemptPaths,
        optional_ca_pem: Option<&Path>,
    ) -> Result<Self, LaunchFailure> {
        let profile_dir = attempt_paths
            .create_private_dir("browser-profile-")
            .map_err(|primary| LaunchFailure {
                primary,
                cleanup_failed: false,
            })?;
        let nss_home = match attempt_paths.create_private_dir("browser-nss-") {
            Ok(dir) => dir,
            Err(primary) => {
                let cleanup_failed = profile_dir.remove_now().is_err();
                return Err(LaunchFailure {
                    primary,
                    cleanup_failed,
                });
            }
        };
        let profile_path = profile_dir.path().to_path_buf();
        let nss_path = nss_home.path().to_path_buf();
        let mut managed = Self {
            paths: attempt_paths.clone(),
            backend,
            process: None,
            handler: None,
            page: None,
            authenticator: None,
            profile_dir: Some(profile_dir),
            nss_home: Some(nss_home),
        };
        let tmp_dir = attempt_paths.tmp_dir();
        if let Err(primary) = managed
            .backend
            .prepare_nss(&nss_path, &tmp_dir, optional_ca_pem)
        {
            let cleanup_failed = managed.close_and_join().await.is_err();
            return Err(LaunchFailure {
                primary,
                cleanup_failed,
            });
        }
        let launched = managed
            .backend
            .launch_process(
                &profile_path,
                &nss_path,
                &tmp_dir,
                &managed.paths.chromium_tmp_dir(),
            )
            .await;
        let (process, handler) = match launched {
            Ok(pair) => pair,
            Err(primary) => {
                if primary.cleanup_failed {
                    managed.paths.record_cleanup_failure();
                }
                let cleanup_failed = managed.close_and_join().await.is_err();
                return Err(LaunchFailure {
                    primary,
                    cleanup_failed,
                });
            }
        };
        // Immediately join ownership before any further fallible step runs.
        managed.process = Some(process);
        managed.handler = Some(handler);

        let page_result = match managed.process.as_ref() {
            Some(process) => managed.backend.open_page(process).await,
            None => Err(refused("browser", "process_missing")),
        };
        let page = match page_result {
            Ok(page) => page,
            Err(primary) => {
                let cleanup_failed = managed.close_and_join().await.is_err();
                return Err(LaunchFailure {
                    primary,
                    cleanup_failed,
                });
            }
        };
        managed.page = Some(page);

        let scripts_result = match managed.page.as_ref() {
            Some(page) => managed.backend.install_scripts(page).await,
            None => Err(refused("browser", "page_closed")),
        };
        if let Err(primary) = scripts_result {
            let cleanup_failed = managed.close_and_join().await.is_err();
            return Err(LaunchFailure {
                primary,
                cleanup_failed,
            });
        }
        let auth_result = match managed.page.as_ref() {
            Some(page) => managed.backend.add_authenticator(page).await,
            None => Err(refused("browser", "page_closed")),
        };
        let auth = match auth_result {
            Ok(auth) => auth,
            Err(primary) => {
                let cleanup_failed = managed.close_and_join().await.is_err();
                return Err(LaunchFailure {
                    primary,
                    cleanup_failed,
                });
            }
        };
        managed.authenticator = Some(auth);
        Ok(managed)
    }

    pub(crate) fn page(&self) -> Result<&B::Page, Refusal> {
        self.page
            .as_ref()
            .ok_or_else(|| refused("browser", "page_closed"))
    }

    pub(crate) fn authenticator(&self) -> Result<&B::AuthId, Refusal> {
        self.authenticator
            .as_ref()
            .ok_or_else(|| refused("browser", "authenticator_missing"))
    }

    pub(crate) fn profile_dir_path(&self) -> Option<&Path> {
        self.profile_dir.as_ref().map(OwnedAttemptDir::path)
    }

    pub(crate) fn nss_home_path(&self) -> Option<&Path> {
        self.nss_home.as_ref().map(OwnedAttemptDir::path)
    }

    pub(crate) async fn close_and_join(mut self) -> Result<(), Refusal> {
        let _ = self.page.take();
        let mut first_error: Option<Refusal> = None;
        let mut process_terminated = true;
        if let Some(mut process) = self.process.take() {
            let close_res = self.backend.close_process(&mut process).await;
            let mut kill_ok = true;
            if let Err(err) = close_res {
                first_error = Some(err);
                if let Err(kill_err) = self.backend.kill_process(&mut process).await {
                    kill_ok = false;
                    first_error = first_error.or(Some(kill_err));
                }
            }
            let wait_ok = match self.backend.wait_process(&mut process).await {
                Ok(()) => true,
                Err(wait_err) => {
                    first_error = first_error.or(Some(wait_err));
                    false
                }
            };
            process_terminated = kill_ok && wait_ok;
        }
        let mut handler_terminated = true;
        if let Some(handler) = self.handler.take() {
            let join_res = self.backend.join_handler(handler).await;
            if let Err(join_err) = join_res {
                handler_terminated = false;
                first_error = first_error.or(Some(join_err));
            }
        }
        if process_terminated && handler_terminated && first_error.is_none() {
            if let Some(dir) = self.profile_dir.take()
                && let Err(err) = dir.remove_now()
            {
                first_error = first_error.or(Some(err));
            }
            if let Some(dir) = self.nss_home.take()
                && let Err(err) = dir.remove_now()
            {
                first_error = first_error.or(Some(err));
            }
        } else {
            self.paths.record_cleanup_failure();
            if let Some(dir) = self.profile_dir.as_mut() {
                dir.disarm();
            }
            if let Some(dir) = self.nss_home.as_mut() {
                dir.disarm();
            }
        }
        match first_error {
            Some(error) => Err(error.teardown()),
            None => Ok(()),
        }
    }
}

impl<B: BrowserBackend> Drop for ManagedBrowser<B> {
    fn drop(&mut self) {
        let _ = self.page.take();
        let process = self.process.take();
        let handler = self.handler.take();
        if process.is_some() || handler.is_some() {
            let terminated = self.backend.drop_terminate(process, handler);
            if !terminated {
                self.paths.record_cleanup_failure();
                if let Some(dir) = self.profile_dir.as_mut() {
                    dir.disarm();
                }
                if let Some(dir) = self.nss_home.as_mut() {
                    dir.disarm();
                }
            }
        }
    }
}

impl Drop for TlsFiles {
    fn drop(&mut self) {
        if self.owned {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }
}

const MINIMAL_RUNTIME_ENV: &[&str] = &["PATH", "LANG", "LC_ALL", "LC_CTYPE", "LD_LIBRARY_PATH"];
const CHROMIUM_OPTIONAL_HOST_ENV: &[&str] = &[
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LD_LIBRARY_PATH",
    "FONTCONFIG_FILE",
    "FONTCONFIG_PATH",
    "SSL_CERT_FILE",
];
const CLI_OPTIONAL_HOST_ENV: &[&str] = &[
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LD_LIBRARY_PATH",
    "SSL_CERT_FILE",
    "GNOME_KEYRING_CONTROL",
    "XDG_RUNTIME_DIR",
    "XDG_DATA_HOME",
];
const SESSION_OPTIONAL_HOST_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LD_LIBRARY_PATH",
    "TMPDIR",
    "SSL_CERT_FILE",
    "CHROMIUM",
    "CHROME",
    "FONTCONFIG_FILE",
    "FONTCONFIG_PATH",
];

/// Starts a spawned command from a cleared environment plus the minimal runtime allowlist.
pub(crate) fn apply_minimal_runtime_env(command: &mut Command, tmp_dir: Option<&Path>) {
    command.env_clear();
    for name in MINIMAL_RUNTIME_ENV {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    if let Some(dir) = tmp_dir {
        command.env("TMPDIR", dir);
    }
}

/// Builds a clean-environment Chromium `--version` probe command.
pub(crate) fn chromium_version_command(executable: &Path, tmp_dir: Option<&Path>) -> Command {
    let mut command = Command::new(executable);
    apply_minimal_runtime_env(&mut command, tmp_dir);
    command.arg("--version");
    command
}

/// Builds a clean-environment `kill` command inheriting only `PATH`.
pub(crate) fn kill_command(signal: &str, pid: u32) -> Command {
    let mut command = Command::new("kill");
    command.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    command
        .args([signal, &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

/// Constructs an isolated CLI child with only its role's environment and private session address.
pub(crate) fn native_cli_command(
    binary: &Path,
    home: &Path,
    argument: &str,
) -> Result<Command, Refusal> {
    let mut command = stellar_agent_test_support::cli_child::cli_command(binary, home)
        .map_err(|_| platform::refused("child", "isolation_failed"))?;
    command.arg(argument);
    apply_cli_child_allowlist_from_process(&mut command, home, None);
    Ok(command)
}

/// Applies the current private session address to a cleared CLI child environment.
pub(crate) fn apply_cli_child_allowlist_from_process(
    command: &mut Command,
    home: &Path,
    tmp_dir: Option<&Path>,
) {
    let session = std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap_or_default();
    let context = ChildContext {
        binary: Path::new(""),
        home,
        session: &session,
    };
    apply_cli_child_allowlist(command, &context, tmp_dir);
    if session.is_empty() {
        command.env_remove("DBUS_SESSION_BUS_ADDRESS");
    }
}

/// Resets a validated CLI child command to a cleared environment plus the CLI child allowlist.
pub(crate) fn apply_cli_child_allowlist(
    command: &mut Command,
    context: &ChildContext<'_>,
    tmp_dir: Option<&Path>,
) {
    command.env_clear();
    for name in CLI_OPTIONAL_HOST_ENV {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command.env("TMPDIR", tmp_dir.unwrap_or(context.home));
    command
        .env("STELLAR_AGENT_HOME", context.home)
        .env("DBUS_SESSION_BUS_ADDRESS", context.session)
        .env("STELLAR_AGENT_TEST_KEYRING", "platform")
        .env(
            "STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING",
            "real-platform-keyring",
        )
        .env("RUST_LOG", "off")
        .env("RUST_BACKTRACE", "0");
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Writes an attempt-owned `0700` exec launcher that invokes Chromium via `env -i`
/// with a cleared environment plus only the Chromium allowlist and attempt-owned dirs.
pub(crate) fn write_chromium_clean_env_launcher(
    launcher_path: &Path,
    chromium: &Path,
    nss_home: &Path,
    profile_dir: &Path,
    tmp_dir: &Path,
) -> Result<PathBuf, Refusal> {
    if !chromium.is_absolute() || !chromium.is_file() {
        return Err(refused("browser", "chromium_path_invalid"));
    }
    let env_bin = SystemHost::search_path(&["env"])
        .filter(|path| path.is_absolute() && path.is_file())
        .or_else(|| {
            let fallback = PathBuf::from("/usr/bin/env");
            fallback.is_file().then_some(fallback)
        })
        .ok_or_else(|| refused("browser", "env_binary_missing"))?;
    let xdg_config = profile_dir.join("xdg-config");
    let xdg_cache = profile_dir.join("xdg-cache");
    let xdg_runtime = profile_dir.join("xdg-runtime");
    for dir in [&xdg_config, &xdg_cache, &xdg_runtime] {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder
            .create(dir)
            .map_err(|_| refused("browser", "xdg_dir_failed"))?;
    }
    let mut pairs: Vec<(String, String)> = Vec::new();
    for name in CHROMIUM_OPTIONAL_HOST_ENV {
        if let Ok(value) = std::env::var(name) {
            pairs.push(((*name).to_owned(), value));
        }
    }
    pairs.push(("HOME".to_owned(), nss_home.to_string_lossy().into_owned()));
    pairs.push(("TMPDIR".to_owned(), tmp_dir.to_string_lossy().into_owned()));
    pairs.push((
        "XDG_CONFIG_HOME".to_owned(),
        xdg_config.to_string_lossy().into_owned(),
    ));
    pairs.push((
        "XDG_CACHE_HOME".to_owned(),
        xdg_cache.to_string_lossy().into_owned(),
    ));
    pairs.push((
        "XDG_RUNTIME_DIR".to_owned(),
        xdg_runtime.to_string_lossy().into_owned(),
    ));
    let mut script = String::from("#!/bin/sh\nexec ");
    script.push_str(&shell_single_quote(&env_bin.to_string_lossy()));
    script.push_str(" -i");
    for (key, value) in pairs {
        script.push(' ');
        script.push_str(&shell_single_quote(&format!("{key}={value}")));
    }
    script.push(' ');
    script.push_str(&shell_single_quote(&chromium.to_string_lossy()));
    script.push_str(" \"$@\"\n");

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o700);
    }
    let mut file = options
        .open(launcher_path)
        .map_err(|_| refused("browser", "launcher_create_failed"))?;
    file.write_all(script.as_bytes())
        .map_err(|_| refused("browser", "launcher_write_failed"))?;
    file.sync_all()
        .map_err(|_| refused("browser", "launcher_write_failed"))?;
    Ok(launcher_path.to_path_buf())
}

/// Builds a clean-environment parent-to-session launcher command that starts from
/// `env_clear()` plus the explicit browser-session allowlist. The generated pin is
/// the only generated value it carries; the TLS files stay in `tls_dir`.
pub(crate) fn browser_session_command(
    script: &Path,
    executable: &Path,
    home: &Path,
    tls_dir: &Path,
    attempt_paths: &AttemptPaths,
    pin: &[u8; 32],
    env: &impl Environment,
) -> Command {
    let mut command = Command::new("bash");
    command.arg(script).arg("--browser-session").arg(executable);
    command.env_clear();
    for name in SESSION_OPTIONAL_HOST_ENV {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    for slot in [
        "EXPECTED_REVISION",
        "MAINNET_WRITE",
        "SHARE",
        "FILTER",
        "TESTNET_ATTEMPT_DIR",
        "STELLAR_AGENT_ACCEPTANCE_BUNDLE",
        "STELLAR_AGENT_ACCEPTANCE_CLI",
        providers::ENVIRONMENT,
        providers::MANIFEST,
        platform::PLATFORM,
        providers::SLOTS[0].0,
        providers::SLOTS[0].1,
        providers::SLOTS[1].0,
        providers::SLOTS[1].1,
        providers::SLOTS[2].0,
        providers::SLOTS[2].1,
    ] {
        if let Ok(value) = env.get(slot) {
            command.env(slot, value);
        }
    }
    command
        .env("STELLAR_AGENT_HOME", home)
        .env("STELLAR_AGENT_TEST_KEYRING", "platform")
        .env(
            "STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING",
            "real-platform-keyring",
        )
        .env(WORKER, "fresh-owned-home")
        .env(TLS_DIR, tls_dir)
        .env(super::ephemeral::PIN_SLOT, hex::encode(pin))
        .env(ATTEMPT_ROOT, attempt_paths.root())
        .env(CHROMIUM_TMP, attempt_paths.chromium_tmp_dir())
        .env("RUST_LOG", "off")
        .env("RUST_BACKTRACE", "0");
    command
}

/// Builds a clean-environment `certutil` command bound to an attempt-owned temp dir.
pub(crate) fn certutil_command(certutil: &Path, tmp_dir: &Path) -> Command {
    let mut command = Command::new(certutil);
    apply_minimal_runtime_env(&mut command, Some(tmp_dir));
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

/// Initializes an isolated NSS home directory and imports every certificate from an
/// optional combined CA PEM bundle into both NSS databases.
pub(crate) fn initialize_nss_home(
    certutil: &Path,
    nss_home: &Path,
    tmp_dir: &Path,
    optional_ca_pem: Option<&Path>,
) -> Result<(), Refusal> {
    let split_certs = match optional_ca_pem {
        Some(ca_pem) => {
            let bytes = std::fs::read(ca_pem).map_err(|_| refused("nss", "ca_read_failed"))?;
            split_strict_ca_pem(&bytes).map_err(|_| refused("nss", "ca_invalid"))?
        }
        None => Vec::new(),
    };
    let mut cert_files = Vec::with_capacity(split_certs.len());
    for (index, cert_pem) in split_certs.iter().enumerate() {
        let path = tmp_dir.join(format!(
            "nss-ca-{index}-{}.pem",
            uuid::Uuid::new_v4().simple()
        ));
        TlsFiles::write_new(&path, cert_pem.as_bytes())
            .map_err(|_| refused("nss", "ca_write_failed"))?;
        cert_files.push(path);
    }
    let result = (|| -> Result<(), Refusal> {
        for rel in [".pki/nssdb", ".local/share/pki/nssdb"] {
            let db = nss_home.join(rel);
            std::fs::create_dir_all(&db).map_err(|_| refused("nss", "mkdir_failed"))?;
            let sql_target = format!("sql:{}", db.display());
            let mut init = certutil_command(certutil, tmp_dir);
            init.args(["-N", "-d", &sql_target, "--empty-password"]);
            let status = init
                .status()
                .map_err(|_| refused("nss", "certutil_exec_failed"))?;
            if !status.success() {
                return Err(refused("nss", "db_init_failed"));
            }
            for (index, cert_path) in cert_files.iter().enumerate() {
                let nickname = format!("acceptance-ca-{index}");
                let mut add = certutil_command(certutil, tmp_dir);
                add.args(["-A", "-d", &sql_target, "-n", &nickname, "-t", "C,,", "-i"])
                    .arg(cert_path);
                let status = add
                    .status()
                    .map_err(|_| refused("nss", "certutil_exec_failed"))?;
                if !status.success() {
                    return Err(refused("nss", "ca_import_failed"));
                }
            }
            if !db.join("cert9.db").is_file() {
                return Err(refused("nss", "db_missing"));
            }
        }
        Ok(())
    })();
    for cert_path in cert_files {
        let _ = std::fs::remove_file(cert_path);
    }
    result
}

/// Host prerequisites checked before browser or listener effects.
pub(crate) trait HostPrerequisites {
    fn os(&self) -> &str;
    fn find_certutil(&self) -> Option<PathBuf>;
    fn discover_chromium(&self, env: &impl Environment) -> Result<(PathBuf, String), Refusal>;
    fn load_trust(
        &self,
        env: &impl Environment,
        optional_ca: Option<&[u8]>,
    ) -> Result<PeerTrust, Refusal>;
}

/// Validated nonsecret host facts carried into attempt evidence.
pub(crate) struct HostFacts {
    pub(crate) certutil_path: PathBuf,
    pub(crate) chromium_path: PathBuf,
    pub(crate) chromium_version: String,
    pub(crate) trust: PeerTrust,
}

/// Validates Linux NSS tooling, Chromium discovery, and system CA trust before effects.
pub(crate) fn validate_host_prerequisites(
    host: &impl HostPrerequisites,
    env: &impl Environment,
    optional_ca: Option<&[u8]>,
) -> Result<HostFacts, Refusal> {
    if host.os() != "linux" {
        return Err(refused("host", "linux_nss_required"));
    }
    let certutil_path = host
        .find_certutil()
        .ok_or_else(|| refused("host", "certutil_missing"))?;
    let (chromium_path, chromium_version) = host.discover_chromium(env)?;
    if chromium_version.trim().is_empty() {
        return Err(refused("host", "chromium_version_missing"));
    }
    let trust = host.load_trust(env, optional_ca)?;
    Ok(HostFacts {
        certutil_path,
        chromium_path,
        chromium_version,
        trust,
    })
}

/// Real Linux host prerequisite discovery following CHROMIUM -> CHROME -> PATH order.
pub(crate) struct SystemHost;

impl SystemHost {
    fn search_path(names: &[&str]) -> Option<PathBuf> {
        let path_var = std::env::var_os("PATH")?;
        for directory in std::env::split_paths(&path_var) {
            for name in names {
                let candidate = directory.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        None
    }

    fn probe_version(executable: &Path) -> Result<String, Refusal> {
        let mut command = chromium_version_command(executable, None);
        let output = command
            .output()
            .map_err(|_| refused("host", "chromium_unusable"))?;
        if !output.status.success() {
            return Err(refused("host", "chromium_unusable"));
        }
        let version = String::from_utf8_lossy(&output.stdout)
            .lines()
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned();
        if version.is_empty() || version.len() > 160 {
            return Err(refused("host", "chromium_version_invalid"));
        }
        Ok(version)
    }
}

impl HostPrerequisites for SystemHost {
    fn os(&self) -> &str {
        std::env::consts::OS
    }

    fn find_certutil(&self) -> Option<PathBuf> {
        Self::search_path(&["certutil"])
    }

    fn discover_chromium(&self, env: &impl Environment) -> Result<(PathBuf, String), Refusal> {
        let explicit = env
            .get("CHROMIUM")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| env.get("CHROME").ok().filter(|v| !v.trim().is_empty()))
            .map(PathBuf::from);
        let executable = match explicit {
            Some(path) if path.is_file() => path,
            Some(_) => return Err(refused("host", "chromium_missing")),
            None => Self::search_path(&[
                "chromium",
                "chromium-browser",
                "google-chrome",
                "google-chrome-stable",
            ])
            .ok_or_else(|| refused("host", "chromium_missing"))?,
        };
        let version = Self::probe_version(&executable)?;
        Ok((executable, version))
    }

    fn load_trust(
        &self,
        env: &impl Environment,
        optional_ca: Option<&[u8]>,
    ) -> Result<PeerTrust, Refusal> {
        let override_path = if env.present("SSL_CERT_FILE") {
            let value = env
                .get("SSL_CERT_FILE")
                .map_err(|_| refused("host", "system_ca_override_invalid"))?;
            Some(std::ffi::OsString::from(value))
        } else {
            None
        };
        PeerTrust::load(override_path, |path| std::fs::read(path), optional_ca)
            .map_err(|_| refused("host", "system_ca_unusable"))
    }
}

/// Sanitized readiness facts returned by the short-lived readiness child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadinessObservation {
    pub(crate) readiness: String,
    pub(crate) audit_anchored_count: u64,
    pub(crate) audit_path_digest: String,
    pub(crate) audit_verified_at_ms: u64,
    pub(crate) ledger_close_time: u64,
    pub(crate) observed_at_ms: u64,
}

/// Builds the self-reexecuting command that runs only the readiness branch of the
/// single live test target from a cleared environment plus an explicit non-secret allowlist.
pub(crate) fn readiness_child_command(
    executable: &Path,
    context: &ChildContext<'_>,
    profile_name: &str,
    env: &(impl Environment + ?Sized),
) -> Result<Command, Refusal> {
    if !executable.is_absolute() || !executable.is_file() {
        return Err(refused("readiness_child", "executable_missing"));
    }
    let mut command = Command::new(executable);
    command.args([LIVE_TEST_NAME, "--exact", "--test-threads=1", "--nocapture"]);
    apply_cli_child_allowlist(&mut command, context, None);
    command
        .env(READINESS_CHILD, "1")
        .env(READINESS_PROFILE, profile_name);
    for slot in [
        "EXPECTED_REVISION",
        "SHARE",
        "FILTER",
        "STELLAR_AGENT_ACCEPTANCE_BUNDLE",
        "STELLAR_AGENT_ACCEPTANCE_CLI",
        providers::ENVIRONMENT,
        providers::MANIFEST,
        platform::PLATFORM,
    ] {
        if let Ok(value) = env.get(slot) {
            command.env(slot, value);
        }
    }
    Ok(command)
}

pub(crate) fn parse_readiness_observation(output: &[u8]) -> Result<ReadinessObservation, Refusal> {
    let mut matches = String::from_utf8_lossy(output)
        .lines()
        .filter_map(|line| {
            line.strip_prefix(READINESS_PREFIX)
                .and_then(|json| serde_json::from_str::<ReadinessObservation>(json).ok())
        })
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(refused("readiness_child", "observation_missing"));
    }
    let observation = matches
        .pop()
        .ok_or_else(|| refused("readiness_child", "observation_missing"))?;
    if observation.readiness != "passed"
        || observation.audit_path_digest.len() != 64
        || !observation
            .audit_path_digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
        || observation.ledger_close_time == 0
    {
        return Err(refused("readiness_child", "observation_invalid"));
    }
    Ok(observation)
}

/// Single-use linear permit proving a readiness check succeeded immediately before
/// one consent child starts. Non-`Clone` and non-`Copy` so every consent child
/// (including fresh and restarted ones) must acquire its own fresh readiness check.
pub(crate) struct ReadinessPermit(());

impl ReadinessPermit {
    /// Consumes this single-use permit as the consent child starts.
    pub(crate) fn consume(self) {}
}

/// Runs the readiness check and issues one single-use [`ReadinessPermit`] for the
/// next consent child.
pub(crate) async fn acquire_readiness_permit(
    readiness: &dyn ReadinessRunner,
    context: &ChildContext<'_>,
    profile_name: &str,
    env: &dyn Environment,
) -> Result<(ReadinessObservation, ReadinessPermit), Refusal> {
    let observation = readiness
        .check_readiness(context, profile_name, env)
        .await?;
    Ok((observation, ReadinessPermit(())))
}

/// Boundary for running audit and operational readiness in a short-lived child process
/// that exits before any consent child acquires the audit writer lock.
pub(crate) trait ReadinessRunner {
    fn check_readiness<'a>(
        &'a self,
        context: &'a ChildContext<'a>,
        profile_name: &'a str,
        env: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<ReadinessObservation, Refusal>> + 'a>>;
}

/// Real child readiness runner re-executing the verified test binary.
pub(crate) struct ChildReadinessRunner {
    pub(crate) executable: PathBuf,
    pub(crate) timeout: Duration,
}

impl ReadinessRunner for ChildReadinessRunner {
    fn check_readiness<'a>(
        &'a self,
        context: &'a ChildContext<'a>,
        profile_name: &'a str,
        env: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<ReadinessObservation, Refusal>> + 'a>> {
        Box::pin(async move {
            let mut command =
                readiness_child_command(&self.executable, context, profile_name, env)?;
            let output = platform::execute_owned(
                &mut command,
                "readiness_child",
                || false,
                self.timeout,
                None,
            )?;
            parse_readiness_observation(&output)
        })
    }
}

/// Dispatched inside the single live test target when the internal readiness-child
/// marker is set. Retains artifact, feature, native, and owned-home checks without
/// spawning children or running browser or consent stages.
pub(crate) async fn run_readiness_child_branch(
    env: &impl Environment,
    adapter: &impl Adapter,
    cargo_binary: &Path,
    live_feature: bool,
) -> Result<serde_json::Value, EntryFailure> {
    if env.get(READINESS_CHILD).as_deref() != Ok("1") {
        return Err(refused("readiness_child", "marker_invalid").into());
    }
    if super::ephemeral::RETIRED_SLOTS
        .iter()
        .any(|slot| env.present(slot))
        || providers::SLOTS.iter().any(|(_, slot)| env.present(slot))
    {
        return Err(refused("readiness_child", "secret_slots_present").into());
    }
    if env.present(super::ephemeral::PIN_SLOT) {
        return Err(refused("readiness_child", "pin_slot_present").into());
    }
    let _binary = platform::selected_binary_for(env, cargo_binary, platform::BROWSER_HARNESS)?;
    platform::validate_selection(env, live_feature)?;
    let profile_name = required(env, READINESS_PROFILE, "readiness_profile")?;
    let home = std::env::var_os("STELLAR_AGENT_HOME")
        .map(PathBuf::from)
        .ok_or_else(|| refused("home", "missing"))?;
    if !home
        .join(stellar_agent_test_support::sandbox::MARKER)
        .is_file()
    {
        return Err(refused("home", "owned_marker_required").into());
    }
    adapter.initialize()?;
    let profile = loader::load(&profile_name, None).map_err(|_| refused("profile", "missing"))?;
    if profile.chain_id != Caip2::Testnet || !profile.protection_requirements().is_protected() {
        return Err(refused("profile", "protected_testnet_required").into());
    }
    let report = platform::readiness(&profile, &profile_name, &adapter.primary(&profile)?).await?;
    Ok(report)
}

/// Sanitized results of direct peer-TLS and foreign-header probes against the live listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct PeerProbeReport {
    pub(crate) observed_spki_matches_pin: bool,
    pub(crate) foreign_host_status: u16,
    pub(crate) foreign_origin_status: u16,
    pub(crate) forwarded_host_status: u16,
    pub(crate) dial_host: String,
    pub(crate) dial_port: u16,
    pub(crate) server_name: String,
    pub(crate) authority: String,
}

fn parse_http_status_and_body(raw: &[u8]) -> Result<(u16, String), Refusal> {
    let text = String::from_utf8_lossy(raw);
    let status_line = text
        .lines()
        .next()
        .ok_or_else(|| refused("peer_probe", "http_response_empty"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| refused("peer_probe", "http_status_invalid"))?;
    let body = text
        .split_once("\r\n\r\n")
        .map_or("", |(_, body)| body)
        .to_owned();
    Ok((status, body))
}

/// Probes the actual live listener directly using normal TLS verification and leaf SPKI
/// matching, verifying foreign Host (421), foreign Origin (403), and forwarded-header (421)
/// refusals while preserving the configured SNI and dial target.
pub(crate) async fn probe_live_listener_headers(
    endpoint: &PeerEndpoint<'_>,
    expected_pin: &[u8; 32],
    trust: &PeerTrust,
) -> Result<PeerProbeReport, Refusal> {
    let baseline = peer_request(endpoint, trust, expected_pin, "/", "")
        .await
        .map_err(|_| refused("peer_probe", "baseline_tls_failed"))?;
    let (baseline_status, _) = parse_http_status_and_body(&baseline.response)?;
    if baseline.leaf_der.is_empty() || baseline_status == 421 || baseline_status == 403 {
        return Err(refused("peer_probe", "baseline_unexpected"));
    }
    let foreign_authority = format!("foreign.example.invalid:{}", endpoint.dial_port);
    let foreign_host_endpoint = PeerEndpoint {
        dial_host: endpoint.dial_host,
        dial_port: endpoint.dial_port,
        server_name: endpoint.server_name,
        authority: &foreign_authority,
    };
    let foreign_host = peer_request(&foreign_host_endpoint, trust, expected_pin, "/", "")
        .await
        .map_err(|_| refused("peer_probe", "foreign_host_failed"))?;
    let (foreign_host_status, foreign_host_body) =
        parse_http_status_and_body(&foreign_host.response)?;
    if foreign_host_status != 421 || !foreign_host_body.contains("host_header_rejected") {
        return Err(refused("peer_probe", "foreign_host_accepted"));
    }
    let foreign_origin_headers = format!("Origin: https://{foreign_authority}\r\n");
    let foreign_origin = peer_request(endpoint, trust, expected_pin, "/", &foreign_origin_headers)
        .await
        .map_err(|_| refused("peer_probe", "foreign_origin_failed"))?;
    let (foreign_origin_status, foreign_origin_body) =
        parse_http_status_and_body(&foreign_origin.response)?;
    if foreign_origin_status != 403 || !foreign_origin_body.contains("origin_header_rejected") {
        return Err(refused("peer_probe", "foreign_origin_accepted"));
    }
    let forwarded_headers = format!(
        "X-Forwarded-Host: {}\r\nX-Forwarded-Proto: https\r\nForwarded: host={};proto=https\r\n",
        endpoint.authority, endpoint.authority
    );
    let forwarded_host = peer_request(
        &foreign_host_endpoint,
        trust,
        expected_pin,
        "/",
        &forwarded_headers,
    )
    .await
    .map_err(|_| refused("peer_probe", "forwarded_header_failed"))?;
    let (forwarded_host_status, forwarded_host_body) =
        parse_http_status_and_body(&forwarded_host.response)?;
    if forwarded_host_status != 421 || !forwarded_host_body.contains("host_header_rejected") {
        return Err(refused("peer_probe", "forwarded_header_accepted"));
    }
    Ok(PeerProbeReport {
        observed_spki_matches_pin: true,
        foreign_host_status,
        foreign_origin_status,
        forwarded_host_status,
        dial_host: endpoint.dial_host.to_owned(),
        dial_port: endpoint.dial_port,
        server_name: endpoint.server_name.to_owned(),
        authority: endpoint.authority.to_owned(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnrollmentMode {
    LocalControl,
    SignedRemote,
}

/// Public output of a browser enrollment ceremony, reported as library enrollment.
#[derive(Debug, Clone)]
pub(crate) struct EnrolledCredential {
    pub(crate) credential: MainnetApprovalCredential,
    pub(crate) mode: EnrollmentMode,
    pub(crate) origin: String,
    pub(crate) rp_id: String,
    pub(crate) entry_surface: &'static str,
    pub(crate) authenticator_mode: &'static str,
}

/// Rejects localhost/local substitution, preexisting export reuse, or mismatched RP/origin.
pub(crate) fn validate_signed_enrollment_result(
    enrolled: &EnrolledCredential,
    route: &Route,
    local_control_credential_id: Option<&str>,
    preexisting_export_id: Option<&str>,
) -> Result<(), Refusal> {
    if enrolled.mode != EnrollmentMode::SignedRemote {
        return Err(refused("enrollment", "remote_mode_required"));
    }
    if enrolled.entry_surface != ENROLLMENT_SURFACE
        || enrolled.authenticator_mode != AUTHENTICATOR_MODE
    {
        return Err(refused("enrollment", "surface_or_mode_invalid"));
    }
    if enrolled.rp_id == MAINNET_APPROVAL_RP_ID
        || enrolled.rp_id != route.origin.rp_id()
        || enrolled.origin != route.origin.as_str()
    {
        return Err(refused("enrollment", "origin_or_rp_mismatch"));
    }
    if local_control_credential_id
        .is_some_and(|local_id| local_id == enrolled.credential.credential_id_b64url())
    {
        return Err(refused("enrollment", "local_credential_substituted"));
    }
    if preexisting_export_id
        .is_some_and(|existing| existing == enrolled.credential.credential_id_b64url())
    {
        return Err(refused("enrollment", "preexisting_credential_substituted"));
    }
    Ok(())
}

/// Reads back verified policy and requires exact enrolled credential, signed origin, and pin.
pub(crate) fn verify_installed_policy_bindings(
    verified: &VerifiedPolicy,
    expected_credential: &MainnetApprovalCredential,
    expected_route: Option<&Route>,
) -> Result<(), Refusal> {
    let mainnet = verified
        .mainnet()
        .ok_or_else(|| refused("verification", "protections_missing"))?;
    let credential_installed = mainnet.approval_credentials.iter().any(|item| {
        item.credential_id_b64url() == expected_credential.credential_id_b64url()
            && item.public_key_sec1_b64url() == expected_credential.public_key_sec1_b64url()
    });
    if !credential_installed {
        return Err(refused("verification", "enrolled_credential_missing"));
    }
    match expected_route {
        Some(route) => {
            if mainnet.approval_origin.as_ref().map(ApprovalOrigin::as_str)
                != Some(route.origin.as_str())
                || mainnet.approval_cert_spki_sha256 != Some(route.pin())
            {
                return Err(refused("verification", "signed_origin_or_pin_mismatch"));
            }
        }
        None => {
            if mainnet.approval_origin.is_some() || mainnet.approval_cert_spki_sha256.is_some() {
                return Err(refused("verification", "unexpected_signed_origin"));
            }
        }
    }
    Ok(())
}

/// Single-field mutation applied to an otherwise valid `EnrollCredentialRequest`
/// so registration rejection probes exercise the exact intended registration verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegistrationMutation {
    WrongChallenge,
    WrongOrigin,
    WrongRp,
    MissingUv,
}

/// Builds an otherwise valid `EnrollCredentialRequest` JSON body (valid schema,
/// credential ID, uncompressed SEC1 public key, CBOR attestation object, and label)
/// with only the selected registration verifier boundary mutated.
pub(crate) fn build_mutated_registration_payload(
    challenge_b64url: &str,
    expected_origin: &str,
    expected_rp_id: &str,
    mutation: RegistrationMutation,
) -> Result<serde_json::Value, Refusal> {
    use sha2::Digest as _;
    use stellar_agent_approval_ui::operator_enroll::test_support::SoftwareRegistrar;
    use stellar_agent_core::approval::webauthn::{FLAG_AT, FLAG_UP};

    let challenge_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(challenge_b64url)
        .map_err(|_| refused("enrollment_failures", "challenge_decode_failed"))?
        .try_into()
        .map_err(|_| refused("enrollment_failures", "challenge_length_invalid"))?;
    let registrar = SoftwareRegistrar::new([0x21; 32], vec![0x55; 16]).with_rp_id(expected_rp_id);
    let mut builder = registrar.builder(&challenge_bytes, expected_origin);
    builder = match mutation {
        RegistrationMutation::WrongChallenge => {
            let mut wrong = challenge_bytes;
            wrong[0] ^= 0xff;
            builder.challenge(&wrong)
        }
        RegistrationMutation::WrongOrigin => builder.origin("https://foreign.example.invalid:8443"),
        RegistrationMutation::WrongRp => {
            let foreign_hash: [u8; 32] = sha2::Sha256::digest(b"foreign.example.invalid").into();
            builder.rp_id_hash(foreign_hash)
        }
        RegistrationMutation::MissingUv => builder.flags(FLAG_UP | FLAG_AT),
    };
    Ok(builder.json())
}

/// Requires the exact HTTP 400 `{"error":"registration_invalid"}` reply from
/// `POST /enroll/credential`, rejecting auth/CSRF/session-proof/shape false positives.
pub(crate) fn check_registration_rejection_reply(status: u16, body: &serde_json::Value) -> bool {
    status == 400 && body["error"].as_str() == Some("registration_invalid")
}

/// Requires the exact HTTP 410 `{"error":"code_expired"}` reply from `POST /enroll/code`.
pub(crate) fn check_expired_bootstrap_reply(status: u16, body: &serde_json::Value) -> bool {
    status == 410 && body["error"].as_str() == Some("code_expired")
}

/// Requires the exact HTTP 403 `{"error":"code_invalid"}` reply from `POST /enroll/code`.
pub(crate) fn check_reused_bootstrap_reply(status: u16, body: &serde_json::Value) -> bool {
    status == 403 && body["error"].as_str() == Some("code_invalid")
}

/// Reports only the first failed check's fixed name, never report contents.
fn validate_report_checks(
    field: &'static str,
    checks: &[(&'static str, bool)],
) -> Result<(), Refusal> {
    for &(code, passed) in checks {
        if !passed {
            return Err(refused(field, code));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct EnrollmentFailuresReport {
    pub(crate) cancel_exported_none: bool,
    pub(crate) wrong_confirmation_refused: bool,
    pub(crate) reused_bootstrap_refused: bool,
    pub(crate) expired_bootstrap_refused: bool,
    pub(crate) exhausted_code_attempts_refused: bool,
    pub(crate) bad_registration_wrong_challenge_refused: bool,
    pub(crate) bad_registration_wrong_origin_refused: bool,
    pub(crate) bad_registration_wrong_rp_refused: bool,
    pub(crate) bad_registration_missing_uv_refused: bool,
    pub(crate) no_policy_written: bool,
}

impl EnrollmentFailuresReport {
    pub(crate) fn validate(&self) -> Result<(), Refusal> {
        validate_report_checks(
            "enrollment_failures",
            &[
                ("cancel_exported_none", self.cancel_exported_none),
                (
                    "wrong_confirmation_refused",
                    self.wrong_confirmation_refused,
                ),
                ("reused_bootstrap_refused", self.reused_bootstrap_refused),
                ("expired_bootstrap_refused", self.expired_bootstrap_refused),
                (
                    "exhausted_code_attempts_refused",
                    self.exhausted_code_attempts_refused,
                ),
                (
                    "bad_registration_wrong_challenge_refused",
                    self.bad_registration_wrong_challenge_refused,
                ),
                (
                    "bad_registration_wrong_origin_refused",
                    self.bad_registration_wrong_origin_refused,
                ),
                (
                    "bad_registration_wrong_rp_refused",
                    self.bad_registration_wrong_rp_refused,
                ),
                (
                    "bad_registration_missing_uv_refused",
                    self.bad_registration_missing_uv_refused,
                ),
                ("no_policy_written", self.no_policy_written),
            ],
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct TrustAndAdmissionReport {
    pub(crate) positive_trusted_loaded: bool,
    pub(crate) untrusted_chain_with_valid_pin_refused_tls: bool,
    pub(crate) pin_mismatch_with_trusted_cert_refused_prebind: bool,
    pub(crate) prebind_refusal_started_no_browser: bool,
    pub(crate) independent_backend_port_preserved: bool,
}

impl TrustAndAdmissionReport {
    pub(crate) fn validate(&self) -> Result<(), Refusal> {
        validate_report_checks(
            "trust_and_admission",
            &[
                ("positive_trusted_loaded", self.positive_trusted_loaded),
                (
                    "untrusted_chain_with_valid_pin_refused_tls",
                    self.untrusted_chain_with_valid_pin_refused_tls,
                ),
                (
                    "pin_mismatch_with_trusted_cert_refused_prebind",
                    self.pin_mismatch_with_trusted_cert_refused_prebind,
                ),
                (
                    "prebind_refusal_started_no_browser",
                    self.prebind_refusal_started_no_browser,
                ),
                (
                    "independent_backend_port_preserved",
                    self.independent_backend_port_preserved,
                ),
            ],
        )
    }
}

/// Isolated protected Testnet control profile provisioned inside the worker's existing
/// keyring store and owned `STELLAR_AGENT_HOME` without ever replacing global native
/// keyring or storage selection.
pub(crate) struct IsolatedControlProfile {
    name: String,
    home: PathBuf,
    profile: Profile,
    owner: ed25519_dalek::SigningKey,
    sequence: i64,
    owned: OwnedEntries,
}

impl IsolatedControlProfile {
    pub(crate) fn create(
        home: &Path,
        control_port: u16,
        control_rp_id: &str,
        cert_path: &Path,
        key_path: &Path,
        control_origin_str: &str,
        control_pin: &[u8; 32],
    ) -> Result<Self, Refusal> {
        use stellar_agent_core::{
            approval::mainnet_fixtures::{
                ATTESTATION_KEY, ENABLEMENT_NONCE, ENDPOINT_HOST, policy_body_with_origin,
                set_fixture_oracle, signed_policy_text,
            },
            policy::v1::{
                PolicyStateStore,
                verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
            },
            profile::{
                protections::ProtectionSetting,
                schema::{
                    KeyringEntryRef, default_policy_window_state_path_for, generation_account,
                    mainnet_enablement_entry_ref, policy_pin_entry_ref,
                },
            },
        };
        if std::env::var_os("STELLAR_AGENT_HOME").as_deref() != Some(home.as_os_str()) {
            return Err(refused("isolated_controls", "home_mismatch"));
        }
        let name = format!("ctrl-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let mut profile = Profile::builder_testnet_named(
            &name,
            &format!("stellar-agent-signer-{name}"),
            "default",
            &format!("stellar-agent-nonce-{name}"),
            "default",
        )
        .rpc_url(format!("https://{ENDPOINT_HOST}"))
        .protections(ProtectionSetting::MainnetEquivalent)
        .build();
        set_fixture_oracle(&mut profile);
        profile.audit_log_path = home.join("audit").join(format!("{name}.jsonl"));
        profile.remote_approval = Some(
            serde_json::from_value(serde_json::json!({
                "enabled": true,
                "bind": format!("127.0.0.1:{control_port}"),
                "rp_id": control_rp_id,
                "cert_path": cert_path,
                "key_path": key_path,
            }))
            .map_err(|_| refused("isolated_controls", "remote_config_failed"))?,
        );

        let mut owned = OwnedEntries::new();
        let window_ref = &profile.policy_window_state_key_id;
        for coordinate in [
            profile.policy_owner_key_id.clone(),
            profile.attestation_key_id.clone(),
            window_ref.clone(),
            KeyringEntryRef::new(&window_ref.service, generation_account(&window_ref.account)),
            policy_pin_entry_ref(window_ref),
            mainnet_enablement_entry_ref(window_ref),
        ] {
            owned.register(coordinate)?;
        }

        let mut seed = Zeroizing::new([0u8; 32]);
        let first = uuid::Uuid::new_v4();
        let second = uuid::Uuid::new_v4();
        seed[..16].copy_from_slice(first.as_bytes());
        seed[16..].copy_from_slice(second.as_bytes());
        let owner = ed25519_dalek::SigningKey::from_bytes(&seed);
        let put = |entry_ref: &KeyringEntryRef, text: &str| -> Result<(), Refusal> {
            keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
                .map_err(|_| refused("isolated_controls", "keyring_entry_failed"))?
                .set_password(text)
                .map_err(|_| refused("isolated_controls", "keyring_write_failed"))
        };
        let owner_pub =
            stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes()).to_string();
        put(&profile.policy_owner_key_id, &owner_pub)?;
        put(
            &profile.attestation_key_id,
            &URL_SAFE_NO_PAD.encode(ATTESTATION_KEY),
        )?;

        loader::save_to_dir(&name, &profile, &home.join("profiles"))
            .map_err(|_| refused("isolated_controls", "profile_save_failed"))?;

        let bootstrap_auth = stellar_agent_test_support::webauthn::fixture_authenticator();
        let bootstrap_body = policy_body_with_origin(
            &name,
            ENDPOINT_HOST,
            1,
            &[&bootstrap_auth],
            Some((control_origin_str, control_pin)),
        )
        .replace("stellar:mainnet", Caip2::Testnet.caip2_str())
        .replace("[mainnet]\n", "[mainnet]\nchain = \"stellar:testnet\"\n");
        let policy_path = home.join("policies").join(format!("{name}.toml"));
        if let Some(parent) = policy_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|_| refused("isolated_controls", "policy_dir_failed"))?;
        }
        std::fs::write(&policy_path, signed_policy_text(&bootstrap_body, &owner))
            .map_err(|_| refused("isolated_controls", "policy_write_failed"))?;

        let window_path = default_policy_window_state_path_for(&name);
        if let Some(parent) = window_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|_| refused("isolated_controls", "window_dir_failed"))?;
        }
        load_verified_policy(
            &PolicyLoad {
                path: &policy_path,
                profile: &profile,
                profile_name: &name,
                owner_pubkey: &owner.verifying_key().to_bytes(),
                owner_source: OwnerKeySource::Keyring,
                window_path: &window_path,
            },
            PolicyStateStore::new(),
            PinMode::Advance,
        )
        .map_err(|_| refused("isolated_controls", "policy_pin_failed"))?;
        put(&mainnet_enablement_entry_ref(window_ref), ENABLEMENT_NONCE)?;

        Ok(Self {
            name,
            home: home.to_path_buf(),
            profile,
            owner,
            sequence: 1,
            owned,
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn profile(&self) -> &Profile {
        &self.profile
    }

    pub(crate) fn policy_path(&self) -> PathBuf {
        self.home
            .join("policies")
            .join(format!("{}.toml", self.name))
    }

    pub(crate) fn store_path(&self) -> PathBuf {
        self.home
            .join("approvals")
            .join(format!("{}.toml", self.name))
    }

    pub(crate) fn audit_writer(
        &self,
    ) -> Result<stellar_agent_core::audit_log::AuditWriter, Refusal> {
        stellar_agent_core::audit_log::AuditWriter::open(self.profile.audit_log_path.clone(), None)
            .map_err(|_| refused("isolated_controls", "audit_open_failed"))
    }

    pub(crate) fn authority(
        &self,
    ) -> Result<stellar_agent_core::approval::MainnetApprovalAuthority, Refusal> {
        stellar_agent_core::approval::MainnetApprovalAuthority::for_profile(&self.name)
            .map_err(|_| refused("isolated_controls", "authority_failed"))
    }

    pub(crate) fn current_policy(&self) -> Result<VerifiedPolicy, Refusal> {
        self.authority()?
            .load_current()
            .map(|loaded| loaded.into_policy())
            .map_err(|_| refused("isolated_controls", "policy_load_failed"))
    }

    pub(crate) fn sign_with_credential(
        &mut self,
        credential: &MainnetApprovalCredential,
        control_origin_str: &str,
        control_pin: &[u8; 32],
    ) -> Result<(), Refusal> {
        use stellar_agent_core::approval::mainnet_fixtures::{
            ENDPOINT_HOST, policy_body_with_origin, signed_policy_text,
        };
        self.sequence += 1;
        let body = policy_body_with_origin(
            &self.name,
            ENDPOINT_HOST,
            self.sequence,
            &[],
            Some((control_origin_str, control_pin)),
        )
        .replace("stellar:mainnet", Caip2::Testnet.caip2_str())
        .replace("[mainnet]\n", "[mainnet]\nchain = \"stellar:testnet\"\n")
        .replacen(
            "approval_credentials = [\n",
            &format!(
                "approval_credentials = [\n    {},\n",
                credential.policy_entry_toml()
            ),
            1,
        );
        std::fs::write(self.policy_path(), signed_policy_text(&body, &self.owner))
            .map_err(|_| refused("isolated_controls", "policy_write_failed"))
    }

    pub(crate) fn payment(&self, ttl_ms: u64) -> Result<PendingApproval, Refusal> {
        let source = stellar_strkey::ed25519::PublicKey([1; 32]).to_string();
        let uid = stellar_agent_core::approval::process_uid_for_attestation()
            .map_err(|_| refused("isolated_controls", "uid_failed"))?;
        Ok(stellar_agent_core::approval::fixtures::payment_pending(
            &source,
            stellar_agent_core::approval::mainnet_fixtures::ALLOWED_DESTINATION,
            "XLM",
            10,
            Some("approved"),
            100,
            7,
            uid,
            ttl_ms,
        ))
    }

    pub(crate) fn retain_on_failed_termination(&mut self) {
        self.owned.retain_on_failed_termination();
    }

    /// Removes control keyring entries and profile/policy/approval/window/audit files
    /// strictly after every control browser and listener has terminated.
    pub(crate) fn cleanup(mut self) -> Result<(), Refusal> {
        self.owned.cleanup()?;
        let window_path =
            stellar_agent_core::profile::schema::default_policy_window_state_path_for(&self.name);
        for path in [
            self.home
                .join("profiles")
                .join(format!("{}.toml", self.name)),
            self.policy_path(),
            self.store_path(),
            self.profile.audit_log_path.clone(),
            window_path,
        ] {
            if path.exists() && std::fs::remove_file(&path).is_err() {
                return Err(refused("isolated_controls", "file_cleanup_failed").teardown());
            }
        }
        Ok(())
    }
}

/// Separate isolated browser/NSS negative controls (never satisfies live positive stage).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct IsolatedControlReport {
    pub(crate) label: &'static str,
    pub(crate) separate_browser_process: bool,
    pub(crate) separate_nss_profile: bool,
    pub(crate) resolver_rules_isolated_to_control: bool,
    pub(crate) positive_route_retained_during_controls: bool,
    pub(crate) foreign_rp_security_error: bool,
    pub(crate) control_credential_id: String,
    pub(crate) control_credential_enrolled_and_listed: bool,
    pub(crate) control_same_origin_verified: bool,
    pub(crate) control_foreign_origin_assertion_produced: bool,
    pub(crate) control_foreign_origin_error: String,
}

impl IsolatedControlReport {
    pub(crate) fn validate(&self, live_policy: &VerifiedPolicy) -> Result<(), Refusal> {
        let excluded_from_live = live_policy.mainnet().is_some_and(|mainnet| {
            mainnet
                .approval_credentials
                .iter()
                .all(|item| item.credential_id_b64url() != self.control_credential_id)
        });
        if self.label == "isolated-control"
            && self.separate_browser_process
            && self.separate_nss_profile
            && self.resolver_rules_isolated_to_control
            && self.positive_route_retained_during_controls
            && self.foreign_rp_security_error
            && !self.control_credential_id.is_empty()
            && self.control_credential_enrolled_and_listed
            && self.control_same_origin_verified
            && self.control_foreign_origin_assertion_produced
            && self.control_foreign_origin_error == "approval.presence_invalid"
            && excluded_from_live
        {
            Ok(())
        } else {
            Err(refused("isolated_controls", "incomplete_or_invalid"))
        }
    }
}

/// Resolves and validates the origin of a consent child's handoff URL.
/// For signed surfaces (`expected_signed_origin = Some(origin)`), requires exact equality
/// with the configured signed HTTPS origin. For local surfaces (`None`), requires
/// `http://localhost:<port>` with an explicit nonzero port.
pub(crate) fn resolve_consent_handoff_origin(
    handoff_url: &str,
    expected_signed_origin: Option<&str>,
) -> Result<String, Refusal> {
    let parsed = url::Url::parse(handoff_url).map_err(|_| refused("consent", "handoff_invalid"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| refused("consent", "handoff_host_missing"))?;
    let port = parsed
        .port()
        .filter(|port| *port > 0)
        .ok_or_else(|| refused("consent", "handoff_port_missing"))?;
    let origin = format!("{}://{host}:{port}", parsed.scheme());
    match expected_signed_origin {
        Some(expected) => {
            if parsed.scheme() != "https" || origin != expected {
                return Err(refused("consent", "signed_handoff_origin_mismatch"));
            }
        }
        None => {
            if parsed.scheme() != "http" || host != MAINNET_APPROVAL_RP_ID {
                return Err(refused("consent", "local_handoff_origin_invalid"));
            }
        }
    }
    Ok(origin)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct PageConsentObservation {
    pub(crate) idle_calls_zero: bool,
    pub(crate) subject_and_amount_matched: bool,
    pub(crate) uv_required_get_invoked: bool,
    pub(crate) uv_off_refused_without_consent: bool,
    pub(crate) handoff_origin: String,
    pub(crate) origin_observed: String,
    pub(crate) rp_id_observed: String,
}

impl PageConsentObservation {
    pub(crate) fn validate(
        &self,
        expected_signed_origin: Option<&str>,
        expected_rp_id: &str,
    ) -> Result<(), Refusal> {
        let valid_handoff =
            resolve_consent_handoff_origin(&self.handoff_origin, expected_signed_origin)?;
        if self.idle_calls_zero
            && self.subject_and_amount_matched
            && self.uv_required_get_invoked
            && self.uv_off_refused_without_consent
            && self.handoff_origin == valid_handoff
            && self.origin_observed == self.handoff_origin
            && self.rp_id_observed == expected_rp_id
        {
            Ok(())
        } else {
            Err(refused("page_consent", "observation_invalid"))
        }
    }
}

/// Two-phase one-shot ceremony boundary shared between live Chromium and offline tests.
/// Phase 1 cancels with UV off, confirms the one-shot ceremony completes with
/// `approval.presence_canceled` and cannot later yield consent, and verifies no consent
/// was recorded. Phase 2 acquires a fresh readiness permit, starts a fresh eligible
/// one-shot ceremony, and completes UV-on consent bound to the fresh ceremony's handoff origin.
pub(crate) trait OneShotCeremonyHost {
    type Ceremony;

    #[allow(
        clippy::type_complexity,
        reason = "boxed async trait method returning ceremony and handoff URL"
    )]
    fn start_ceremony<'a>(
        &'a self,
        permit: ReadinessPermit,
    ) -> Pin<Box<dyn Future<Output = Result<(Self::Ceremony, String), Refusal>> + 'a>>;

    fn inspect_and_cancel_uv_off<'a>(
        &'a self,
        ceremony: Self::Ceremony,
    ) -> Pin<Box<dyn Future<Output = Result<OneShotUvOffOutcome, Refusal>> + 'a>>;

    fn inspect_and_approve_uv_on<'a>(
        &'a self,
        ceremony: Self::Ceremony,
        handoff_origin: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<OneShotUvOnOutcome, Refusal>> + 'a>>;
}

pub(crate) struct OneShotUvOffOutcome {
    pub(crate) idle_calls_zero: bool,
    pub(crate) subject_and_amount_matched: bool,
    pub(crate) exit_success: bool,
    pub(crate) ok: bool,
    pub(crate) attested: bool,
    pub(crate) error_code: Option<String>,
    pub(crate) closed_cannot_yield_consent: bool,
}

pub(crate) struct OneShotUvOnOutcome {
    pub(crate) idle_calls_zero: bool,
    pub(crate) subject_and_amount_matched: bool,
    pub(crate) uv_required_get_invoked: bool,
    pub(crate) origin_observed: String,
    pub(crate) rp_id_observed: String,
    pub(crate) exit_success: bool,
    pub(crate) ok: bool,
    pub(crate) attested: bool,
}

/// Executes one-shot UV-off cancellation refusal followed by a fresh readiness-checked
/// eligible one-shot ceremony that yields verified consent.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_oneshot_uv_off_then_fresh_ceremony<H: OneShotCeremonyHost>(
    host: &H,
    initial_permit: ReadinessPermit,
    expected_signed_origin: Option<&str>,
    profile: &Profile,
    profile_name: &str,
    pending_path: &Path,
    approval_nonce: &str,
    context: &ChildContext<'_>,
    readiness: &dyn ReadinessRunner,
    env: &dyn Environment,
) -> Result<PageConsentObservation, Refusal> {
    // Phase 1: UV-off cancellation finishes the one-shot ceremony with an error and no consent.
    let (cancelled_ceremony, cancelled_handoff) = host.start_ceremony(initial_permit).await?;
    let _ = resolve_consent_handoff_origin(&cancelled_handoff, expected_signed_origin)?;
    let uv_off = host.inspect_and_cancel_uv_off(cancelled_ceremony).await?;
    if uv_off.exit_success
        || uv_off.ok
        || uv_off.attested
        || uv_off.error_code.as_deref() != Some("approval.presence_canceled")
        || !uv_off.closed_cannot_yield_consent
    {
        return Err(refused("oneshot_cancel", "ceremony_not_terminated_cleanly"));
    }
    consent::verify_no_consent_recorded(profile, profile_name, pending_path, approval_nonce)?;

    // Phase 2: acquire fresh readiness check and start a fresh eligible one-shot ceremony.
    let (_, fresh_permit) = acquire_readiness_permit(readiness, context, profile_name, env).await?;
    let (fresh_ceremony, fresh_handoff) = host.start_ceremony(fresh_permit).await?;
    let fresh_origin = resolve_consent_handoff_origin(&fresh_handoff, expected_signed_origin)?;
    let uv_on = host
        .inspect_and_approve_uv_on(fresh_ceremony, &fresh_origin)
        .await?;
    if !uv_on.exit_success || !uv_on.ok || !uv_on.attested {
        return Err(refused("oneshot_child", "unexpected_outcome"));
    }
    Ok(PageConsentObservation {
        idle_calls_zero: uv_off.idle_calls_zero && uv_on.idle_calls_zero,
        subject_and_amount_matched: uv_off.subject_and_amount_matched
            && uv_on.subject_and_amount_matched,
        uv_required_get_invoked: uv_on.uv_required_get_invoked,
        uv_off_refused_without_consent: true,
        handoff_origin: fresh_origin,
        origin_observed: uv_on.origin_observed,
        rp_id_observed: uv_on.rp_id_observed,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RejectAndCancelReport {
    pub(crate) cookie_only_reject_refused: bool,
    pub(crate) authenticated_reject_recorded_no_consent: bool,
    pub(crate) oneshot_cancel_no_fabricated_reject_or_consent: bool,
    pub(crate) yes_flag_refused_without_consent: bool,
}

impl RejectAndCancelReport {
    pub(crate) fn validate(&self) -> Result<(), Refusal> {
        validate_report_checks(
            "reject_and_cancel",
            &[
                (
                    "cookie_only_reject_refused",
                    self.cookie_only_reject_refused,
                ),
                (
                    "authenticated_reject_recorded_no_consent",
                    self.authenticated_reject_recorded_no_consent,
                ),
                (
                    "oneshot_cancel_no_fabricated_reject_or_consent",
                    self.oneshot_cancel_no_fabricated_reject_or_consent,
                ),
                (
                    "yes_flag_refused_without_consent",
                    self.yes_flag_refused_without_consent,
                ),
            ],
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct StaleListenerReport {
    pub(crate) same_pin_resign_refused_stale_listener: bool,
    pub(crate) changed_pin_returned_redacted_404: bool,
    pub(crate) profile_drift_invalidated_listener: bool,
    pub(crate) restarted_listener_succeeded: bool,
}

impl StaleListenerReport {
    pub(crate) fn validate(&self) -> Result<(), Refusal> {
        validate_report_checks(
            "stale_listener",
            &[
                (
                    "same_pin_resign_refused_stale_listener",
                    self.same_pin_resign_refused_stale_listener,
                ),
                (
                    "changed_pin_returned_redacted_not_found",
                    self.changed_pin_returned_redacted_404,
                ),
                (
                    "profile_drift_invalidated_listener",
                    self.profile_drift_invalidated_listener,
                ),
                (
                    "restarted_listener_succeeded",
                    self.restarted_listener_succeeded,
                ),
            ],
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct AssertionReuseReport {
    pub(crate) replayed_assertion_refused: bool,
    pub(crate) no_duplicate_authority: bool,
}

impl AssertionReuseReport {
    pub(crate) fn validate(&self) -> Result<(), Refusal> {
        validate_report_checks(
            "assertion_reuse",
            &[
                (
                    "replayed_assertion_refused",
                    self.replayed_assertion_refused,
                ),
                ("no_duplicate_authority", self.no_duplicate_authority),
            ],
        )
    }
}

/// Maps each rejection boundary category to its existing owner crate, source file,
/// and test symbol so offline browser orchestration preserves owner coverage without duplicating it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OwnerRejectionEntry {
    pub(crate) boundary: &'static str,
    pub(crate) case: &'static str,
    pub(crate) owner_crate: &'static str,
    pub(crate) owner_file: &'static str,
    pub(crate) owner_test: &'static str,
}

pub(crate) const OWNER_REJECTION_MAP: &[OwnerRejectionEntry] = &[
    OwnerRejectionEntry {
        boundary: "enrollment",
        case: "wrong_reused_expired_code_and_exhaustion",
        owner_crate: "stellar-agent-approval-ui",
        owner_file: "crates/stellar-agent-approval-ui/src/operator_enroll/router_tests.rs",
        owner_test: "operator_enroll::router_tests::signed_enrollment_code_exhaustion_and_expiry_end_the_wait",
    },
    OwnerRejectionEntry {
        boundary: "enrollment",
        case: "confirmation_mismatch_and_expiry",
        owner_crate: "stellar-agent-approval-ui",
        owner_file: "crates/stellar-agent-approval-ui/src/operator_enroll/confirmation.rs",
        owner_test: "operator_enroll::confirmation::tests::only_the_matching_code_before_the_deadline_persists_the_exact_candidate",
    },
    OwnerRejectionEntry {
        boundary: "enrollment",
        case: "wrong_challenge_origin_rp_missing_uv",
        owner_crate: "stellar-agent-approval-ui",
        owner_file: "crates/stellar-agent-approval-ui/src/operator_enroll/registration.rs",
        owner_test: "operator_enroll::registration::tests::registration_validation_matrix",
    },
    OwnerRejectionEntry {
        boundary: "prebind",
        case: "remote_config_origin_pin_tls_permissions_drift",
        owner_crate: "stellar-agent-approval-remote",
        owner_file: "crates/stellar-agent-approval-remote/tests/signed_origin_listener.rs",
        owner_test: "signed_origin_listener::remote_start_checks_every_profile_before_bind",
    },
    OwnerRejectionEntry {
        boundary: "prebind",
        case: "cert_pin_mismatch",
        owner_crate: "stellar-agent-approval-remote",
        owner_file: "crates/stellar-agent-approval-remote/tests/signed_origin_listener.rs",
        owner_test: "signed_origin_listener::signed_origin_refuses_cert_pin_mismatch",
    },
    OwnerRejectionEntry {
        boundary: "prebind",
        case: "key_permissions",
        owner_crate: "stellar-agent-approval-remote",
        owner_file: "crates/stellar-agent-approval-remote/tests/signed_origin_listener.rs",
        owner_test: "signed_origin_listener::signed_origin_keeps_key_permission_refusal",
    },
    OwnerRejectionEntry {
        boundary: "transport_session",
        case: "foreign_host_origin_forwarded_session_csrf_unauthenticated",
        owner_crate: "stellar-agent-approval-remote",
        owner_file: "crates/stellar-agent-approval-remote/tests/signed_origin_listener.rs",
        owner_test: "signed_origin_listener::signed_origin_refuses_profile_and_header_substitution",
    },
    OwnerRejectionEntry {
        boundary: "transport_session",
        case: "live_session_and_page_csrf_gate",
        owner_crate: "stellar-agent-approval-remote",
        owner_file: "crates/stellar-agent-approval-remote/tests/signed_origin_listener.rs",
        owner_test: "signed_origin_listener::remote_consent_gate_checks_live_session_and_page_csrf",
    },
    OwnerRejectionEntry {
        boundary: "assertion",
        case: "challenge_credential_origin_rp_sig_uv_replay_expiry_revoked",
        owner_crate: "stellar-agent-core",
        owner_file: "crates/stellar-agent-core/src/approval/presence_tests.rs",
        owner_test: "approval::presence_tests::protected_presence_rejects_substitution_and_replay",
    },
    OwnerRejectionEntry {
        boundary: "assertion",
        case: "sign_counter_create_check_and_replay",
        owner_crate: "stellar-agent-approval-remote",
        owner_file: "crates/stellar-agent-approval-remote/tests/signed_origin_listener.rs",
        owner_test: "signed_origin_listener::sign_counter_create_check_update_matrix",
    },
    OwnerRejectionEntry {
        boundary: "policy_changes",
        case: "same_pin_stale_listener_and_changed_pin_refusal",
        owner_crate: "stellar-agent-approval-remote",
        owner_file: "crates/stellar-agent-approval-remote/tests/signed_origin_listener.rs",
        owner_test: "signed_origin_listener::signed_origin_resign_before_challenge_refuses_stale_listener",
    },
    OwnerRejectionEntry {
        boundary: "policy_changes",
        case: "restart_uses_new_policy_and_certificate",
        owner_crate: "stellar-agent-approval-remote",
        owner_file: "crates/stellar-agent-approval-remote/tests/signed_origin_listener.rs",
        owner_test: "signed_origin_listener::signed_origin_restart_uses_new_policy_and_certificate",
    },
    OwnerRejectionEntry {
        boundary: "user_rejection",
        case: "authenticated_inbox_reject_requires_action_assertion",
        owner_crate: "stellar-agent-approval-remote",
        owner_file: "crates/stellar-agent-approval-remote/tests/signed_origin_listener.rs",
        owner_test: "signed_origin_listener::signed_origin_reject_requires_an_action_assertion",
    },
    OwnerRejectionEntry {
        boundary: "user_rejection",
        case: "oneshot_cancel_completes_without_consent",
        owner_crate: "stellar-agent-approval-ui",
        owner_file: "crates/stellar-agent-approval-ui/src/presence/tests.rs",
        owner_test: "presence::tests::mainnet_wait_releases_pending_lock",
    },
    OwnerRejectionEntry {
        boundary: "user_rejection",
        case: "protected_profile_refuses_yes_flag",
        owner_crate: "stellar-agent-cli",
        owner_file: "crates/stellar-agent-cli/src/commands/approve/run.rs",
        owner_test: "commands::approve::run::tests::protected_testnet_refuses_yes_without_checking_terminal",
    },
    OwnerRejectionEntry {
        boundary: "publication",
        case: "durable_publication_and_completion_refusal",
        owner_crate: "stellar-agent-cli",
        owner_file: "crates/stellar-agent-cli/src/commands/approve/consent_record.rs",
        owner_test: "commands::approve::consent_record::tests::protected_testnet_decision_publishes_all_durable_kinds",
    },
    OwnerRejectionEntry {
        boundary: "publication",
        case: "acquisition_failure",
        owner_crate: "stellar-agent-cli",
        owner_file: "crates/stellar-agent-cli/src/common/consent.rs",
        owner_test: "common::consent::tests::acquire_operator_row_sink_maps_access_and_non_contention_writer_errors",
    },
    OwnerRejectionEntry {
        boundary: "publication",
        case: "write_failure",
        owner_crate: "stellar-agent-core",
        owner_file: "crates/stellar-agent-core/src/approval/attest.rs",
        owner_test: "approval::attest::tests::a_refusing_writer_sink_persists_nothing_for_any_kind",
    },
    OwnerRejectionEntry {
        boundary: "publication",
        case: "anchor_failure",
        owner_crate: "stellar-agent-core",
        owner_file: "crates/stellar-agent-core/src/audit_log/outbox.rs",
        owner_test: "audit_log::outbox::tests::anchor_failure_commits_no_delivery",
    },
    OwnerRejectionEntry {
        boundary: "publication",
        case: "outbox_failure",
        owner_crate: "stellar-agent-core",
        owner_file: "crates/stellar-agent-core/src/approval/attest.rs",
        owner_test: "approval::attest::tests::a_failing_outbox_sink_persists_nothing_for_any_kind",
    },
    OwnerRejectionEntry {
        boundary: "publication",
        case: "handoff_failure",
        owner_crate: "stellar-agent-cli",
        owner_file: "crates/stellar-agent-cli/src/commands/approve/consent_record.rs",
        owner_test: "commands::approve::consent_record::tests::stored_page_requires_exact_publication",
    },
    OwnerRejectionEntry {
        boundary: "publication",
        case: "commit_failure",
        owner_crate: "stellar-agent-cli",
        owner_file: "crates/stellar-agent-cli/src/commands/approve/consent_record.rs",
        owner_test: "commands::approve::consent_record::tests::a_crashed_consent_commit_recovers_without_a_second_row",
    },
];

/// Abstract browser & ceremony session driver implemented by Chromium-free offline
/// adapters and by the gated real-Chromium live target.
pub(crate) trait BrowserSessionDriver {
    fn enroll_local_control<'a>(
        &'a self,
        profile_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<EnrolledCredential, Refusal>> + 'a>>;

    fn enroll_signed_origin<'a>(
        &'a self,
        profile_name: &'a str,
        profile: &'a Profile,
        route: &'a Route,
        tls: &'a TlsFiles,
    ) -> Pin<Box<dyn Future<Output = Result<EnrolledCredential, Refusal>> + 'a>>;

    fn verify_enrollment_failures<'a>(
        &'a self,
        profile_name: &'a str,
        profile: &'a Profile,
        route: &'a Route,
        tls: &'a TlsFiles,
    ) -> Pin<Box<dyn Future<Output = Result<EnrollmentFailuresReport, Refusal>> + 'a>>;

    fn verify_trust_and_admission<'a>(
        &'a self,
        profile_name: &'a str,
        profile: &'a Profile,
        route: &'a Route,
        tls: &'a TlsFiles,
        trust: &'a PeerTrust,
    ) -> Pin<Box<dyn Future<Output = Result<TrustAndAdmissionReport, Refusal>> + 'a>>;

    #[allow(clippy::too_many_arguments)]
    fn probe_live_headers<'a>(
        &'a self,
        permit: ReadinessPermit,
        profile_name: &'a str,
        profile: &'a Profile,
        route: &'a Route,
        trust: &'a PeerTrust,
        adapter: &'a dyn Adapter,
        context: &'a ChildContext<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<PeerProbeReport, Refusal>> + 'a>>;

    fn verify_isolated_controls<'a>(
        &'a self,
        live_route: &'a Route,
        live_policy: &'a VerifiedPolicy,
    ) -> Pin<Box<dyn Future<Output = Result<IsolatedControlReport, Refusal>> + 'a>>;

    #[allow(clippy::too_many_arguments)]
    fn drive_consent<'a>(
        &'a self,
        permit: ReadinessPermit,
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
    ) -> Pin<Box<dyn Future<Output = Result<PageConsentObservation, Refusal>> + 'a>>;

    #[allow(clippy::too_many_arguments)]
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
    ) -> Pin<Box<dyn Future<Output = Result<QueuedRecovery, Refusal>> + 'a>>;

    #[allow(clippy::too_many_arguments)]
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
    ) -> Pin<Box<dyn Future<Output = Result<RejectAndCancelReport, Refusal>> + 'a>>;

    #[allow(clippy::too_many_arguments)]
    fn verify_stale_listener<'a>(
        &'a self,
        profile_name: &'a str,
        profile: &'a Profile,
        inputs: &'a Inputs,
        secrets: &'a platform::Secrets,
        route: &'a Route,
        tls: &'a TlsFiles,
        pending_path: &'a Path,
        adapter: &'a dyn Adapter,
        context: &'a ChildContext<'a>,
        readiness: &'a dyn ReadinessRunner,
        env: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<StaleListenerReport, Refusal>> + 'a>>;

    #[allow(clippy::too_many_arguments)]
    fn verify_assertion_reuse<'a>(
        &'a self,
        profile_name: &'a str,
        profile: &'a Profile,
        policy: &'a VerifiedPolicy,
        route: &'a Route,
        pending_path: &'a Path,
        adapter: &'a dyn Adapter,
        context: &'a ChildContext<'a>,
        readiness: &'a dyn ReadinessRunner,
        env: &'a dyn Environment,
    ) -> Pin<Box<dyn Future<Output = Result<AssertionReuseReport, Refusal>> + 'a>>;

    /// Makes the one real payment: refused without consent, then signed once
    /// after a delivered consent and proven from the stores and both endpoints.
    #[allow(clippy::too_many_arguments)]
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
    ) -> Pin<Box<dyn Future<Output = Result<ProvenPayment, Refusal>> + 'a>>;

    /// Seeds a pending Payment subject for this attempt (caller-nonce driver never calls this).
    fn seed_payment<'a>(
        &'a self,
        profile_name: &'a str,
        profile: &'a Profile,
        policy: &'a VerifiedPolicy,
        pending_path: &'a Path,
        canonical_intent: bool,
    ) -> Pin<Box<dyn Future<Output = Result<SeededSubject, Refusal>> + 'a>>;

    /// Checks policy validity and freshness between completed stages; an expired or
    /// invalidated policy stops immediately with no later stage and no complete label.
    fn check_policy_fresh<'a>(
        &'a self,
        profile: &'a Profile,
        profile_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedPolicy, Refusal>> + 'a>> {
        Box::pin(async move {
            let verified = platform::verified_installation_policy(profile, profile_name)?;
            let current =
                stellar_agent_core::approval::MainnetApprovalAuthority::for_profile(profile_name)
                    .map_err(|_| refused("policy", "unavailable"))?
                    .load_current_compare_only()
                    .map_err(|_| refused("policy", "unavailable"))?;
            if !current.is(&verified) {
                return Err(refused("policy", "stale"));
            }
            Ok(verified)
        })
    }

    /// Stops and joins every owned browser, listener, and child process before
    /// deleting owned keyring entries, TLS material, or attempt directories.
    fn stop_and_cleanup<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + 'a>>;
}

/// Caller-seeded pending Payment subject handed to the caller-nonce consent entry.
pub(crate) struct SeededSubject {
    pub(crate) entry: PendingApproval,
    pub(crate) intent: Option<ClassicIntent>,
    pub(crate) operation_id: stellar_agent_network::policy_state::OperationId,
    pub(crate) subject_kind: SubjectKind,
    pub(crate) subject: [u8; 32],
    pub(crate) approval_ttl_ms: u64,
}

impl SeededSubject {
    pub(crate) fn target<'a>(
        &'a self,
        expected_origin: &'a str,
        expected_pin_hex: Option<&'a str>,
        expected_credential_id: &'a str,
    ) -> ConsentTarget<'a> {
        ConsentTarget {
            approval_nonce: &self.entry.approval_nonce,
            operation_id: self.operation_id,
            expected_subject_kind: self.subject_kind,
            expected_subject: self.subject,
            expected_origin,
            expected_pin_hex,
            expected_credential_id,
            expected_intent: self.intent.as_ref(),
            approval_ttl_ms: self.approval_ttl_ms,
        }
    }
}

/// Composition entry 1: enrolls a passkey through the browser supplier, rejects any
/// local or preexisting substitution, writes it into the unsigned policy before initial
/// owner signing, completes the signed provisioning cycle, and reads back verified policy.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn supply_browser_credential(
    inputs: &mut Inputs,
    secrets: &platform::Secrets,
    profile_name: &str,
    profile: &Profile,
    route: &Route,
    tls: &TlsFiles,
    local_control_credential_id: Option<&str>,
    context: &ChildContext<'_>,
    adapter: &impl Adapter,
    driver: &impl BrowserSessionDriver,
) -> Result<(EnrolledCredential, Profile, VerifiedPolicy), Refusal> {
    let enrolled = driver
        .enroll_signed_origin(profile_name, profile, route, tls)
        .await?;
    validate_signed_enrollment_result(
        &enrolled,
        route,
        local_control_credential_id,
        inputs.preexisting_export_id(),
    )?;
    inputs.supply_credential(enrolled.credential.clone())?;
    let policy_path = loader::default_policy_dir()
        .map_err(|_| refused("policy", "directory"))?
        .join(format!("{profile_name}.toml"));
    let mut body: toml_edit::DocumentMut = std::fs::read_to_string(&policy_path)
        .map_err(|_| refused("policy", "read_failed"))?
        .parse()
        .map_err(|_| refused("policy", "parse_failed"))?;
    inputs.configure_policy(&mut body)?;
    let body = inputs.configure_payment(&body, secrets.owner_public())?;
    stellar_agent_core::policy::v1::verified::validate_provisioning_body(&body, profile)
        .map_err(|_| refused("policy", "provisioning_invalid"))?;
    std::fs::write(&policy_path, body.to_string())
        .map_err(|_| refused("policy", "write_failed"))?;
    platform::provision(inputs, secrets, profile_name, context, adapter)?;
    let reloaded = platform::load_configured(profile_name, inputs, true)?;
    let verified = driver.check_policy_fresh(&reloaded, profile_name).await?;
    verify_installed_policy_bindings(&verified, &enrolled.credential, Some(route))?;
    Ok((enrolled, reloaded, verified))
}

/// Composition entry 2: caller-nonce consent driver. Requires readiness child exit
/// before starting every consent child, checks policy freshness, drives the selected
/// consent surface, binds consent verification to the actual consent child's handoff
/// origin (and exact signed origin on signed surfaces), and verifies durable delivered
/// consent without seeding records.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn deliver_consent_for_caller_nonce(
    surface: &ConsentSurface,
    profile_name: &str,
    profile: &Profile,
    pending_path: &Path,
    target: &ConsentTarget<'_>,
    expected_signed_origin: Option<&str>,
    expected_rp_id: &str,
    env: &dyn Environment,
    context: &ChildContext<'_>,
    adapter: &dyn Adapter,
    readiness: &dyn ReadinessRunner,
    driver: &impl BrowserSessionDriver,
) -> Result<
    (
        ReadinessObservation,
        PageConsentObservation,
        VerifiedConsent,
    ),
    Refusal,
> {
    let (ready, permit) = acquire_readiness_permit(readiness, context, profile_name, env).await?;
    let policy = driver.check_policy_fresh(profile, profile_name).await?;
    let observed = driver
        .drive_consent(
            permit,
            surface,
            profile_name,
            profile,
            &policy,
            pending_path,
            target,
            expected_signed_origin,
            adapter,
            context,
            readiness,
            env,
        )
        .await?;
    observed.validate(expected_signed_origin, expected_rp_id)?;
    let bound_target = ConsentTarget {
        expected_origin: &observed.handoff_origin,
        ..*target
    };
    let verified = consent::verify_delivered_consent(
        profile,
        profile_name,
        pending_path,
        &policy,
        &bound_target,
    )?;
    Ok((ready, observed, verified))
}

/// Strictly sanitized evidence record of one browser-origin attempt.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BrowserEvidence {
    pub(crate) evidence: String,
    pub(crate) revision: String,
    pub(crate) mainnet_write: bool,
    pub(crate) configuration: String,
    pub(crate) environment: String,
    pub(crate) attempt_id: String,
    pub(crate) chain: String,
    pub(crate) backend: String,
    pub(crate) authenticator_mode: String,
    pub(crate) route_mode: String,
    pub(crate) route_evidence: String,
    pub(crate) enrollment_surface: String,
    pub(crate) chromium_version: String,
    pub(crate) origin: String,
    pub(crate) rp_id: String,
    pub(crate) cert_spki_sha256: String,
    pub(crate) credential_fingerprint: String,
    pub(crate) audit_path_digest: String,
    pub(crate) audit_anchored_count: u64,
    pub(crate) payment: ProvenPayment,
    pub(crate) stages: serde_json::Value,
    pub(crate) cleanup: String,
}

impl BrowserEvidence {
    /// Rejects incomplete stages, wrong authenticator/route labels, or failed cleanup.
    pub(crate) fn validate_complete(&self) -> Result<(), Refusal> {
        let required_stages = [
            "prerequisites",
            "local_control",
            "local_inbox_consent",
            "local_oneshot_consent",
            "trust_and_admission",
            "enrollment_failures",
            "signed_enrollment",
            "provisioning",
            "readiness",
            "live_header_probes",
            "isolated_controls",
            "signed_inbox_consent",
            "signed_oneshot_consent",
            "queued_delivery_recovery",
            "reject_and_cancel",
            "assertion_reuse",
            "payment",
            "stale_listener",
            "post_change_readiness",
        ];
        let all_passed = required_stages
            .iter()
            .all(|stage| self.stages[stage] == "passed");
        if !all_passed
            || self.chain != "stellar:testnet"
            || self.backend != "platform"
            || self.authenticator_mode != AUTHENTICATOR_MODE
            || self.route_mode != ROUTE_MODE
            || self.route_evidence != ROUTE_EVIDENCE
            || self.enrollment_surface != ENROLLMENT_SURFACE
            || self.cleanup != "passed"
            || self.credential_fingerprint.len() != 64
            || self.audit_path_digest.len() != 64
            || !stellar_agent_core::hex::is_lower_hex(&self.payment.tx_hash, 64)
            || self.payment.ledger == 0
        {
            return Err(refused("evidence", "incomplete_or_invalid"));
        }
        Ok(())
    }
}

/// Checks whether `text` discloses any sentinel secret in raw, base64, URL-safe base64,
/// hex, or JSON-escaped form.
pub(crate) fn contains_secret_or_encoded(text: &str, sentinels: &[&str]) -> bool {
    for sentinel in sentinels {
        if sentinel.is_empty() {
            continue;
        }
        let bytes = sentinel.as_bytes();
        let forms = [
            (*sentinel).to_owned(),
            STANDARD.encode(bytes),
            URL_SAFE_NO_PAD.encode(bytes),
            hex::encode(bytes),
            hex::encode_upper(bytes),
            serde_json::to_string(sentinel)
                .unwrap_or_default()
                .trim_matches('"')
                .to_owned(),
        ];
        if forms
            .iter()
            .any(|form| !form.is_empty() && text.contains(form))
        {
            return true;
        }
    }
    false
}

/// Runs one complete isolated browser-origin acceptance attempt inside a fresh owned home.
/// Enforces stop/join before deleting owned keyring entries, TLS material, or state.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_attempt(
    env: &impl Environment,
    factory: &impl ClientFactory,
    adapter: &impl Adapter,
    host: &impl HostPrerequisites,
    readiness: &impl ReadinessRunner,
    driver: &impl BrowserSessionDriver,
    binary: PathBuf,
    live_feature: bool,
    home: &Path,
    tls_files: TlsFiles,
    optional_ca: Option<&[u8]>,
    route: &Route,
) -> Result<BrowserEvidence, AttemptFailure> {
    let (mut inputs, credentials, revision) =
        platform::prepare_for_browser(env, factory, binary, live_feature, Some(route.pin()))
            .await?;
    let host_facts = validate_host_prerequisites(host, env, optional_ca)?;
    let session = env
        .get("DBUS_SESSION_BUS_ADDRESS")
        .map(Zeroizing::new)
        .map_err(|_| refused("session", "missing_or_non_unicode"))?;
    if session.trim().is_empty() {
        return Err(refused("session", "empty").into());
    }
    if std::env::var_os("STELLAR_AGENT_HOME").as_deref() != Some(home.as_os_str()) {
        return Err(refused("home", "isolated_environment_required").into());
    }
    let tls_name = tls_files
        .directory()
        .parent()
        .filter(|parent| *parent == home)
        .and_then(|_| tls_files.directory().file_name())
        .map(std::ffi::OsStr::to_os_string);
    let fresh = std::fs::read_dir(home)
        .map_err(|_| refused("home", "unavailable"))?
        .try_fold(true, |fresh, item| {
            item.map(|item| {
                let name = item.file_name();
                fresh
                    && (name == stellar_agent_test_support::sandbox::MARKER
                        || tls_name.as_deref() == Some(name.as_os_str()))
            })
        })
        .map_err(|_| refused("home", "unavailable"))?;
    if !fresh
        || !home
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file()
    {
        return Err(refused("home", "fresh_required").into());
    }
    if adapter.cancelled() {
        return Err(refused("attempt", "cancelled").into());
    }
    let secrets = platform::Secrets::new(adapter.generate_identities()?, credentials)?;
    adapter.initialize()?;

    let attempt_id = uuid::Uuid::new_v4().simple().to_string();
    let local_name = format!("{}-local-{attempt_id}", inputs.prefix());
    let signed_name = format!("{}-signed-{attempt_id}", inputs.prefix());
    let mut owned = OwnedEntries::new();

    let work = async {
        platform::roundtrip(&mut owned, &signed_name)?;
        let binary_path = inputs.binary.clone();
        let context = ChildContext {
            binary: &binary_path,
            home,
            session: &session,
        };
        let call = |stage, args: Vec<String>, seed, input| {
            adapter.invoke(&context, stage, &args, seed, input)
        };
        call("child_build", vec!["--version".into()], None, None)?;

        // Stage 1: separate local-control enrollment, provisioning, readiness, and consent.
        let local_enrolled = driver.enroll_local_control(&local_name).await?;
        if local_enrolled.mode != EnrollmentMode::LocalControl
            || local_enrolled.rp_id != MAINNET_APPROVAL_RP_ID
            || local_enrolled.entry_surface != ENROLLMENT_SURFACE
            || local_enrolled.authenticator_mode != AUTHENTICATOR_MODE
        {
            return Err(refused("local_enrollment", "invalid"));
        }
        let local_inputs = inputs.local_control_copy(local_enrolled.credential.clone())?;
        call(
            "local_init",
            local_inputs.init_args(&local_name),
            None,
            None,
        )?;
        let local_fragment = local_inputs.oracle_fragment();
        call(
            "local_oracle",
            ["profile", "apply-fragment", "--profile", &local_name]
                .map(str::to_owned)
                .into(),
            None,
            Some(&local_fragment),
        )?;
        let profile_dir =
            loader::default_profile_dir().map_err(|_| refused("profile", "directory"))?;
        let local_profile = platform::merge_and_load(
            &profile_dir.join(format!("{local_name}.toml")),
            &local_name,
            &local_inputs,
        )?;
        for coordinate in
            platform::coordinates(&local_profile, &local_name, secrets.signer_public())
        {
            owned.register(coordinate)?;
        }
        let policy_dir =
            loader::default_policy_dir().map_err(|_| refused("policy", "directory"))?;
        let local_policy_path = policy_dir.join(format!("{local_name}.toml"));
        let mut local_body: toml_edit::DocumentMut = std::fs::read_to_string(&local_policy_path)
            .map_err(|_| refused("policy", "read_failed"))?
            .parse()
            .map_err(|_| refused("policy", "parse_failed"))?;
        local_inputs.configure_policy(&mut local_body)?;
        std::fs::write(&local_policy_path, local_body.to_string())
            .map_err(|_| refused("policy", "write_failed"))?;
        platform::provision(&local_inputs, &secrets, &local_name, &context, adapter)?;
        let local_profile = platform::load_configured(&local_name, &local_inputs, true)?;
        let local_policy = driver
            .check_policy_fresh(&local_profile, &local_name)
            .await?;
        verify_installed_policy_bindings(&local_policy, &local_enrolled.credential, None)?;
        let approval_dir = home.join("approvals");
        let local_pending_path = approval_dir.join(format!("{local_name}.toml"));
        let local_cred_id = local_enrolled.credential.credential_id_b64url();

        // Stage 1a: local inbox consent bound to the inbox consent child's handoff origin.
        let local_inbox_subject = driver
            .seed_payment(
                &local_name,
                &local_profile,
                &local_policy,
                &local_pending_path,
                true,
            )
            .await?;
        let local_inbox_target = local_inbox_subject.target("", None, &local_cred_id);
        let (_, _, local_inbox_verified) = deliver_consent_for_caller_nonce(
            &ConsentSurface::LocalInbox,
            &local_name,
            &local_profile,
            &local_pending_path,
            &local_inbox_target,
            None,
            MAINNET_APPROVAL_RP_ID,
            env,
            &context,
            adapter,
            readiness,
            driver,
        )
        .await?;
        if !local_inbox_verified.delivered || local_inbox_verified.subject_kind != "intent_digest" {
            return Err(refused("local_inbox_consent", "invalid"));
        }

        // Stage 1b: local one-shot consent bound to the one-shot consent child's handoff origin.
        let local_policy = driver
            .check_policy_fresh(&local_profile, &local_name)
            .await?;
        let local_subject = driver
            .seed_payment(
                &local_name,
                &local_profile,
                &local_policy,
                &local_pending_path,
                true,
            )
            .await?;
        let local_target = local_subject.target("", None, &local_cred_id);
        let (_, _, local_verified) = deliver_consent_for_caller_nonce(
            &ConsentSurface::LocalOneShot {
                nonce: local_subject.entry.approval_nonce.clone(),
            },
            &local_name,
            &local_profile,
            &local_pending_path,
            &local_target,
            None,
            MAINNET_APPROVAL_RP_ID,
            env,
            &context,
            adapter,
            readiness,
            driver,
        )
        .await?;
        if !local_verified.delivered {
            return Err(refused("local_consent", "not_delivered"));
        }
        if adapter.cancelled() {
            return Err(refused("attempt", "cancelled"));
        }

        // Stage 2: signed-origin profile initialization + runner-local TLS configuration.
        call("init", inputs.init_args(&signed_name), None, None)?;
        let signed_fragment = inputs.oracle_fragment();
        call(
            "oracle_configuration",
            ["profile", "apply-fragment", "--profile", &signed_name]
                .map(str::to_owned)
                .into(),
            None,
            Some(&signed_fragment),
        )?;
        let signed_profile_path = profile_dir.join(format!("{signed_name}.toml"));
        let mut signed_profile =
            platform::merge_and_load(&signed_profile_path, &signed_name, &inputs)?;
        tls_files.configure(&mut signed_profile, route)?;
        let signed_raw = toml::to_string_pretty(&signed_profile)
            .map_err(|_| refused("profile", "serialize_failed"))?;
        std::fs::write(&signed_profile_path, signed_raw)
            .map_err(|_| refused("profile", "write_failed"))?;
        let signed_profile = platform::load_configured(&signed_name, &inputs, false)?;
        for coordinate in
            platform::coordinates(&signed_profile, &signed_name, secrets.signer_public())
        {
            owned.register(coordinate)?;
        }

        // Stage 3: trust/admission controls & enrollment failures before signing.
        let trust_report = driver
            .verify_trust_and_admission(
                &signed_name,
                &signed_profile,
                route,
                &tls_files,
                &host_facts.trust,
            )
            .await?;
        trust_report.validate()?;
        let enroll_failures = driver
            .verify_enrollment_failures(&signed_name, &signed_profile, route, &tls_files)
            .await?;
        enroll_failures.validate()?;

        // Stage 4: browser enrollment before signing -> provision -> verified policy readback.
        let (signed_enrolled, signed_profile, signed_policy) = supply_browser_credential(
            &mut inputs,
            &secrets,
            &signed_name,
            &signed_profile,
            route,
            &tls_files,
            Some(&local_cred_id),
            &context,
            adapter,
            driver,
        )
        .await?;
        let pin_hex = route.pin_hex();
        let signed_pending_path = approval_dir.join(format!("{signed_name}.toml"));

        // Stage 5: readiness child + live foreign-header probes + isolated browser/NSS controls.
        let (initial_ready, header_permit) =
            acquire_readiness_permit(readiness, &context, &signed_name, env).await?;
        let header_probes = driver
            .probe_live_headers(
                header_permit,
                &signed_name,
                &signed_profile,
                route,
                &host_facts.trust,
                adapter,
                &context,
            )
            .await?;
        if !header_probes.observed_spki_matches_pin
            || header_probes.foreign_host_status != 421
            || header_probes.foreign_origin_status != 403
            || header_probes.forwarded_host_status != 421
        {
            return Err(refused("live_header_probes", "refusal_missing"));
        }
        let isolated = driver
            .verify_isolated_controls(route, &signed_policy)
            .await?;
        isolated.validate(&signed_policy)?;
        if adapter.cancelled() {
            return Err(refused("attempt", "cancelled"));
        }

        // Stage 6: signed inbox consent (canonical intent) + signed one-shot consent (envelope).
        let signed_policy = driver
            .check_policy_fresh(&signed_profile, &signed_name)
            .await?;
        let canonical_subject = driver
            .seed_payment(
                &signed_name,
                &signed_profile,
                &signed_policy,
                &signed_pending_path,
                true,
            )
            .await?;
        let signed_cred_id = signed_enrolled.credential.credential_id_b64url();
        let canonical_target =
            canonical_subject.target(route.origin.as_str(), Some(&pin_hex), &signed_cred_id);
        let (_, _, inbox_verified) = deliver_consent_for_caller_nonce(
            &ConsentSurface::SignedInbox,
            &signed_name,
            &signed_profile,
            &signed_pending_path,
            &canonical_target,
            Some(route.origin.as_str()),
            route.origin.rp_id(),
            env,
            &context,
            adapter,
            readiness,
            driver,
        )
        .await?;
        if !inbox_verified.delivered || inbox_verified.subject_kind != "intent_digest" {
            return Err(refused("signed_inbox_consent", "invalid"));
        }

        let signed_policy = driver
            .check_policy_fresh(&signed_profile, &signed_name)
            .await?;
        let envelope_subject = driver
            .seed_payment(
                &signed_name,
                &signed_profile,
                &signed_policy,
                &signed_pending_path,
                false,
            )
            .await?;
        let envelope_target =
            envelope_subject.target(route.origin.as_str(), Some(&pin_hex), &signed_cred_id);
        let (_, _, oneshot_verified) = deliver_consent_for_caller_nonce(
            &ConsentSurface::SignedOneShot {
                nonce: envelope_subject.entry.approval_nonce.clone(),
            },
            &signed_name,
            &signed_profile,
            &signed_pending_path,
            &envelope_target,
            Some(route.origin.as_str()),
            route.origin.rp_id(),
            env,
            &context,
            adapter,
            readiness,
            driver,
        )
        .await?;
        if !oneshot_verified.delivered || oneshot_verified.subject_kind != "envelope_text" {
            return Err(refused("signed_oneshot_consent", "invalid"));
        }

        // Stage 7: queued contention + post-verification delivery failure & once-only recovery.
        let signed_policy = driver
            .check_policy_fresh(&signed_profile, &signed_name)
            .await?;
        let queued_subject = driver
            .seed_payment(
                &signed_name,
                &signed_profile,
                &signed_policy,
                &signed_pending_path,
                true,
            )
            .await?;
        let queued_target =
            queued_subject.target(route.origin.as_str(), Some(&pin_hex), &signed_cred_id);
        let queued_recovery = driver
            .verify_queued_recovery(
                &signed_name,
                &signed_profile,
                &signed_policy,
                &signed_pending_path,
                &queued_target,
                adapter,
                &context,
                readiness,
                env,
            )
            .await?;
        if !queued_recovery.refused_while_held
            || !queued_recovery.partial_queued_state_observed
            || !queued_recovery.recovered.delivered
            || !queued_recovery.repeat_matches_identity
        {
            return Err(refused("queued_delivery_recovery", "incomplete"));
        }

        // Stage 8: mandatory rejection controls & post-change readiness reacquisition.
        let signed_policy = driver
            .check_policy_fresh(&signed_profile, &signed_name)
            .await?;
        let reject_report = driver
            .verify_reject_and_cancel(
                &signed_name,
                &signed_profile,
                &signed_policy,
                &signed_pending_path,
                adapter,
                &context,
                readiness,
                env,
            )
            .await?;
        reject_report.validate()?;

        let reuse_report = driver
            .verify_assertion_reuse(
                &signed_name,
                &signed_profile,
                &signed_policy,
                route,
                &signed_pending_path,
                adapter,
                &context,
                readiness,
                env,
            )
            .await?;
        reuse_report.validate()?;

        // Stage 9: one real payment, before the stale-listener stage signs the policy again.
        let payment = driver
            .verify_payment(
                &signed_name,
                &signed_profile,
                ExpectedPayment {
                    business_id: "acceptance-payment",
                    source: secrets.signer_public(),
                    destination: secrets.owner_public(),
                    amount_stroops: inputs.payment_stroops()?,
                },
                route,
                &signed_cred_id,
                &signed_pending_path,
                adapter,
                &context,
                readiness,
                env,
            )
            .await?;

        let stale_report = driver
            .verify_stale_listener(
                &signed_name,
                &signed_profile,
                &inputs,
                &secrets,
                route,
                &tls_files,
                &signed_pending_path,
                adapter,
                &context,
                readiness,
                env,
            )
            .await?;
        stale_report.validate()?;

        let final_ready = readiness
            .check_readiness(&context, &signed_name, env)
            .await?;
        if adapter.cancelled() {
            return Err(refused("attempt", "cancelled"));
        }

        Ok(BrowserEvidence {
            evidence: OFFLINE_EVIDENCE.to_owned(),
            revision: revision.as_str().to_owned(),
            mainnet_write: stellar_agent_core::build_info::MAINNET_WRITE,
            configuration: inputs.providers.configuration.clone(),
            environment: inputs.providers.environment.clone(),
            attempt_id,
            chain: "stellar:testnet".to_owned(),
            backend: "platform".to_owned(),
            authenticator_mode: AUTHENTICATOR_MODE.to_owned(),
            route_mode: ROUTE_MODE.to_owned(),
            route_evidence: ROUTE_EVIDENCE.to_owned(),
            enrollment_surface: ENROLLMENT_SURFACE.to_owned(),
            chromium_version: host_facts.chromium_version,
            origin: route.origin.as_str().to_owned(),
            rp_id: route.origin.rp_id().to_owned(),
            cert_spki_sha256: pin_hex,
            credential_fingerprint: credential_fingerprint(&signed_cred_id),
            audit_path_digest: final_ready.audit_path_digest,
            audit_anchored_count: final_ready.audit_anchored_count,
            payment,
            stages: serde_json::json!({
                "prerequisites": "passed",
                "local_control": "passed",
                "local_inbox_consent": "passed",
                "local_oneshot_consent": "passed",
                "trust_and_admission": "passed",
                "enrollment_failures": "passed",
                "signed_enrollment": "passed",
                "provisioning": "passed",
                "readiness": initial_ready.readiness,
                "live_header_probes": "passed",
                "isolated_controls": "passed",
                "signed_inbox_consent": "passed",
                "signed_oneshot_consent": "passed",
                "queued_delivery_recovery": "passed",
                "reject_and_cancel": "passed",
                "assertion_reuse": "passed",
                "payment": "passed",
                "stale_listener": "passed",
                "post_change_readiness": final_ready.readiness,
            }),
            cleanup: "pending".to_owned(),
        })
    };

    let mut work = Box::pin(work);
    let result = std::future::poll_fn(|cx| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Future::poll(work.as_mut(), cx)
        })) {
            Ok(poll) => poll,
            // A stage panic is a primary failure; only a termination or cleanup failure retains state.
            Err(_) => std::task::Poll::Ready(Err(refused("attempt", "unwind"))),
        }
    })
    .await;
    drop(work);

    // Stop and join every browser, listener, and child BEFORE deleting owned state.
    let driver_cleanup = driver.stop_and_cleanup().await;
    let earlier_cleanup_failed = result.as_ref().is_err_and(|error| error.cleanup_failed);
    let (keyring_cleanup, tls_cleanup) = if driver_cleanup.is_ok() && !earlier_cleanup_failed {
        let keyring_cleanup = owned.cleanup();
        let tls_cleanup = if keyring_cleanup.is_ok() {
            tls_files.close()
        } else {
            owned.retain_on_failed_termination();
            tls_files.retain_on_failed_termination();
            Ok(())
        };
        (keyring_cleanup, tls_cleanup)
    } else {
        // A termination or cleanup failed: retain owned state and fail finalization.
        owned.retain_on_failed_termination();
        tls_files.retain_on_failed_termination();
        (Ok(()), Ok(()))
    };
    let cleanup_error = driver_cleanup
        .err()
        .or(keyring_cleanup.err())
        .or(tls_cleanup.err());

    match (result, cleanup_error) {
        (Ok(mut evidence), None) => {
            evidence.cleanup = "passed".to_owned();
            if let Err(error) = evidence.validate_complete() {
                return Err(error.into());
            }
            Ok(evidence)
        }
        (Err(error), None) => Err(error.into()),
        (Ok(_), Some(error)) => {
            let mut failure = AttemptFailure::from(error);
            failure.cleanup_failed = true;
            Err(failure)
        }
        (Err(primary), Some(_)) => {
            let mut failure = AttemptFailure::from(primary);
            failure.cleanup_failed = true;
            Err(failure)
        }
    }
}

/// Parent/worker/readiness-child dispatcher for the live gated browser-origin target.
pub(crate) async fn entry<D, F>(
    env: &impl Environment,
    factory: &impl ClientFactory,
    adapter: &impl Adapter,
    host: &impl HostPrerequisites,
    cargo_binary: &Path,
    live_feature: bool,
    build_driver: F,
) -> Result<serde_json::Value, EntryFailure>
where
    D: BrowserSessionDriver,
    F: FnOnce(PathBuf, PathBuf, Option<PathBuf>, AttemptPaths) -> D,
{
    if env.present(READINESS_CHILD) {
        return run_readiness_child_branch(env, adapter, cargo_binary, live_feature).await;
    }
    let binary = platform::selected_binary_for(env, cargo_binary, platform::BROWSER_HARNESS)?;
    if let Ok(mode) = env.get(WORKER) {
        let pin = super::ephemeral::handed_pin(env)?;
        #[cfg(unix)]
        let chromium_tmp = AttemptPaths::chromium_tmp_from_env(env)?;
        if mode == "validate-only" {
            let inputs = Inputs::read_for_browser(env, binary, live_feature, pin)?;
            let route = Route::validate_for_platform(&inputs)?;
            let tls_dir = PathBuf::from(required(env, TLS_DIR, "tls_directory")?.as_str());
            let (_, ca) = TlsFiles::open_worker_files(&tls_dir, &route.pin(), env)?;
            platform::preflight_bound(env, factory, &inputs).await?;
            let _ = validate_host_prerequisites(host, env, ca.as_deref().map(Vec::as_slice))?;
            return Ok(serde_json::json!({"evidence": "browser-prerequisites-validated"}));
        }
        if mode != "fresh-owned-home" {
            return Err(refused("worker", "invalid").into());
        }
        let home = std::env::var_os("STELLAR_AGENT_HOME")
            .map(PathBuf::from)
            .ok_or_else(|| refused("home", "missing"))?;
        let attempt_root = env
            .get(ATTEMPT_ROOT)
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.clone());
        let attempt_paths = AttemptPaths::from_attempt_root(&attempt_root, &home)?;
        #[cfg(unix)]
        let attempt_paths = {
            let mut paths = attempt_paths;
            paths.chromium_tmp = Some(chromium_tmp);
            paths
        };
        let tls_dir = PathBuf::from(required(env, TLS_DIR, "tls_directory")?.as_str());
        let inputs = Inputs::read_for_browser(env, binary.clone(), live_feature, pin)?;
        let route = Route::validate_for_platform(&inputs)?;
        let (tls_files, ca) = TlsFiles::open_worker_files(&tls_dir, &route.pin(), env)?;
        let facts = validate_host_prerequisites(host, env, ca.as_deref().map(Vec::as_slice))?;
        let executable = std::env::current_exe()
            .map_err(|_| refused("readiness_child", "executable_missing"))?;
        let readiness = ChildReadinessRunner {
            executable,
            timeout: Duration::from_secs(120),
        };
        let driver = build_driver(
            facts.chromium_path,
            facts.certutil_path,
            tls_files.ca_path(),
            attempt_paths.clone(),
        );
        let attempt_result = run_attempt(
            env,
            factory,
            adapter,
            host,
            &readiness,
            &driver,
            binary,
            live_feature,
            attempt_paths.home(),
            tls_files,
            ca.as_deref().map(Vec::as_slice),
            &route,
        )
        .await;
        let runtime_cleanup = match &attempt_result {
            Err(failure) if failure.cleanup_failed => Ok(()),
            _ => attempt_paths.cleanup_runtime(),
        };
        let evidence = match (attempt_result, runtime_cleanup) {
            (Ok(evidence), Ok(())) => evidence,
            (Err(failure), Ok(())) => return Err(failure.into()),
            (Ok(_), Err(error)) => {
                let mut failure = EntryFailure::from(error);
                failure.cleanup_failed = true;
                return Err(failure);
            }
            (Err(mut primary), Err(_)) => {
                primary.cleanup_failed = true;
                return Err(primary.into());
            }
        };
        return serde_json::to_value(evidence)
            .map_err(|_| refused("evidence", "serialize_failed").into());
    }

    let (mut attempt_root, tls_files, route) =
        stage_attempt(env, factory, host, binary, live_feature).await?;
    let executable =
        std::env::current_exe().map_err(|_| refused("worker", "executable_missing"))?;
    let current_dir = std::env::current_dir().ok();
    let script = platform::attempt_runner(
        Path::new(env!("CARGO_MANIFEST_DIR")),
        current_dir.as_deref(),
    )?;
    let mut command = browser_session_command(
        &script,
        &executable,
        attempt_root.paths().home(),
        tls_files.directory(),
        attempt_root.paths(),
        &route.pin(),
        env,
    );

    let captured = platform::execute_worker(&mut command, attempt_root.paths().home(), || {
        adapter.cancelled()
    });
    let result: Result<serde_json::Value, EntryFailure> = (|| {
        let output = captured.map_err(|error| {
            let cleanup_failed = error.cleanup_failed;
            let mut failure = std::fs::read(attempt_root.paths().home().join("failure.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<EntryFailure>(&bytes).ok())
                .filter(|failure| {
                    [&failure.role, &failure.field, &failure.category]
                        .into_iter()
                        .all(|value| {
                            !value.is_empty()
                                && value.len() <= MAX_DIAGNOSTIC_CODE_BYTES
                                && value
                                    .bytes()
                                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
                        })
                })
                .unwrap_or_else(|| error.into());
            failure.cleanup_failed |= cleanup_failed;
            failure
        })?;
        let mut observations = String::from_utf8_lossy(&output)
            .lines()
            .filter_map(|line| {
                line.strip_prefix(OBSERVATION_PREFIX)
                    .and_then(|value| serde_json::from_str::<BrowserEvidence>(value).ok())
            })
            .collect::<Vec<_>>();
        if observations.len() != 1 {
            return Err(refused("worker", "observation_missing").into());
        }
        let observation = observations
            .pop()
            .ok_or_else(|| refused("worker", "observation_missing"))?;
        observation.validate_complete()?;
        serde_json::to_value(observation)
            .map_err(|_| refused("evidence", "serialize_failed").into())
    })();

    let session_cleanup_failed = attempt_root
        .paths()
        .root()
        .join("session-cleanup-failed")
        .exists();
    let result = if session_cleanup_failed {
        let mut failure = result
            .err()
            .unwrap_or_else(|| refused("session", "cleanup_failed").into());
        failure.cleanup_failed = true;
        Err(failure)
    } else {
        result
    };
    let worker_cleanup_failed = result.as_ref().is_err_and(|failure| failure.cleanup_failed);
    if worker_cleanup_failed {
        tls_files.retain_on_failed_termination();
        attempt_root.retain_on_failed_termination();
        return platform::check_worker_result(result, adapter.cancelled());
    }
    let tls_close = tls_files.close();
    let root_close = if tls_close.is_ok() {
        attempt_root.remove_now()
    } else {
        attempt_root.retain_on_failed_termination();
        Ok(())
    };
    if tls_close.is_err() || root_close.is_err() {
        let mut failure = result
            .err()
            .unwrap_or_else(|| refused("cleanup", "state_remains").into());
        failure.cleanup_failed = true;
        return Err(failure);
    }
    platform::check_worker_result(result, adapter.cancelled())
}

/// The parent checks public inputs and declared modes, then generates the CA,
/// leaf and pin in memory. Pin binding, policy validation, route and pair checks
/// precede provider preflight and host checks. Only then does it create the
/// attempt root and private TLS files; an earlier refusal leaves no root.
pub(crate) async fn stage_attempt(
    env: &impl Environment,
    factory: &impl ClientFactory,
    host: &impl HostPrerequisites,
    binary: PathBuf,
    live_feature: bool,
) -> Result<(OwnedAttemptRoot, TlsFiles, Route), Refusal> {
    let mut inputs = Inputs::read_public_for_browser(env, binary, live_feature)?;
    super::ephemeral::refuse_handed_pin(env)?;
    if inputs.origin_mode() != "signed" {
        return Err(refused("origin_mode", "signed_required"));
    }
    Route::validate_tls(&inputs.providers)?;
    let generated = super::ephemeral::GeneratedTls::generate(&super::ephemeral::origin_host(
        &inputs.providers.remote.origin,
    )?)?;
    inputs.bind_pin(Some(generated.pin()))?;
    let route = Route::validate_for_platform(&inputs)?;
    Pair::check(
        generated.leaf().chain_pem().as_bytes(),
        generated.leaf().key_pem.as_bytes(),
        Some(generated.leaf().issuer_pem.as_bytes()),
        &route.pin(),
    )?;
    platform::preflight_bound(env, factory, &inputs).await?;
    let _ = validate_host_prerequisites(host, env, Some(generated.leaf().issuer_pem.as_bytes()))?;
    let attempt_root = OwnedAttemptRoot::browser()?;
    let tls_files = TlsFiles::create(&attempt_root.tls_dir(), &generated)?;
    Ok((attempt_root, tls_files, route))
}
