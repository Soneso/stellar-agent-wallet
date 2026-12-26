//! Restricted submission under a real runtime toolset grant lease.
//!
//! Each case installs a toolset, records its grant, resolves the invocation
//! through the runtime's gated resolver and acquires the runtime lease. The
//! lease restricts a genuine checked payment through [`resolve_tx_sign`], or
//! [`resolve_canonical_tx_sign`] and the atomic canonical begin, and then the
//! shared submit workflow. A peer process tries grant insertion, grant
//! revocation, a forced reinstall and an uninstall at each stage, and reports
//! each refusal. The case bodies are generic: this module runs them on
//! protected Testnet in both builds, and `checked::restriction::tests` runs
//! them on Mainnet with `mainnet-write`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use super::shared_tests::{ORACLE_CODE, oracle_failure, signed, unique_name};
use super::*;
use crate::CheckedWriteContext;
use crate::checked::resolve::final_tests::{ClassicCase, audit, checked};
use crate::checked::resolve::{resolve_canonical_tx_sign, resolve_tx_sign};
use crate::checked::restriction::ToolsetRestriction;
use crate::operation_entry::{begin_canonical_attempt, begin_classic_attempt, next_attempt_link};
use crate::policy_state::{BusinessId, LookupOutcome, OperationRecorder};
use crate::submission_record::WalletSubmissionRecorder;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
use stellar_agent_core::approval::{
    ApprovalError, ApprovalKind, AttestationBinding, PendingApproval, PendingApprovalStore,
    TOOLSET_GRANT_DEFAULT_TTL_MS, ToolsetGrantStore,
};
use stellar_agent_core::profile::ProtectionRequirements;
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::profile::receipt::ReceiptStore;
use stellar_agent_core::protected::toolset_grant::{ToolsetGrantEvidence, ToolsetGrantFacts};
use stellar_agent_test_support::SubmissionEchoResponder;
use stellar_agent_toolsets_install::{ToolsetInstallError, lock_toolsets};
use stellar_agent_toolsets_runtime::{
    GatedInvokeParams, GatedResolveOutcome, GrantRecheckParams, PinKey, ToolsetGrantLease,
    ToolsetRuntimeError, acquire_toolset_grant_lease, record_first_invoke_grant,
    resolve_toolset_gated,
};
use wiremock::{
    Mock, Respond as _,
    matchers::{body_partial_json, method},
};

const TOOLSET: &str = "context-pay-toolset";
const ACTION: &str = "stellar_pay_commit";
const INSTALL_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const KEY: [u8; 32] = [0x42; 32];
const UID: &str = "1000";
/// A destination no case pays, for the peer's grant insertion.
const OTHER_DESTINATION: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
/// What a peer meets while the lease holds: every writer refuses busy, and
/// the grant store and installation bytes are unchanged.
const HELD: &str = "insert=busy revoke=busy reinstall=busy uninstall=busy unchanged=true";
/// What a peer meets once the lease dropped: every writer succeeds, and the
/// revocation removes the case's grant and the peer's own.
const ADMITTED: &str = "insert=ok revoke=2 reinstall=ok uninstall=ok";
/// A signed package of [`TOOLSET`] with the payment capabilities, which the
/// peer force-reinstalls.
const PACKAGE: &str = "H4sIAAAAAAACA+3SsU4DMQwG4Mx5iryAy5UrHW5E6obUgb6AyVlVpLskio1E3560EgywMCAW/m9xZMuxB8eSTd6MKl/ISllU7O50PD49H06bdXa/Yuj2u90tdl/jcL8dP9+3/HYcH/YuDO4PvKpx6+Pd/0REPvMqU4jfL8HPorGlaqnkKfTCKtmCiZpfxXhm48mHoCbLwo343MsUufJLWpIl0SloOmf66Kyt1KJC1jgrx+u3/rrAY5kvG+8AAAAAAAAAAAAAAAAAAAAAAADg594B5+fN7gAoAAA=";

const PEER_ROLE: &str = "LEASE_PEER_ROLE";
const PEER_ROOT: &str = "LEASE_PEER_ROOT";
const PEER_GRANTS: &str = "LEASE_PEER_GRANTS";
const PEER_PROFILE: &str = "LEASE_PEER_PROFILE";
const PEER_CHAIN: &str = "LEASE_PEER_CHAIN";

/// The checked context a case body builds for its chain.
pub(crate) type ContextFor<C> =
    fn(&ProtectedConsentFixture) -> Result<CheckedWriteContext<C>, WalletError>;

fn testnet(f: &ProtectedConsentFixture) -> Result<CheckedWriteContext<Testnet>, WalletError> {
    Ok(checked(f))
}

fn pin_key() -> PinKey {
    PinKey::from_bytes(zeroize::Zeroizing::new([0x5a; 32]))
}

fn now_ms() -> u64 {
    stellar_agent_core::timefmt::now_unix_ms().unwrap()
}

/// The account of `destination`, which is a G address or an M address of it.
fn base_account(destination: &str) -> String {
    match stellar_strkey::Strkey::from_string(destination).unwrap() {
        stellar_strkey::Strkey::MuxedAccountEd25519(muxed) => {
            stellar_strkey::ed25519::PublicKey(muxed.ed25519)
                .to_string()
                .as_str()
                .to_owned()
        }
        _ => destination.to_owned(),
    }
}

/// The M address of `destination`'s account with ID `id`.
fn muxed(destination: &str, id: u64) -> String {
    stellar_strkey::ed25519::MuxedAccount {
        ed25519: stellar_strkey::ed25519::PublicKey::from_string(&base_account(destination))
            .unwrap()
            .0,
        id,
    }
    .to_string()
    .as_str()
    .to_owned()
}

/// The invocation one runtime lease is resolved and acquired for.
#[derive(Clone, Debug)]
pub(crate) struct Scope {
    profile: String,
    chain: String,
    requirements: ProtectionRequirements,
    destination: String,
    asset: String,
    amount: i64,
}

impl Scope {
    /// The scope of `case`'s payment: its profile, chain and requirements,
    /// and the authoritative destination, asset and amount of its bytes.
    fn of<C: CheckedChain>(case: &ClassicCase<C>) -> Self {
        let args = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &case.rebuilt.unsigned_envelope_b64,
            ACTION,
        )
        .unwrap();
        Self {
            profile: case.context.profile_name().to_owned(),
            chain: case.context.chain().caip2_str().to_owned(),
            requirements: case.context.profile().protection_requirements(),
            destination: args["destination"].as_str().unwrap().to_owned(),
            asset: args["asset"].as_str().unwrap().to_owned(),
            amount: args["amount_stroops"].as_str().unwrap().parse().unwrap(),
        }
    }
}

/// An installed toolset and its grant store, in a directory of their own.
pub(crate) struct Toolset {
    _dir: tempfile::TempDir,
    root: PathBuf,
    grants: PathBuf,
}

impl Toolset {
    fn install() -> Self {
        let dir = tempfile::TempDir::new().unwrap();
        let root = dir.path().join("toolsets");
        let grants = dir.path().join("grants.toml");
        drop(lock_toolsets(&root).unwrap());
        stellar_agent_toolsets_install::write_toolset_for_test(
            &root,
            TOOLSET,
            &["sign-payment", "propose-transaction"],
            &[],
            "2026-06-02T00:00:00Z",
            INSTALL_ID,
            &pin_key(),
        )
        .unwrap();
        Self {
            _dir: dir,
            root,
            grants,
        }
    }

    /// Records a grant for `scope`'s account and asset, granted at
    /// `granted_at`, which ends one default lifetime later.
    fn grant(&self, scope: &Scope, granted_at: u64) {
        record_first_invoke_grant(
            &scope.profile,
            &stellar_agent_core::approval::fixtures::approval_nonce(),
            TOOLSET,
            INSTALL_ID,
            "1.0.0",
            &"0".repeat(64),
            "sign-payment",
            &base_account(&scope.destination),
            &scope.asset,
            0,
            i64::MAX,
            UID,
            granted_at,
            &KEY,
            &AttestationBinding::new(&scope.profile, &scope.chain),
            Some(self.grants.clone()),
        )
        .unwrap();
    }

    /// Resolves `scope` through the gated runtime resolver and acquires the
    /// runtime lease on the grant it finds.
    fn lease(&self, scope: &Scope) -> ToolsetGrantLease {
        let pin = pin_key();
        let binding = AttestationBinding::new(&scope.profile, &scope.chain);
        let GatedResolveOutcome::Resolved { grant, .. } =
            resolve_toolset_gated(&GatedInvokeParams {
                toolset_name: TOOLSET,
                action: ACTION,
                toolsets_root: &self.root,
                profile_name: &scope.profile,
                attestation_key: &KEY,
                attestation_binding: &binding,
                requirements: scope.requirements,
                authoritative_destination: &scope.destination,
                authoritative_asset: &scope.asset,
                authoritative_amount_stroops: scope.amount,
                now_unix_ms: now_ms(),
                process_uid: UID,
                pin_key: Some(&pin),
                approval_dir_override: Some(self.root.join("approvals")),
                grant_store_path_override: Some(self.grants.clone()),
            })
            .unwrap()
        else {
            panic!("the recorded grant covers {scope:?}")
        };
        acquire_toolset_grant_lease(
            &grant,
            &GrantRecheckParams {
                toolset_name: TOOLSET,
                action: ACTION,
                toolsets_root: &self.root,
                profile_name: &scope.profile,
                attestation_key: &KEY,
                attestation_binding: &binding,
                requirements: scope.requirements,
                authoritative_destination: &scope.destination,
                authoritative_asset: &scope.asset,
                authoritative_amount_stroops: scope.amount,
                pin_key: Some(&pin),
                grant_store_path_override: Some(self.grants.clone()),
            },
        )
        .unwrap()
    }

    /// Records a current grant for `scope` and leases it.
    fn granted_lease(&self, scope: &Scope) -> ToolsetGrantLease {
        self.grant(scope, now_ms());
        self.lease(scope)
    }
}

/// The facts of a lease, owned for comparison after the lease moved.
#[derive(Debug, PartialEq, Eq)]
struct Held {
    grant_id: String,
    end_ms: u64,
    digest: [u8; 32],
}

impl Held {
    fn of(facts: ToolsetGrantFacts<'_>) -> Self {
        Self {
            grant_id: facts.grant_id.to_owned(),
            end_ms: facts.expires_at_unix_ms,
            digest: facts.fact_digest(&facts.canonical_asset().unwrap()),
        }
    }
}

/// A runtime lease that counts its drops and runs `on_release` as it drops,
/// while its locks still hold.
struct Released {
    lease: ToolsetGrantLease,
    drops: Arc<AtomicUsize>,
    on_release: Box<dyn Fn() + Send + Sync>,
}

impl ToolsetGrantEvidence for Released {
    fn facts(&self) -> ToolsetGrantFacts<'_> {
        self.lease.facts()
    }

    fn requirements(&self) -> ProtectionRequirements {
        ToolsetGrantEvidence::requirements(&self.lease)
    }
}

impl Drop for Released {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
        (self.on_release)();
    }
}

/// The restriction owning `lease`, and the count of its drops.
fn released(
    lease: ToolsetGrantLease,
    on_release: impl Fn() + Send + Sync + 'static,
) -> (ToolsetRestriction, Arc<AtomicUsize>) {
    let drops = Arc::new(AtomicUsize::new(0));
    let restriction = ToolsetRestriction::new(Box::new(Released {
        lease,
        drops: Arc::clone(&drops),
        on_release: Box::new(on_release),
    }));
    (restriction, drops)
}

// ─────────────────────────────────────────────────────────────────────────────
// Writer peers
// ─────────────────────────────────────────────────────────────────────────────

/// Runs the writer peer role this process was started for, if any.
///
/// Every test that starts peers calls this first and returns when it is
/// true. The peer tries grant insertion, revocation, a forced reinstall and
/// an uninstall once each, prints what each met, and exits normally.
pub(crate) fn peer() -> bool {
    if std::env::var_os(PEER_ROLE).is_none() {
        return false;
    }
    let var = |name: &str| std::env::var(name).unwrap();
    let root = PathBuf::from(var(PEER_ROOT));
    let grants = PathBuf::from(var(PEER_GRANTS));
    let profile = var(PEER_PROFILE);
    let chain = var(PEER_CHAIN);
    let insert = match record_first_invoke_grant(
        &profile,
        &stellar_agent_core::approval::fixtures::approval_nonce(),
        TOOLSET,
        INSTALL_ID,
        "1.0.0",
        &"0".repeat(64),
        "sign-payment",
        OTHER_DESTINATION,
        "native",
        0,
        i64::MAX,
        UID,
        now_ms(),
        &KEY,
        &AttestationBinding::new(&profile, &chain),
        Some(grants.clone()),
    ) {
        Ok(_) => "ok".to_owned(),
        Err(ToolsetRuntimeError::CoordinationBusy) => "busy".to_owned(),
        Err(other) => format!("{other:?}"),
    };
    let revoke = match ToolsetGrantStore::open(grants, now_ms())
        .and_then(|mut store| store.revoke_toolset(TOOLSET))
    {
        Ok(revoked) => revoked.to_string(),
        Err(ApprovalError::WriterLocked) => "busy".to_owned(),
        Err(other) => format!("{other:?}"),
    };
    let install = |result: Result<(), ToolsetInstallError>| match result {
        Ok(()) => "ok".to_owned(),
        Err(ToolsetInstallError::Busy) => "busy".to_owned(),
        Err(other) => format!("{other:?}"),
    };
    let reinstall = install(reinstall(&root));
    let uninstall =
        install(lock_toolsets(&root).and_then(|lock| {
            stellar_agent_toolsets_install::uninstall_toolset(TOOLSET, &root, &lock)
        }));
    report(&format!(
        "insert={insert} revoke={revoke} reinstall={reinstall} uninstall={uninstall}"
    ));
    true
}

#[allow(clippy::print_stdout, reason = "the peer's report to its parent")]
fn report(line: &str) {
    println!("peer: {line}");
}

/// Force-reinstalls [`TOOLSET`] from [`PACKAGE`] under the exclusive root lock.
fn reinstall(root: &Path) -> Result<(), ToolsetInstallError> {
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;
    let lock = lock_toolsets(root)?;
    let package = base64::engine::general_purpose::STANDARD
        .decode(PACKAGE)
        .unwrap();
    let hash = stellar_agent_toolsets_install::sha256_hex_of(&package);
    let signer = ed25519_dalek::SigningKey::from_bytes(&[17; 32]);
    let publisher = signer.verifying_key().to_bytes();
    let signature = signer
        .sign(&stellar_agent_toolsets_install::signature::build_preimage(
            TOOLSET, "1.0.0", &hash,
        ))
        .to_bytes();
    std::fs::write(
        root.join("trust.txt"),
        stellar_strkey::ed25519::PublicKey(publisher)
            .to_string()
            .as_str(),
    )
    .unwrap();
    std::fs::write(root.join("auditor-trust.txt"), "").unwrap();
    stellar_agent_toolsets_install::install_toolset(
        TOOLSET,
        "1.0.0",
        &package,
        &hash,
        &signature,
        &publisher,
        root,
        &root.join("trust.txt"),
        None,
        &root.join("auditor-trust.txt"),
        &stellar_agent_toolsets_install::InstallOptions {
            force: true,
            override_attestation: true,
            ..Default::default()
        },
        &lock,
        &pin_key(),
    )
    .map(drop)
}

/// The writer peers of one toolset and what they met at each stage.
pub(crate) struct Writers {
    /// The full name of the running test, which each peer process runs.
    test: &'static str,
    root: PathBuf,
    grants: PathBuf,
    profile: String,
    chain: String,
    before: Vec<Vec<u8>>,
    seen: Mutex<Vec<(&'static str, String)>>,
}

impl Writers {
    fn new(test: &'static str, toolset: &Toolset, scope: &Scope) -> Arc<Self> {
        let mut writers = Self {
            test,
            root: toolset.root.clone(),
            grants: toolset.grants.clone(),
            profile: scope.profile.clone(),
            chain: scope.chain.clone(),
            before: Vec::new(),
            seen: Mutex::new(Vec::new()),
        };
        writers.before = writers.bytes();
        Arc::new(writers)
    }

    /// The installation's files, in name order, then the grant store.
    fn bytes(&self) -> Vec<Vec<u8>> {
        let mut files: Vec<PathBuf> = match std::fs::read_dir(self.root.join(TOOLSET)) {
            Ok(entries) => entries.map(|entry| entry.unwrap().path()).collect(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => panic!("cannot read the installation: {error}"),
        };
        files.sort();
        files.push(self.grants.clone());
        files
            .iter()
            .map(|file| std::fs::read(file).unwrap_or_default())
            .collect()
    }

    /// Runs one peer process to its normal exit and returns its report.
    fn run(&self) -> String {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", self.test, "--nocapture", "--test-threads=1"])
            .env(PEER_ROLE, "writers")
            .env(PEER_ROOT, &self.root)
            .env(PEER_GRANTS, &self.grants)
            .env(PEER_PROFILE, &self.profile)
            .env(PEER_CHAIN, &self.chain)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "peer failed: {stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        // The test harness prints the test's name on the report's line.
        stdout
            .lines()
            .find_map(|line| line.split_once("peer: ").map(|(_, report)| report))
            .unwrap_or_else(|| panic!("the peer ran no writer: {stdout}"))
            .to_owned()
    }

    /// Has a peer try every writer at `stage` and records what it met.
    fn attempt(&self, stage: &'static str) {
        let report = self.run();
        let unchanged = self.bytes() == self.before;
        self.seen
            .lock()
            .unwrap()
            .push((stage, format!("{report} unchanged={unchanged}")));
    }

    /// Every writer refused busy, with unchanged bytes, at exactly `stages`
    /// in order; a stage repeated in a row is one entry.
    fn assert_held(&self, stages: &[&str]) {
        let seen = self.seen.lock().unwrap().clone();
        let mut names: Vec<&str> = seen.iter().map(|(stage, _)| *stage).collect();
        names.dedup();
        assert_eq!(names, stages, "{seen:?}");
        for (stage, report) in &seen {
            assert_eq!(report, HELD, "{stage}");
        }
    }

    /// Every writer succeeds in a peer once the lease dropped.
    fn assert_admitted(&self) {
        assert_eq!(self.run(), ADMITTED, "after the lease dropped");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Recorder and endpoints
// ─────────────────────────────────────────────────────────────────────────────

/// The wallet recorder, trying the writers after the consumption and at the
/// entry and the end of the outcome report, with optional faults and pauses.
struct Probing<'a> {
    inner: WalletSubmissionRecorder<'a>,
    writers: Arc<Writers>,
    outcomes: Mutex<Vec<SubmissionOutcome>>,
    consumptions: AtomicUsize,
    /// Answers the consumption with a proof naming another envelope.
    tamper: bool,
    /// Refuses the record before consuming, as a persistence failure.
    refuse: bool,
    /// Waits this long after the consumption, before the send phase.
    after_consume: Duration,
    /// Pauses at the outcome's entry until released.
    pause_outcome: bool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    /// Pauses after `inner.outcome` completes, before `outcome` returns, until released.
    pause_after_inner: bool,
    tail_entered: tokio::sync::Notify,
    tail_release: tokio::sync::Notify,
    /// Runs after the inner outcome report, before the tail pause and last writer attempt.
    at_outcome_end: Option<Box<dyn Fn() + Send + Sync + 'a>>,
}

#[async_trait::async_trait]
impl SubmissionRecorder for Probing<'_> {
    async fn pre_send(&self, intent: &SubmissionIntent) -> Result<(), WalletError> {
        self.inner.pre_send(intent).await
    }

    async fn pre_send_authorized(
        &self,
        intent: &SubmissionIntent,
        grant: RecorderSubmitGrant,
    ) -> Result<AuthorizationConsumed, WalletError> {
        if self.refuse {
            return Err(WalletError::Submission(
                SubmissionError::RecordUnavailable {
                    detail: "the probe refuses the record".to_owned(),
                },
            ));
        }
        let proof = self.inner.pre_send_authorized(intent, grant).await?;
        self.consumptions.fetch_add(1, Ordering::SeqCst);
        self.writers.attempt("consumed");
        if !self.after_consume.is_zero() {
            tokio::time::sleep(self.after_consume).await;
        }
        if self.tamper {
            let mut envelope = *proof.envelope_hash();
            envelope[0] ^= 1;
            return Ok(AuthorizationConsumed::new(
                envelope,
                *proof.content_digest(),
                proof.authorization_id(),
            ));
        }
        Ok(proof)
    }

    async fn outcome(&self, intent: &SubmissionIntent, outcome: &SubmissionOutcome) {
        self.writers.attempt("outcome-entry");
        if self.pause_outcome {
            self.entered.notify_one();
            self.release.notified().await;
        }
        self.inner.outcome(intent, outcome).await;
        self.outcomes.lock().unwrap().push(outcome.clone());
        if let Some(at_end) = &self.at_outcome_end {
            at_end();
        }
        if self.pause_after_inner {
            self.tail_entered.notify_one();
            self.tail_release.notified().await;
        }
        self.writers.attempt("outcome-end");
    }
}

/// Begins the attempt of the consented operation of `case`, which its
/// authorization is linked to. Policy authority links none.
fn begin_approved<C: CheckedChain>(case: &ClassicCase<C>) {
    let Some(approval) = &case.approval else {
        return;
    };
    let writer = audit(&case.f).writer().clone();
    let looked_up = OperationRecorder::new(
        &case.store,
        case.f.profile(),
        &mut *writer.lock().unwrap(),
        "lease-approved",
    )
    .lookup(&BusinessId::parse(&approval.nonce).unwrap())
    .unwrap();
    let Some(LookupOutcome::Resumable(handle)) = looked_up else {
        panic!("the consented operation is resumable: {looked_up:?}")
    };
    begin_classic_attempt(
        &case.store,
        case.f.profile(),
        &writer,
        "lease-approved",
        &handle,
        &case.rebuilt.unsigned_envelope_b64,
    )
    .unwrap();
}

/// The probing wallet recorder of `case` for `auth`.
fn recorder<'a, C: CheckedChain>(
    case: &'a ClassicCase<C>,
    auth: &Authorization<C, TransactionUse>,
    writers: &Arc<Writers>,
) -> Probing<'a> {
    Probing {
        inner: WalletSubmissionRecorder::new_authorized(
            case.f.profile(),
            case.f.name(),
            "stellar_pay",
            Some(C::CHAIN.to_string()),
            stellar_agent_core::audit_log::PolicyDecision::Allow,
            vec![],
            auth,
            receipts(case),
            case.store.clone(),
            Some(audit(&case.f).writer().clone()),
            None,
            "submission",
            case.now,
        ),
        writers: Arc::clone(writers),
        outcomes: Mutex::new(Vec::new()),
        consumptions: AtomicUsize::new(0),
        tamper: false,
        refuse: false,
        after_consume: Duration::ZERO,
        pause_outcome: false,
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        pause_after_inner: false,
        tail_entered: tokio::sync::Notify::new(),
        tail_release: tokio::sync::Notify::new(),
        at_outcome_end: None,
    }
}

/// Runs `submit` to completion while observing the post-inner callback barrier:
/// after `inner.outcome` completes and while `Probing::outcome` stays
/// suspended before returning, checks `drops == 0` and runs a peer writer
/// attempt at `"outcome-tail"`, then releases the callback to finish.
#[allow(
    clippy::too_many_arguments,
    reason = "test driver forwarding the submit inputs and barrier observers"
)]
async fn submit_through_outcome_tail<C: CheckedChain>(
    case: &ClassicCase<C>,
    oracle: &StellarRpcClient,
    envelope: &str,
    timeout: Duration,
    rec: &Probing<'_>,
    writers: &Writers,
    drops: &AtomicUsize,
    auth: Authorization<C, TransactionUse>,
    what: &str,
) -> Result<SubmissionResult, WalletError>
where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    let mut future = Box::pin(submit(case, oracle, envelope, timeout, rec, auth));
    tokio::select! {
        result = &mut future => panic!("{what}: returned before hitting the post-inner outcome barrier: {result:?}"),
        () = rec.tail_entered.notified() => {
            assert_eq!(
                drops.load(Ordering::SeqCst),
                0,
                "{what}: the lease stays held after inner.outcome before the callback returns"
            );
            writers.attempt("outcome-tail");
            rec.tail_release.notify_one();
            future.await
        }
    }
}

fn receipts<C: CheckedChain>(case: &ClassicCase<C>) -> ReceiptStore {
    ReceiptStore::open_at(&case.f.home().join("receipts"), case.f.name()).unwrap()
}

/// The primary's answer to `sendTransaction`.
#[derive(Clone, Copy, Debug)]
enum SendAnswer {
    /// `PENDING`.
    Pending,
    /// `TRY_AGAIN_LATER` once, then `PENDING`.
    Retry,
    /// `TRY_AGAIN_LATER` on every attempt until the send retry policy exhausts.
    RetryExhausted,
    /// `ERROR` with a result.
    Error,
    /// An HTTP 503 transport failure with no RPC status body.
    TransportFailure,
    /// `PENDING`, after a delay.
    Late(Duration),
}

/// The oracle's answer to `getTransaction`.
#[derive(Clone, Copy, Debug)]
enum Oracle {
    /// `FAILED` for the requested hash with a failure result.
    Failed,
    /// The status for the requested hash, without a result.
    Status(&'static str),
    /// A body that is not JSON.
    Malformed,
    /// The usable `FAILED` answer, after a delay.
    Late(Duration),
}

/// Mounts the case's submission answers, each trying the writers before it
/// answers: the primary's send and confirmation, and the oracle's identity
/// and transaction lookup.
async fn answers<C: CheckedChain>(
    case: &ClassicCase<C>,
    writers: &Arc<Writers>,
    send: SendAnswer,
    poll: &'static str,
    oracle: Oracle,
    identity_delay: Duration,
) {
    let passphrase = C::CHAIN.network_passphrase();
    let sent = |status: &str| {
        json!({"hash": "", "status": status, "latestLedger": 100,
            "latestLedgerCloseTime": "1700000000", "errorResultXdr": "AAAAAAAAAGT////7AAAAAA=="})
    };
    if matches!(send, SendAnswer::Retry | SendAnswer::RetryExhausted) {
        let writers = Arc::clone(writers);
        let answer = sent("TRY_AGAIN_LATER");
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "sendTransaction"})))
            .respond_with(move |request: &wiremock::Request| {
                writers.attempt("send");
                SubmissionEchoResponder::new(answer.clone(), passphrase).respond(request)
            })
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&case._primary)
            .await;
    }
    let stage = if matches!(send, SendAnswer::Retry | SendAnswer::RetryExhausted) {
        "retry"
    } else {
        "send"
    };
    let probe = Arc::clone(writers);
    match send {
        SendAnswer::TransportFailure => {
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "sendTransaction"})))
                .respond_with(move |_request: &wiremock::Request| {
                    probe.attempt(stage);
                    wiremock::ResponseTemplate::new(503)
                })
                .with_priority(2)
                .mount(&case._primary)
                .await;
        }
        SendAnswer::Pending
        | SendAnswer::Retry
        | SendAnswer::RetryExhausted
        | SendAnswer::Error
        | SendAnswer::Late(_) => {
            let (status, delay) = match send {
                SendAnswer::Pending | SendAnswer::Retry => ("PENDING", Duration::ZERO),
                SendAnswer::RetryExhausted => ("TRY_AGAIN_LATER", Duration::ZERO),
                SendAnswer::Error => ("ERROR", Duration::ZERO),
                SendAnswer::Late(delay) => ("PENDING", delay),
                SendAnswer::TransportFailure => unreachable!(),
            };
            let answer = sent(status);
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "sendTransaction"})))
                .respond_with(move |request: &wiremock::Request| {
                    probe.attempt(stage);
                    SubmissionEchoResponder::new(answer.clone(), passphrase)
                        .respond(request)
                        .set_delay(delay)
                })
                .with_priority(2)
                .mount(&case._primary)
                .await;
        }
    }
    let confirmation = json!({"status": poll, "txHash": "", "ledger": 101,
        "createdAt": (case.now / 1000).to_string(),
        "resultXdr": (poll == "FAILED").then_some("AAAAAAAAAGT////7AAAAAA==")});
    let probe = Arc::clone(writers);
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "getTransaction"})))
        .respond_with(move |request: &wiremock::Request| {
            probe.attempt("poll");
            SubmissionEchoResponder::new(confirmation.clone(), passphrase).respond(request)
        })
        .with_priority(1)
        .mount(&case._primary)
        .await;
    let probe = Arc::clone(writers);
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "getNetwork"})))
        .respond_with(move |request: &wiremock::Request| {
            probe.attempt("oracle-identity");
            stellar_agent_test_support::EchoIdResponder::new(
                stellar_agent_test_support::signed_envelope::get_network_result(passphrase),
            )
            .respond(request)
            .set_delay(identity_delay)
        })
        .with_priority(1)
        .mount(&case._oracle)
        .await;
    let probe = Arc::clone(writers);
    let failed = json!({"status": "FAILED", "txHash": "", "ledger": 101,
        "createdAt": "1700000000", "resultXdr": oracle_failure()});
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "getTransaction"})))
        .respond_with(move |request: &wiremock::Request| {
            probe.attempt("oracle-lookup");
            match oracle {
                Oracle::Failed => {
                    SubmissionEchoResponder::new(failed.clone(), passphrase).respond(request)
                }
                Oracle::Status(status) => SubmissionEchoResponder::new(
                    json!({"status": status, "txHash": "", "ledger": 101,
                        "createdAt": "1700000000"}),
                    passphrase,
                )
                .respond(request),
                Oracle::Malformed => {
                    wiremock::ResponseTemplate::new(200).set_body_string("{not json")
                }
                Oracle::Late(delay) => SubmissionEchoResponder::new(failed.clone(), passphrase)
                    .respond(request)
                    .set_delay(delay),
            }
        })
        .with_priority(1)
        .mount(&case._oracle)
        .await;
}

/// Submits `envelope` under `auth` with the case's checked oracle.
async fn submit<C: CheckedChain>(
    case: &ClassicCase<C>,
    oracle: &StellarRpcClient,
    envelope: &str,
    timeout: Duration,
    rec: &dyn SubmissionRecorder,
    auth: Authorization<C, TransactionUse>,
) -> Result<SubmissionResult, WalletError>
where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    submit_authorized_transaction_and_wait(
        &case.client,
        Some(oracle),
        envelope,
        timeout,
        C::CHAIN.network_passphrase(),
        None,
        rec,
        case.consumer,
        SubmitGrant::Tx(auth),
    )
    .await
}

/// The receipt and the window reservation the submission recorded stand.
fn assert_exposure_retained<C: CheckedChain>(case: &ClassicCase<C>, what: &str) {
    assert_eq!(receipts(case).all().unwrap().len(), 1, "{what}: receipt");
    assert_eq!(
        case.store
            .pending_reservations(case.f.profile())
            .unwrap()
            .len(),
        1,
        "{what}: reservation"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Real lease through checked submission
// ─────────────────────────────────────────────────────────────────────────────

/// Native and issued payments to G, M0 and M(u64::MAX) destinations, each
/// through envelope or canonical resolution under a real runtime lease, plus
/// a genuinely approved restricted payment.
const PAYMENTS: [(bool, Option<u64>, bool, bool); 5] = [
    (false, None, false, false),
    (true, Some(0), true, false),
    (false, Some(u64::MAX), false, false),
    (true, None, true, false),
    (false, Some(42), false, true),
];

/// One real runtime lease restricts each payment of [`PAYMENTS`] from
/// acquisition through checked resolution, the canonical begin, the
/// consumption, the send, the confirmation and the outcome report, under both
/// policy allow and genuine operator approval authority. The authorization
/// owns the lease's own grant ID, fact digest and original end, and every
/// writer refuses busy at every stage, with unchanged bytes, until submission
/// returns.
pub(crate) async fn runtime_lease_cases<C: CheckedChain>(
    test: &'static str,
    context_for: ContextFor<C>,
) where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    for (credit, mux_id, canonical, approved) in PAYMENTS {
        let what =
            format!("credit={credit} mux={mux_id:?} canonical={canonical} approved={approved}");
        let case = if approved {
            ClassicCase::restricted_approved_payment(
                &unique_name("lease-checked"),
                credit,
                mux_id,
                context_for,
            )
            .await
            .unwrap()
        } else {
            ClassicCase::restricted_payment(
                &unique_name("lease-checked"),
                credit,
                mux_id,
                context_for,
            )
            .await
            .unwrap()
        };
        let toolset = Toolset::install();
        let scope = Scope::of(&case);
        if let Some(id) = mux_id {
            assert_eq!(scope.destination, muxed(&scope.destination, id), "{what}");
        } else {
            assert!(scope.destination.starts_with('G'), "{what}");
        }
        assert_eq!(
            stellar_agent_core::asset_id::CanonicalAsset::parse_payment_asset(&scope.asset)
                .unwrap()
                == stellar_agent_core::asset_id::CanonicalAsset::Native,
            !credit,
            "{what}: {}",
            scope.asset
        );
        let lease = toolset.granted_lease(&scope);
        let held = Held::of(lease.facts());
        let writers = Writers::new(test, &toolset, &scope);
        writers.attempt("leased");
        let mut stages = vec!["leased", "resolved"];
        let handle = canonical.then(|| case.open("lease-checked"));
        let authority = case.checked_authority();
        let operation = handle
            .as_ref()
            .map(next_attempt_link)
            .or_else(|| case.approval.as_ref().map(|approval| approval.operation));
        let mut request = case.request_with(&authority, operation);
        request.restriction = Some(ToolsetRestriction::new(Box::new(lease)));
        let auth = if let Some(handle) = &handle {
            let pending = resolve_canonical_tx_sign(request).await.unwrap();
            assert_eq!(
                pending.request().bindings.restriction,
                Some(held.digest),
                "{what}"
            );
            assert_eq!(
                pending.request().restriction_end_ms,
                Some(held.end_ms),
                "{what}"
            );
            writers.attempt("resolved");
            let (_, auth) = begin_canonical_attempt(
                &audit(&case.f).writer().clone(),
                "lease-checked",
                handle,
                &case.rebuilt.unsigned_envelope_b64,
                pending,
            )
            .unwrap();
            writers.attempt("begun");
            stages.push("begun");
            auth
        } else {
            let auth = resolve_tx_sign(request).await.unwrap();
            writers.attempt("resolved");
            begin_approved(&case);
            auth
        };
        if let Some(approval) = &case.approval {
            assert!(
                matches!(
                    &auth.header.authority,
                    crate::checked::authorization::AuthorityBinding::Approval(binding)
                        if binding.nonce == approval.nonce
                ),
                "{what}: minted under genuine approval authority"
            );
        } else {
            assert!(
                matches!(
                    &auth.header.authority,
                    crate::checked::authorization::AuthorityBinding::Policy(_)
                ),
                "{what}: minted under policy allow authority"
            );
        }
        let owned = auth
            .payload
            ._restriction
            .as_ref()
            .expect("the authorization owns the restriction");
        assert_eq!(Held::of(owned.facts()), held, "{what}");
        assert!(auth.header.expires_at_ms <= held.end_ms, "{what}");
        let rec = recorder(&case, &auth, &writers);
        answers(
            &case,
            &writers,
            SendAnswer::Pending,
            "SUCCESS",
            Oracle::Failed,
            Duration::ZERO,
        )
        .await;
        let envelope = signed(&case).await;
        let result = submit(
            &case,
            &case.checked_oracle(),
            &envelope,
            Duration::from_secs(30),
            &rec,
            auth,
        )
        .await;
        assert!(result.is_ok(), "{what}: {result:?}");
        assert!(
            matches!(
                rec.outcomes.lock().unwrap().as_slice(),
                [SubmissionOutcome::Success { .. }]
            ),
            "{what}"
        );
        assert_eq!(rec.consumptions.load(Ordering::SeqCst), 1, "{what}");
        assert_eq!(
            stellar_agent_test_support::rpc_request_count(&case._primary, "sendTransaction").await,
            1,
            "{what}"
        );
        stages.extend(["consumed", "send", "poll", "outcome-entry", "outcome-end"]);
        writers.assert_held(&stages);
        writers.assert_admitted();
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn runtime_lease_reaches_checked_payment_submission() {
    if peer() {
        return;
    }
    runtime_lease_cases(
        "submit::lease_tests::runtime_lease_reaches_checked_payment_submission",
        testnet,
    )
    .await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Writer exclusion through outcome completion
// ─────────────────────────────────────────────────────────────────────────────

/// What a submission outcome case expects.
enum Expect {
    /// Success.
    Success,
    /// The oracle's confirmed failure under its own code.
    Confirmed,
    /// The timeout shape, whose outcome report names `reason`.
    Unknown(&'static str),
}

/// One outcome case: the primary's send and confirmation answers, the
/// oracle's lookup answer and identity delay, the submit timeout, the
/// expected result, optional send-count check, and the stages after the
/// consumption.
struct OutcomeCase {
    name: &'static str,
    send: SendAnswer,
    poll: &'static str,
    oracle: Oracle,
    identity_delay: Duration,
    timeout: Duration,
    expect: Expect,
    expected_sends: Option<usize>,
    stages: &'static [&'static str],
}

const ORACLE_STAGES: &[&str] = &[
    "send",
    "poll",
    "oracle-identity",
    "oracle-lookup",
    "outcome-entry",
    "outcome-tail",
    "outcome-end",
];

fn outcome_cases() -> [OutcomeCase; 11] {
    let long = Duration::from_secs(30);
    [
        OutcomeCase {
            name: "success",
            send: SendAnswer::Pending,
            poll: "SUCCESS",
            oracle: Oracle::Failed,
            identity_delay: Duration::ZERO,
            timeout: long,
            expect: Expect::Success,
            expected_sends: Some(1),
            stages: &[
                "send",
                "poll",
                "outcome-entry",
                "outcome-tail",
                "outcome-end",
            ],
        },
        OutcomeCase {
            name: "retry",
            send: SendAnswer::Retry,
            poll: "SUCCESS",
            oracle: Oracle::Failed,
            identity_delay: Duration::ZERO,
            timeout: long,
            expect: Expect::Success,
            expected_sends: Some(2),
            stages: &[
                "send",
                "retry",
                "poll",
                "outcome-entry",
                "outcome-tail",
                "outcome-end",
            ],
        },
        OutcomeCase {
            name: "oracle-confirmed failure",
            send: SendAnswer::Pending,
            poll: "FAILED",
            oracle: Oracle::Failed,
            identity_delay: Duration::ZERO,
            timeout: long,
            expect: Expect::Confirmed,
            expected_sends: Some(1),
            stages: ORACLE_STAGES,
        },
        OutcomeCase {
            name: "oracle success",
            send: SendAnswer::Pending,
            poll: "FAILED",
            oracle: Oracle::Status("SUCCESS"),
            identity_delay: Duration::ZERO,
            timeout: long,
            expect: Expect::Unknown("the oracle reported \"SUCCESS\""),
            expected_sends: Some(1),
            stages: ORACLE_STAGES,
        },
        OutcomeCase {
            name: "oracle not found",
            send: SendAnswer::Pending,
            poll: "FAILED",
            oracle: Oracle::Status("NOT_FOUND"),
            identity_delay: Duration::ZERO,
            timeout: long,
            expect: Expect::Unknown("the oracle reported \"NOT_FOUND\""),
            expected_sends: Some(1),
            stages: ORACLE_STAGES,
        },
        OutcomeCase {
            name: "malformed oracle answer",
            send: SendAnswer::Pending,
            poll: "FAILED",
            oracle: Oracle::Malformed,
            identity_delay: Duration::ZERO,
            timeout: long,
            expect: Expect::Unknown("the oracle could not be read"),
            expected_sends: Some(1),
            stages: ORACLE_STAGES,
        },
        OutcomeCase {
            name: "missing oracle answer",
            send: SendAnswer::Pending,
            poll: "FAILED",
            oracle: Oracle::Late(Duration::from_secs(20)),
            identity_delay: Duration::ZERO,
            timeout: Duration::from_secs(8),
            expect: Expect::Unknown("the oracle did not answer before the submission deadline"),
            expected_sends: Some(1),
            stages: ORACLE_STAGES,
        },
        OutcomeCase {
            name: "send refusal",
            send: SendAnswer::Error,
            poll: "SUCCESS",
            oracle: Oracle::Failed,
            identity_delay: Duration::ZERO,
            timeout: long,
            expect: Expect::Unknown("which no independent answer confirms"),
            expected_sends: Some(1),
            stages: &["send", "outcome-entry", "outcome-tail", "outcome-end"],
        },
        OutcomeCase {
            name: "send transport failure",
            send: SendAnswer::TransportFailure,
            poll: "SUCCESS",
            oracle: Oracle::Failed,
            identity_delay: Duration::ZERO,
            timeout: long,
            expect: Expect::Unknown(
                "the send did not complete and the endpoint's answer is unknown",
            ),
            expected_sends: Some(1),
            stages: &["send", "outcome-entry", "outcome-tail", "outcome-end"],
        },
        OutcomeCase {
            name: "retry exhaustion",
            send: SendAnswer::RetryExhausted,
            poll: "SUCCESS",
            oracle: Oracle::Failed,
            identity_delay: Duration::ZERO,
            timeout: long,
            expect: Expect::Unknown(
                "the send did not complete and the endpoint's answer is unknown",
            ),
            expected_sends: Some(
                usize::try_from(RetryPolicy::default().max_attempts)
                    .expect("default retry attempts fit in usize"),
            ),
            stages: &[
                "send",
                "retry",
                "outcome-entry",
                "outcome-tail",
                "outcome-end",
            ],
        },
        OutcomeCase {
            name: "timeout",
            send: SendAnswer::Pending,
            poll: "NOT_FOUND",
            oracle: Oracle::Failed,
            identity_delay: Duration::ZERO,
            timeout: Duration::from_secs(5),
            expect: Expect::Unknown(""),
            expected_sends: Some(1),
            stages: &[
                "send",
                "poll",
                "outcome-entry",
                "outcome-tail",
                "outcome-end",
            ],
        },
    ]
}

/// For each case of [`outcome_cases`], a peer meets every writer busy, with
/// unchanged bytes, at the consumption, each send, retry and confirmation,
/// the oracle's identity and transaction lookup, outcome entry, a controlled
/// suspension after the inner recorder's outcome completes (`outcome-tail`),
/// and outcome end; the lease drops once on return and every writer succeeds
/// afterward.
pub(crate) async fn outcome_lease_cases<C: CheckedChain>(
    test: &'static str,
    context_for: ContextFor<C>,
) where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    for outcome in outcome_cases() {
        let what = outcome.name;
        let case = ClassicCase::restricted_payment(
            &unique_name("lease-outcome"),
            false,
            None,
            context_for,
        )
        .await
        .unwrap();
        let toolset = Toolset::install();
        let scope = Scope::of(&case);
        let (restriction, drops) = released(toolset.granted_lease(&scope), || {});
        let mut request = case.request(None);
        request.restriction = Some(restriction);
        let auth = resolve_tx_sign(request).await.unwrap();
        let writers = Writers::new(test, &toolset, &scope);
        let mut rec = recorder(&case, &auth, &writers);
        rec.pause_after_inner = true;
        answers(
            &case,
            &writers,
            outcome.send,
            outcome.poll,
            outcome.oracle,
            outcome.identity_delay,
        )
        .await;
        let envelope = signed(&case).await;
        let oracle = case.checked_oracle();
        let result = submit_through_outcome_tail(
            &case,
            &oracle,
            &envelope,
            outcome.timeout,
            &rec,
            &writers,
            &drops,
            auth,
            what,
        )
        .await;
        let outcomes = rec.outcomes.lock().unwrap().clone();
        match outcome.expect {
            Expect::Success => {
                assert!(result.is_ok(), "{what}: {result:?}");
                assert!(
                    matches!(outcomes.as_slice(), [SubmissionOutcome::Success { .. }]),
                    "{what}: {outcomes:?}"
                );
            }
            Expect::Confirmed => {
                assert_eq!(result.unwrap_err().code(), ORACLE_CODE, "{what}");
                assert!(
                    matches!(outcomes.as_slice(), [SubmissionOutcome::OnChainFailed { code }] if code == ORACLE_CODE),
                    "{what}: {outcomes:?}"
                );
            }
            Expect::Unknown(reason) => {
                assert_eq!(
                    result.unwrap_err().code(),
                    "submission.tx_timeout",
                    "{what}"
                );
                assert!(
                    matches!(outcomes.as_slice(),
                        [SubmissionOutcome::TransportAfterSend { error }] if error.contains(reason))
                        || (reason.is_empty()
                            && matches!(outcomes.as_slice(), [SubmissionOutcome::Timeout { .. }])),
                    "{what}: {outcomes:?}"
                );
                assert_exposure_retained(&case, what);
            }
        }
        if let Some(expected_sends) = outcome.expected_sends {
            assert_eq!(
                stellar_agent_test_support::rpc_request_count(&case._primary, "sendTransaction")
                    .await,
                expected_sends,
                "{what}: sendTransaction count"
            );
        }
        assert_eq!(rec.consumptions.load(Ordering::SeqCst), 1, "{what}");
        assert_eq!(drops.load(Ordering::SeqCst), 1, "{what}: one drop");
        let mut stages = vec!["consumed"];
        stages.extend(outcome.stages);
        writers.assert_held(&stages);
        writers.assert_admitted();
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn writers_stay_excluded_until_outcome_completion() {
    if peer() {
        return;
    }
    outcome_lease_cases(
        "submit::lease_tests::writers_stay_excluded_until_outcome_completion",
        testnet,
    )
    .await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Refusal and cancellation
// ─────────────────────────────────────────────────────────────────────────────

/// A restricted case of `context_for`, its toolset and writers, and its
/// authorization under a counted real lease.
async fn counted_case<C: CheckedChain>(
    test: &'static str,
    context_for: ContextFor<C>,
    end_ms: Option<u64>,
) -> (
    ClassicCase<C>,
    Toolset,
    Arc<Writers>,
    Authorization<C, TransactionUse>,
    Arc<AtomicUsize>,
) {
    let case =
        ClassicCase::restricted_payment(&unique_name("lease-refusal"), false, None, context_for)
            .await
            .unwrap();
    let toolset = Toolset::install();
    let scope = Scope::of(&case);
    toolset.grant(
        &scope,
        end_ms.map_or_else(now_ms, |end| end - TOOLSET_GRANT_DEFAULT_TTL_MS),
    );
    let (restriction, drops) = released(toolset.lease(&scope), || {});
    let mut request = case.request(None);
    request.restriction = Some(restriction);
    let auth = resolve_tx_sign(request).await.unwrap();
    let writers = Writers::new(test, &toolset, &scope);
    (case, toolset, writers, auth, drops)
}

/// Local refusals before and after the consumption, and cancellation while
/// the pre-send identity probe, pre-send signer-set read, send, oracle
/// identity probe, oracle transaction lookup, outcome entry, or suspended
/// post-inner outcome tail is awaited, each drop the real lease exactly once
/// on return or drop. A refusal before the record reports no outcome; a
/// cancellation invents none and keeps pre-consumption state unexposed or
/// post-consumption receipt and reservation intact. Every writer succeeds
/// afterward.
pub(crate) async fn refusal_lease_cases<C: CheckedChain>(
    test: &'static str,
    context_for: ContextFor<C>,
) where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    // The grant's original end passes before the submit gate.
    let now = crate::clock::now_ms().unwrap();
    let (case, _toolset, writers, auth, drops) =
        counted_case(test, context_for, Some(now + 40_000)).await;
    assert!(auth.header.expires_at_ms <= now + 40_000);
    let rec = recorder(&case, &auth, &writers);
    let envelope = signed(&case).await;
    let clock = crate::clock::set_now_ms_for_test(now + 40_000);
    let error = submit(
        &case,
        &case.checked_oracle(),
        &envelope,
        Duration::from_secs(30),
        &rec,
        auth,
    )
    .await
    .unwrap_err();
    clock.set(case.now);
    assert_eq!(error.code(), "network.protected_authorization_refused");
    local_refusal(&case, &rec, &drops, &writers, "grant end").await;

    // A persistence refusal of the record.
    let (case, _toolset, writers, auth, drops) = counted_case(test, context_for, None).await;
    let mut rec = recorder(&case, &auth, &writers);
    rec.refuse = true;
    let envelope = signed(&case).await;
    let error = submit(
        &case,
        &case.checked_oracle(),
        &envelope,
        Duration::from_secs(30),
        &rec,
        auth,
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), "submission.record_unavailable");
    local_refusal(&case, &rec, &drops, &writers, "record refusal").await;

    // A consumption proof naming another envelope: the outcome report runs
    // under the lease and nothing is sent.
    let (case, _toolset, writers, auth, drops) = counted_case(test, context_for, None).await;
    let mut rec = recorder(&case, &auth, &writers);
    rec.tamper = true;
    let envelope = signed(&case).await;
    let error = submit(
        &case,
        &case.checked_oracle(),
        &envelope,
        Duration::from_secs(30),
        &rec,
        auth,
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), "network.protected_authorization_refused");
    assert!(matches!(
        rec.outcomes.lock().unwrap().as_slice(),
        [SubmissionOutcome::Rejected { .. }]
    ));
    assert_eq!(
        stellar_agent_test_support::rpc_request_count(&case._primary, "sendTransaction").await,
        0
    );
    assert_eq!(drops.load(Ordering::SeqCst), 1, "proof mismatch");
    writers.assert_held(&["consumed", "outcome-entry", "outcome-end"]);
    writers.assert_admitted();

    // The first send's margin passes after the consumption: no send, and the
    // outcome report runs under the lease.
    let (case, _toolset, writers, auth, drops) = counted_case(test, context_for, None).await;
    let max_time_ms = case.rebuilt.max_time_s * 1000;
    let send_by_ms = max_time_ms - crate::checked::resolve::PROTECTED_SEND_MARGIN_SECONDS * 1000;
    assert!(send_by_ms - 1_000 < auth.header.expires_at_ms);
    let mut rec = recorder(&case, &auth, &writers);
    rec.after_consume = Duration::from_millis(1_500);
    let envelope = signed(&case).await;
    let clock = crate::clock::set_now_ms_for_test(send_by_ms - 1_000);
    let error = submit(
        &case,
        &case.checked_oracle(),
        &envelope,
        Duration::from_secs(30),
        &rec,
        auth,
    )
    .await
    .unwrap_err();
    clock.set(case.now);
    assert_eq!(error.code(), "network.protected_authorization_refused");
    assert!(matches!(
        rec.outcomes.lock().unwrap().as_slice(),
        [SubmissionOutcome::NotSent { .. }]
    ));
    assert_eq!(
        stellar_agent_test_support::rpc_request_count(&case._primary, "sendTransaction").await,
        0
    );
    assert_eq!(drops.load(Ordering::SeqCst), 1, "first-send margin");
    writers.assert_held(&["consumed", "outcome-entry", "outcome-end"]);
    writers.assert_admitted();

    // Cancellation while awaiting pre-send reads, send, oracle identity,
    // oracle transaction lookup, outcome entry, or a suspended post-inner
    // callback tail.
    for stage in [
        "pre-send-identity",
        "pre-send-signer",
        "send",
        "oracle-identity",
        "oracle-lookup",
        "outcome-entry",
        "outcome-tail",
    ] {
        let (case, _toolset, writers, auth, drops) = counted_case(test, context_for, None).await;
        let mut rec = recorder(&case, &auth, &writers);
        rec.pause_outcome = stage == "outcome-entry";
        rec.pause_after_inner = stage == "outcome-tail";
        let pre_send = matches!(stage, "pre-send-identity" | "pre-send-signer");
        if pre_send {
            let passphrase = C::CHAIN.network_passphrase();
            let id_delay = if stage == "pre-send-identity" {
                Duration::from_secs(60)
            } else {
                Duration::ZERO
            };
            let probe = Arc::clone(&writers);
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getNetwork"})))
                .respond_with(move |request: &wiremock::Request| {
                    probe.attempt("pre-send-identity");
                    stellar_agent_test_support::EchoIdResponder::new(
                        stellar_agent_test_support::signed_envelope::get_network_result(passphrase),
                    )
                    .respond(request)
                    .set_delay(id_delay)
                })
                .with_priority(1)
                .mount(&case._primary)
                .await;
            if stage == "pre-send-signer" {
                let probe = Arc::clone(&writers);
                Mock::given(method("POST"))
                    .and(body_partial_json(json!({"method": "getLedgerEntries"})))
                    .respond_with(move |request: &wiremock::Request| {
                        probe.attempt("pre-send-signer");
                        stellar_agent_test_support::EchoIdResponder::new(
                            json!({"latestLedger": 100, "entries": []}),
                        )
                        .respond(request)
                        .set_delay(Duration::from_secs(60))
                    })
                    .with_priority(1)
                    .mount(&case._primary)
                    .await;
            }
        } else {
            let (send, poll, oracle, identity_delay) = match stage {
                "send" => (
                    SendAnswer::Late(Duration::from_secs(60)),
                    "SUCCESS",
                    Oracle::Failed,
                    Duration::ZERO,
                ),
                "oracle-identity" => (
                    SendAnswer::Pending,
                    "FAILED",
                    Oracle::Failed,
                    Duration::from_secs(60),
                ),
                "oracle-lookup" => (
                    SendAnswer::Pending,
                    "FAILED",
                    Oracle::Late(Duration::from_secs(60)),
                    Duration::ZERO,
                ),
                "outcome-tail" => (
                    SendAnswer::Pending,
                    "FAILED",
                    Oracle::Status("NOT_FOUND"),
                    Duration::ZERO,
                ),
                _ => (
                    SendAnswer::Pending,
                    "SUCCESS",
                    Oracle::Failed,
                    Duration::ZERO,
                ),
            };
            answers(&case, &writers, send, poll, oracle, identity_delay).await;
        }
        let envelope = signed(&case).await;
        let oracle = case.checked_oracle();
        let mut future = Box::pin(submit(
            &case,
            &oracle,
            &envelope,
            Duration::from_secs(120),
            &rec,
            auth,
        ));
        loop {
            tokio::select! {
                result = &mut future => panic!("{stage}: returned before the cancellation: {result:?}"),
                () = rec.entered.notified(), if rec.pause_outcome => break,
                () = rec.tail_entered.notified(), if rec.pause_after_inner => {
                    writers.attempt("outcome-tail");
                    break;
                }
                () = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
            if !rec.pause_outcome
                && !rec.pause_after_inner
                && rec
                    .writers
                    .seen
                    .lock()
                    .unwrap()
                    .last()
                    .map(|(seen, _)| *seen)
                    == Some(stage)
            {
                break;
            }
        }
        assert_eq!(drops.load(Ordering::SeqCst), 0, "{stage}");
        drop(future);
        assert_eq!(drops.load(Ordering::SeqCst), 1, "{stage}: one drop");
        if pre_send {
            assert!(
                rec.outcomes.lock().unwrap().is_empty(),
                "{stage}: no invented outcome"
            );
            assert_eq!(rec.consumptions.load(Ordering::SeqCst), 0, "{stage}");
            assert!(
                receipts(&case).all().unwrap().is_empty(),
                "{stage}: no receipt"
            );
            assert!(
                case.store
                    .pending_reservations(case.f.profile())
                    .unwrap()
                    .is_empty(),
                "{stage}: no reservation"
            );
            assert_eq!(
                stellar_agent_test_support::rpc_request_count(&case._primary, "sendTransaction")
                    .await,
                0,
                "{stage}: no send"
            );
            let expected: &[&str] = if stage == "pre-send-identity" {
                &["pre-send-identity"]
            } else {
                &["pre-send-identity", "pre-send-signer"]
            };
            writers.assert_held(expected);
        } else if stage == "outcome-tail" {
            assert_eq!(
                rec.outcomes.lock().unwrap().len(),
                1,
                "{stage}: inner outcome completed once and no second outcome was invented"
            );
            assert_eq!(rec.consumptions.load(Ordering::SeqCst), 1, "{stage}");
            assert_exposure_retained(&case, stage);
            writers.assert_held(&[
                "consumed",
                "send",
                "poll",
                "oracle-identity",
                "oracle-lookup",
                "outcome-entry",
                "outcome-tail",
            ]);
        } else {
            assert!(
                rec.outcomes.lock().unwrap().is_empty(),
                "{stage}: no invented outcome"
            );
            assert_eq!(rec.consumptions.load(Ordering::SeqCst), 1, "{stage}");
            assert_exposure_retained(&case, stage);
            let expected: &[&str] = match stage {
                "send" => &["consumed", "send"],
                "oracle-identity" => &["consumed", "send", "poll", "oracle-identity"],
                "oracle-lookup" => &[
                    "consumed",
                    "send",
                    "poll",
                    "oracle-identity",
                    "oracle-lookup",
                ],
                "outcome-entry" => &["consumed", "send", "poll", "outcome-entry"],
                _ => unreachable!(),
            };
            writers.assert_held(expected);
        }
        writers.assert_admitted();
    }
}

/// A refusal before the record: no consumption, outcome or send, one drop,
/// and every writer succeeds afterward.
async fn local_refusal<C: CheckedChain>(
    case: &ClassicCase<C>,
    rec: &Probing<'_>,
    drops: &AtomicUsize,
    writers: &Writers,
    what: &str,
) {
    assert_eq!(rec.consumptions.load(Ordering::SeqCst), 0, "{what}");
    assert!(rec.outcomes.lock().unwrap().is_empty(), "{what}");
    assert_eq!(
        stellar_agent_test_support::rpc_request_count(&case._primary, "sendTransaction").await,
        0,
        "{what}"
    );
    assert_eq!(drops.load(Ordering::SeqCst), 1, "{what}: one drop");
    writers.assert_held(&[]);
    writers.assert_admitted();
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn refusal_and_cancellation_release_only_local_lease() {
    if peer() {
        return;
    }
    refusal_lease_cases(
        "submit::lease_tests::refusal_and_cancellation_release_only_local_lease",
        testnet,
    )
    .await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Deferred approval completion
// ─────────────────────────────────────────────────────────────────────────────

/// Queues an unrelated unattested payment approval for `profile` in
/// `approvals`, for the policy-authority control.
fn queued_approval(approvals: &Path, profile: &str) -> String {
    let entry = PendingApproval::new_payment_pending(
        "b64xdr".to_owned(),
        b"restricted-envelope",
        OTHER_DESTINATION.to_owned(),
        10,
        "XLM".to_owned(),
        None,
        100,
        7,
        UID.to_owned(),
        600_000,
    )
    .unwrap();
    let nonce = entry.approval_nonce.clone();
    let created = entry.created_at_unix_ms;
    PendingApprovalStore::open(approvals.join(format!("{profile}.toml")))
        .unwrap()
        .insert(entry, created)
        .unwrap();
    nonce
}

/// Whether the approval `nonce` of `profile` in `approvals` is consumed.
fn consumed(approvals: &Path, profile: &str, nonce: &str) -> bool {
    PendingApprovalStore::open(approvals.join(format!("{profile}.toml")))
        .unwrap()
        .get(nonce)
        .is_some_and(|entry| matches!(entry.kind, ApprovalKind::Consumed { .. }))
}

/// A genuinely approved restricted submission resolves under approval
/// authority (routed and outer require-approval rules with verified WebAuthn
/// consent), leaves its real approval unconsumed through the post-inner
/// outcome barrier and at lease release, and consumes it once afterward. A
/// stop before completion leaves the debt owed in the receipt, which receipt
/// repair completes once and idempotently. Unconfirmed primary failure and
/// confirmation timeout owe the consumption too. Policy allow authority owes
/// none.
pub(crate) async fn approval_lease_cases<C: CheckedChain>(
    test: &'static str,
    context_for: ContextFor<C>,
) where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    for (what, approved, complete, poll, timeout) in [
        ("completed", true, true, "SUCCESS", Duration::from_secs(30)),
        ("stopped", true, false, "SUCCESS", Duration::from_secs(30)),
        (
            "unconfirmed failure",
            true,
            true,
            "FAILED",
            Duration::from_secs(30),
        ),
        ("timeout", true, true, "NOT_FOUND", Duration::from_secs(3)),
        ("policy", false, true, "SUCCESS", Duration::from_secs(30)),
    ] {
        let case = if approved {
            ClassicCase::restricted_approved_payment(
                &unique_name("lease-approval"),
                false,
                None,
                context_for,
            )
            .await
            .unwrap()
        } else {
            ClassicCase::restricted_payment(
                &unique_name("lease-approval"),
                false,
                None,
                context_for,
            )
            .await
            .unwrap()
        };
        let profile = case.f.name().to_owned();
        let approvals = case.f.home().join("approvals");
        let nonce = if let Some(approval) = &case.approval {
            approval.nonce.clone()
        } else {
            queued_approval(&approvals, &profile)
        };
        let toolset = Toolset::install();
        let scope = Scope::of(&case);
        let at_release = Arc::new(Mutex::new(Vec::new()));
        let (restriction, drops) = {
            let at_release = Arc::clone(&at_release);
            let (approvals, profile, nonce) = (approvals.clone(), profile.clone(), nonce.clone());
            released(toolset.granted_lease(&scope), move || {
                at_release
                    .lock()
                    .unwrap()
                    .push(consumed(&approvals, &profile, &nonce));
            })
        };
        let authority = case.checked_authority();
        let operation = case.approval.as_ref().map(|approval| approval.operation);
        let mut request = case.request_with(&authority, operation);
        request.restriction = Some(restriction);
        let auth = resolve_tx_sign(request).await.unwrap();
        if approved {
            assert!(
                matches!(
                    &auth.header.authority,
                    crate::checked::authorization::AuthorityBinding::Approval(binding)
                        if binding.nonce == nonce
                ),
                "{what}: genuine approval authority binds the consented nonce"
            );
        } else {
            assert!(
                matches!(
                    &auth.header.authority,
                    crate::checked::authorization::AuthorityBinding::Policy(_)
                ),
                "{what}: policy allow authority"
            );
        }
        let writers = Writers::new(test, &toolset, &scope);
        let at_outcome = Arc::new(Mutex::new(Vec::new()));
        begin_approved(&case);
        let mut rec = recorder(&case, &auth, &writers);
        rec.pause_after_inner = true;
        if approved {
            rec.inner = rec
                .inner
                .with_approval(Some(crate::ApprovalTombstone {
                    store_dir: approvals.clone(),
                    profile_name: profile.clone(),
                    approval_nonce: nonce.clone(),
                }))
                .with_deferred_approval(true);
        }
        {
            let at_outcome = Arc::clone(&at_outcome);
            let (approvals, profile, nonce) = (approvals.clone(), profile.clone(), nonce.clone());
            rec.at_outcome_end = Some(Box::new(move || {
                at_outcome
                    .lock()
                    .unwrap()
                    .push(consumed(&approvals, &profile, &nonce));
            }));
        }
        answers(
            &case,
            &writers,
            SendAnswer::Pending,
            poll,
            Oracle::Status("NOT_FOUND"),
            Duration::ZERO,
        )
        .await;
        let envelope = signed(&case).await;
        let oracle = case.checked_oracle();
        let result = submit_through_outcome_tail(
            &case, &oracle, &envelope, timeout, &rec, &writers, &drops, auth, what,
        )
        .await;
        assert_eq!(result.is_ok(), poll == "SUCCESS", "{what}: {result:?}");
        if poll == "NOT_FOUND" {
            assert_eq!(
                result.unwrap_err().code(),
                "submission.tx_timeout",
                "{what}"
            );
            assert!(
                matches!(
                    rec.outcomes.lock().unwrap().as_slice(),
                    [SubmissionOutcome::Timeout { .. }]
                ),
                "{what}"
            );
        }
        assert_eq!(drops.load(Ordering::SeqCst), 1, "{what}");
        assert_eq!(
            *at_outcome.lock().unwrap(),
            [false],
            "{what}: at the outcome"
        );
        assert_eq!(
            *at_release.lock().unwrap(),
            [false],
            "{what}: at the release"
        );
        let expected_stages: &[&str] = if poll == "FAILED" {
            &[
                "consumed",
                "send",
                "poll",
                "oracle-identity",
                "oracle-lookup",
                "outcome-entry",
                "outcome-tail",
                "outcome-end",
            ]
        } else {
            &[
                "consumed",
                "send",
                "poll",
                "outcome-entry",
                "outcome-tail",
                "outcome-end",
            ]
        };
        writers.assert_held(expected_stages);
        writers.assert_admitted();
        let store = receipts(&case);
        let receipt = store.all().unwrap().pop().unwrap();
        assert!(receipt.submitted, "{what}");
        if !approved {
            rec.inner.complete_owed_approval();
            assert!(receipt.approval_nonce.is_none(), "{what}: no approval debt");
            assert!(!consumed(&approvals, &profile, &nonce), "{what}");
            continue;
        }
        assert_eq!(
            receipt.approval_nonce.as_deref(),
            Some(nonce.as_str()),
            "{what}"
        );
        assert!(!receipt.approval_consumed, "{what}: owed");
        if complete {
            rec.inner.complete_owed_approval();
            assert!(consumed(&approvals, &profile, &nonce), "{what}");
            rec.inner.complete_owed_approval();
        } else {
            drop(rec);
        }
        for _ in 0..2 {
            crate::submission_record::repair_approval_consumption(
                &store,
                &receipt.envelope_hash,
                &approvals,
                &profile,
                None,
            )
            .unwrap();
            assert!(consumed(&approvals, &profile, &nonce), "{what}");
            assert!(
                store
                    .get(&receipt.envelope_hash)
                    .unwrap()
                    .unwrap()
                    .approval_consumed,
                "{what}: acknowledged"
            );
        }
        let entries = PendingApprovalStore::open(approvals.join(format!("{profile}.toml")))
            .unwrap()
            .len();
        assert_eq!(entries, 1, "{what}: one consumed entry");
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn restricted_submission_consumes_its_approval_after_the_lease_drops() {
    if peer() {
        return;
    }
    approval_lease_cases(
        "submit::lease_tests::restricted_submission_consumes_its_approval_after_the_lease_drops",
        testnet,
    )
    .await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Scope refusals
// ─────────────────────────────────────────────────────────────────────────────

/// Real runtime leases for another profile, chain, protection requirement
/// set, consumer, muxed ID, asset or amount, and a grant whose original end
/// equals the resolution instant, each refuse in the checked resolver's
/// binding with its existing refusal. No endpoint request, mint or send
/// follows, and every writer succeeds afterward. The case's own lease then
/// resolves. `other_chain` is the chain and requirements a cross-chain lease
/// names, and `other_requirements` a same-chain requirement set the case
/// lacks.
pub(crate) async fn scope_refusal_cases<C: CheckedChain>(
    test: &'static str,
    context_for: ContextFor<C>,
    other_chain: (Caip2, ProtectionRequirements),
    other_requirements: Option<ProtectionRequirements>,
) where
    RecorderSubmitGrant: From<SubmitGrant<C>>,
{
    use crate::checked::{CheckedAuthorizationError, CheckedPrecondition as P};
    let case =
        ClassicCase::restricted_payment(&unique_name("lease-scope"), false, Some(42), context_for)
            .await
            .unwrap();
    let own = Scope::of(&case);
    let issuer = base_account(&own.destination);
    let other = |edit: &dyn Fn(&mut Scope)| {
        let mut scope = own.clone();
        edit(&mut scope);
        scope
    };
    let mut clocks = Vec::new();
    let mut cases: Vec<(&str, Scope, CheckedConsumer, P, Option<u64>)> = vec![
        (
            "profile",
            other(&|scope| scope.profile = "another-profile".to_owned()),
            case.consumer,
            P::ToolsetRestrictionMismatch,
            None,
        ),
        (
            "chain",
            other(&|scope| {
                scope.chain = other_chain.0.caip2_str().to_owned();
                scope.requirements = other_chain.1;
            }),
            case.consumer,
            P::ToolsetRestrictionMismatch,
            None,
        ),
        (
            "consumer",
            own.clone(),
            CheckedConsumer::CliPay,
            P::ToolsetRestrictionConsumer,
            None,
        ),
        (
            "muxed ID",
            other(&|scope| scope.destination = muxed(&scope.destination, 43)),
            case.consumer,
            P::ToolsetRestrictionMismatch,
            None,
        ),
        (
            "asset",
            other(&|scope| scope.asset = format!("USD:{issuer}")),
            case.consumer,
            P::ToolsetRestrictionMismatch,
            None,
        ),
        (
            "amount",
            other(&|scope| scope.amount += 1),
            case.consumer,
            P::ToolsetRestrictionMismatch,
            None,
        ),
        (
            "original end",
            own.clone(),
            case.consumer,
            P::ToolsetGrantExpired,
            Some(case.now + 40_000),
        ),
    ];
    if let Some(requirements) = other_requirements {
        cases.push((
            "requirements",
            other(&|scope| scope.requirements = requirements),
            case.consumer,
            P::ToolsetRestrictionMismatch,
            None,
        ));
    }
    for (what, scope, consumer, expected, end) in cases {
        let toolset = Toolset::install();
        toolset.grant(
            &scope,
            end.map_or_else(now_ms, |end| end - TOOLSET_GRANT_DEFAULT_TTL_MS),
        );
        let (restriction, drops) = released(toolset.lease(&scope), || {});
        let writers = Writers::new(test, &toolset, &scope);
        let before = case._primary.received_requests().await.unwrap().len();
        let mut request = case.request(None);
        request.consumer = consumer;
        request.restriction = Some(restriction);
        let clock = end.map(crate::clock::set_now_ms_for_test);
        let result = resolve_tx_sign(request).await;
        if let Some(clock) = clock {
            clock.set(case.now);
            clocks.push(clock);
        }
        match result {
            Err(CheckedAuthorizationError::Refused(actual)) => {
                assert_eq!(actual, expected, "{what}");
            }
            Err(other) => panic!("{what}: expected {expected:?}, got {other:?}"),
            Ok(_) => panic!("{what}: expected {expected:?}, resolved"),
        }
        assert_eq!(
            case._primary.received_requests().await.unwrap().len(),
            before,
            "{what}: no endpoint request"
        );
        assert!(
            case.store
                .open_authorizations(case.f.profile(), case.now)
                .unwrap()
                .is_empty(),
            "{what}: no mint"
        );
        assert_eq!(drops.load(Ordering::SeqCst), 1, "{what}: one drop");
        writers.assert_held(&[]);
        writers.assert_admitted();
    }
    let toolset = Toolset::install();
    let mut request = case.request(None);
    request.restriction = Some(ToolsetRestriction::new(Box::new(
        toolset.granted_lease(&own),
    )));
    resolve_tx_sign(request)
        .await
        .expect("the case's own lease resolves");
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn restricted_scope_refuses_before_execution() {
    if peer() {
        return;
    }
    scope_refusal_cases(
        "submit::lease_tests::restricted_scope_refuses_before_execution",
        testnet,
        (
            Caip2::Mainnet,
            ProtectionRequirements::derive(Caip2::Mainnet, None).unwrap(),
        ),
        Some(ProtectionRequirements::derive(Caip2::Testnet, None).unwrap()),
    )
    .await;
}
