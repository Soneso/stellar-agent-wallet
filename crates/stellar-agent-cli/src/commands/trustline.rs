//! `stellar-agent trustline` subcommand: stablecoin `ChangeTrust` verb.
//!
//! Builds, signs and submits one `ChangeTrust` through the workflow of
//! [`stellar_agent_network::payment`]. This module passes in the denomination,
//! the clawback gate with its preview, and the second read of the opt-in.
//!
//! # Order
//!
//! A negative limit is refused before step 1, before the keyring and any
//! request.
//!
//! 1. `resolve_denomination`: USDT refusal, lookalike denylist,
//!    pinned-issuer mismatch and unpinned bare code. A removal takes an
//!    explicit `CODE:ISSUER` as written.
//! 2. The endpoint probe and the readiness check on the one client that every
//!    later read and the send use.
//! 3. The issuer and source reads, under the readiness deadline.
//! 4. The fee selection and the unsigned envelope, so the policy counts the
//!    fee.
//! 5. The policy evaluation. A denial signs nothing and needs no audit setup.
//! 6. The audit log, which must open before any later step.
//! 7. The clawback gate and the typed preview. The opt-in comes from the
//!    approval store and is never a flag. A removal needs none.
//! 8. The witness of the source account, its trustline for the asset and the
//!    issuer.
//! 9. The enrolled keyring signer, which must be the `--from` account, then
//!    the signature and the send.
//!
//! The fee cap applies between steps 7 and 8 on an ordinary profile, and
//! between steps 5 and 6 on a protected one.
//!
//! # Protected profiles
//!
//! A protected profile runs from the stored profile of an explicit
//! `--profile` selection and a verified signed policy. It accepts only an
//! opt-in with the owner's presence. After the confirmation and the rebuild
//! of the envelope, it reads the opt-in again before the seed is read.
//! A build without `mainnet-write` refuses a mainnet profile with
//! `network.mainnet_write_forbidden` before the keyring and any request.
//!
//! # Output
//!
//! One JSON envelope on stdout. Returns `0` on success, `1` on error.
//!
//! The typed preview is rendered once, after the gate passed: in
//! `data.preview` on success, and in `error.details.preview` when a later step
//! refuses. An earlier refusal carries no preview.

use std::cell::OnceCell;
use std::io::Write;
use std::ops::ControlFlow;

use clap::Args;
use serde_json::json;
use stellar_agent_core::approval::store::PendingApprovalStore;
use stellar_agent_core::approval::user_id::process_uid_for_attestation;
use stellar_agent_core::approval::{
    AttestationBinding, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, approve_hint,
    load_attestation_key, open_with_retry,
};
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{InternalError, NetworkError, WalletError};
use stellar_agent_core::observability::redact_strkey_first5_last5;
use stellar_agent_core::profile::loader as profile_loader;
use stellar_agent_core::profile::owner_key::OwnerKeyContext;
use stellar_agent_core::profile::schema::{Profile, default_approval_dir};
use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
use stellar_agent_network::account::AccountFlagsView;
use stellar_agent_network::cross_check::CrossCheckView;
use stellar_agent_network::payment::{
    PaymentError, PaymentResult, Request, Trustline, TrustlineAsset,
};
use stellar_agent_network::submit::redact_tx_hash;
use stellar_agent_network::{NetworkContext, init_platform_keyring_store};
use stellar_agent_stablecoin::{
    change::TrustlineChange,
    preview::{GateDecisionView, TrustlinePreview},
    resolve::{ResolvedAsset, parse_denomination_input, resolve_denomination},
};

use crate::commands::pay::{PaymentFlags, payment_error, run_payment};
use crate::commands::policy_engine::trustline_policy_args;
use crate::common::business_entry::{entry_business_id, write_replay};
use crate::common::help;
use crate::common::profile_access::{
    ProfileAccessError, ProfileOrigin, injected_profile_load, reconcile_loaded_profile,
};
use crate::common::protected_write::mainnet_write_build_refusal;
use crate::common::render::{WithPreview, with_preview_detail, write_envelope};
use crate::common::{ResolvedProfileName, resolve_profile_name};

// ─────────────────────────────────────────────────────────────────────────────
// Argument types
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar-agent trustline` subcommand.
///
/// # Asset grammar
///
/// - Bare code `"USDC"` — resolved via the pin table.
/// - `"CODE:ISSUER"` — explicit code+issuer pair.
/// - `"C…"` (56-char C-strkey SAC address) — deferred (returns a typed error).
#[derive(Debug, Args)]
#[command(after_help = "Example:\n  stellar-agent trustline --from GACCOUNT --asset USDC")]
pub(crate) struct TrustlineArgs {
    #[arg(long = "profile", value_name = "NAME", help = help::PROFILE)]
    pub(crate) profile: Option<String>,

    /// G address that holds the trustline; the enrolled signer.
    #[arg(long)]
    pub(crate) from: String,

    /// `USDC` or `EURC` for the known asset, or `CODE:ISSUER`; write that code
    /// exactly as the asset does.
    #[arg(long)]
    pub(crate) asset: String,

    /// Highest balance in stroops, not negative; 0 removes the trustline, also of
    /// a `CODE:ISSUER` that this command refuses to open. Default: no limit.
    #[arg(long, value_name = "STROOPS")]
    pub(crate) limit_stroops: Option<i64>,

    #[arg(long = "fee", value_name = "STROOPS|auto[:pNN]", help = help::FEE)]
    pub(crate) classic_base: Option<String>,

    #[arg(long, value_name = "SECONDS", help = help::TIMEOUT)]
    pub(crate) timeout_seconds: Option<u64>,
    #[arg(long = "business-id", value_name = "ID", help = help::BUSINESS_ID)]
    pub(crate) business_id: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// run
// ─────────────────────────────────────────────────────────────────────────────

/// Dispatches the `stellar-agent trustline` subcommand.
///
/// Returns `0` on success, `1` on error.
///
/// # Errors
///
/// Returns `1` on any gate failure, denomination error, issuer read error,
/// fee cap or witness refusal, build error, sign error, or submit error.
pub(crate) async fn run(args: &TrustlineArgs) -> i32 {
    run_with_dependencies(
        args,
        injected_profile_load,
        init_platform_keyring_store,
        &mut std::io::stdout(),
    )
    .await
}

/// Testable core of [`run`] with the profile loader, the platform-keyring
/// initializer, and the output writer injected.
///
/// Production callers use [`run`], which supplies the real profile loader,
/// [`init_platform_keyring_store`], and stdout. Tests substitute an in-memory
/// profile and a spy initializer, and read the one envelope the command
/// writes from an in-memory writer. They assert the keyring store is
/// registered before signer resolution without touching the OS keychain.
async fn run_with_dependencies<LoadProfile, InitKeyring>(
    args: &TrustlineArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
    out: &mut dyn Write,
) -> i32
where
    LoadProfile: Fn(&str) -> Result<Profile, profile_loader::ProfileLoadError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    // ── Resolve the profile name ──────────────────────────────────────────────
    // `--profile`, then `STELLAR_AGENT_PROFILE`, then `"default"`.
    let resolved = resolve_profile_name(args.profile.as_deref());

    // ── Load profile ──────────────────────────────────────────────────────────
    // Reconciliation runs here after every injected loader result, including
    // test loaders.
    //
    // A load failure keeps this verb's own `trustline.profile_load_failed`
    // code. The protected refusals keep their typed codes: a protected
    // overlay, an implicit protected-profile selection, a mainnet profile
    // without `rpc_url`, an endpoint URL that breaks the endpoint rule, an
    // invalid provider attestation, or a `protections` setting or `version`
    // that does not fit the chain.
    // A name mismatch reports the shared `profile.name_mismatch`, the same
    // code every other CLI surface emits for it.
    let profile = match reconcile_loaded_profile(load_profile(&resolved.name), &resolved) {
        Ok(p) => p,
        Err(e @ ProfileAccessError::Load(_)) if !e.requires_refusal() => {
            return write_envelope(
                out,
                &Envelope::<()>::err_raw("trustline.profile_load_failed", e.message()),
                1,
            );
        }
        Err(e) => {
            return write_envelope(out, &Envelope::<()>::err_raw(e.code(), e.message()), 1);
        }
    };

    if let Some(e) = mainnet_write_build_refusal(profile.chain_id) {
        return write_envelope(out, &Envelope::<()>::err(&e), 1);
    }
    if let Err(e) =
        stellar_agent_core::profile::halt::ensure_write_admitted(&profile, &resolved.name)
    {
        return write_envelope(out, &Envelope::<()>::err(&e), 1);
    }

    let context = NetworkContext::from_profile(&profile);
    run_admitted(args, &resolved, &profile, &context, init_keyring, out).await
}

/// The caller must enforce the halt marker
/// and the mainnet refusal in builds without `mainnet-write` before dispatch.
async fn run_admitted(
    args: &TrustlineArgs,
    resolved: &ResolvedProfileName,
    profile: &Profile,
    context: &NetworkContext,
    init_keyring: impl Fn() -> Result<(), WalletError>,
    out: &mut dyn Write,
) -> i32 {
    let run = match TrustlineRun::new(args, &resolved.name) {
        Ok(run) => run,
        Err(refused) => return write_envelope(out, &refused, 1),
    };
    let request = run.request();
    let outcome = run_payment(
        &args.flags(),
        Request::Trustline(&request),
        resolved,
        profile,
        ProfileOrigin::Persisted,
        context,
        init_keyring,
    )
    .await;
    let preview = match run.gate.get() {
        Some(ConsentGate::Requested(request)) => return write_envelope(out, request, 1),
        Some(ConsentGate::Passed(preview)) => Some(preview),
        None => None,
    };
    let outcome = match outcome {
        Ok(ControlFlow::Break(view)) => {
            return write_replay(out, stellar_agent_core::envelope::OutputFormat::Json, &view);
        }
        Ok(ControlFlow::Continue(result)) => submitted(args, profile.chain_id, preview, &result),
        Err(error) => Err(trustline_error(error)),
    };
    render_trustline_outcome(out, preview.map(trustline_preview_view), outcome)
}

// ─────────────────────────────────────────────────────────────────────────────
// The trustline's parts of the workflow
// ─────────────────────────────────────────────────────────────────────────────

/// How the clawback gate ended when it did not refuse.
enum ConsentGate {
    /// The trustline may proceed. Every later answer carries the preview.
    Passed(TrustlinePreview),
    /// The issuer needs an opt-in, and this answer names the parked request.
    Requested(Envelope<serde_json::Value>),
}

/// One run of the command: its arguments, the change their limit makes and how
/// its clawback gate ended.
struct TrustlineRun<'a> {
    args: &'a TrustlineArgs,
    change: TrustlineChange,
    name: &'a str,
    gate: OnceCell<ConsentGate>,
}

impl TrustlineArgs {
    fn flags(&self) -> PaymentFlags<'_> {
        PaymentFlags {
            source: Some(&self.from),
            source_flag: "--from",
            sign_with_ledger: false,
            secret_env: None,
            account_index: 0,
            network: None,
            rpc_url: false,
            timeout_seconds: self.timeout_seconds,
            use_oz_relayer: false,
        }
    }
}

impl<'a> TrustlineRun<'a> {
    /// Refuses a negative limit.
    fn new(args: &'a TrustlineArgs, name: &'a str) -> Result<Self, Envelope<()>> {
        let change = TrustlineChange::from_limit(args.limit_stroops)
            .map_err(|e| Envelope::err_raw("trustline.invalid_limit", e.to_string()))?;
        Ok(Self {
            args,
            change,
            name,
            gate: OnceCell::new(),
        })
    }

    fn request(&self) -> Trustline<'_> {
        Trustline {
            business_id: self.args.business_id.as_deref(),
            source: &self.args.from,
            limit_stroops: self.change.limit_stroops(),
            fee: self.args.classic_base.as_deref(),
            resolve: Box::new(|profile| self.resolve(profile)),
            facts: trustline_policy_args,
            consent: Box::new(|profile, asset, flags, policy| {
                self.consent(profile, asset, flags, policy)
            }),
            recheck: Box::new(|profile, policy| self.recheck_opt_in(profile, policy)),
        }
    }

    /// Validates the holder, then on an ordinary profile the business id, and
    /// resolves the denomination.
    fn resolve(&self, profile: &Profile) -> Result<TrustlineAsset, Envelope<()>> {
        validate_from_address(&self.args.from)?;
        // A protected run needs the id only at its record, after every refusal
        // a run without one gives.
        if !profile.protection_requirements().is_protected() {
            entry_business_id(profile, self.args.business_id.as_deref())
                .map_err(|e| Envelope::err(&e))?;
        }
        let asset = resolve_trustline_asset(&self.args.asset, self.change, profile.chain_id)?;
        Ok(TrustlineAsset {
            code: asset.code,
            issuer: asset.issuer,
            is_pinned: asset.is_pinned,
        })
    }

    /// Whether the approval store holds a current clawback opt-in for
    /// `code:issuer`. A protected profile accepts only one with the owner's
    /// presence under `policy`, and none without a policy. Every failure on
    /// the way reads as no opt-in.
    ///
    /// The opt-in is never a flag, and its attestation is verified: a check
    /// for its presence alone would accept a forged entry.
    fn opted_in(
        &self,
        profile: &Profile,
        (code, issuer): (&str, &str),
        policy: Option<&VerifiedPolicy>,
        now_ms: u64,
    ) -> bool {
        let key = match load_attestation_key(
            &profile.attestation_key_id,
            &OwnerKeyContext::for_profile(self.name, profile),
        ) {
            Ok(key) => key,
            Err(e) => {
                tracing::warn!(
                    profile = %self.name,
                    code = %e.code(),
                    "attestation key refused; treating the clawback opt-in as absent"
                );
                return false;
            }
        };
        let Ok(key) = <&[u8; 32]>::try_from(key.as_slice()) else {
            return false;
        };
        let Ok(store) = self.approvals() else {
            return false;
        };
        store.verified_trustline_clawback_opt_in(
            key,
            &AttestationBinding::new(self.name, profile.chain_id.caip2_str()),
            profile.protection_requirements(),
            policy,
            code,
            issuer,
            now_ms,
        )
    }

    /// Refuses when no valid opt-in is left for the clawback-enabled issuer of
    /// a line that opens, and when the gate did not pass.
    fn recheck_opt_in(
        &self,
        profile: &Profile,
        policy: &VerifiedPolicy,
    ) -> Result<(), Envelope<()>> {
        if let Some(ConsentGate::Passed(preview)) = self.gate.get() {
            let asset = (preview.code.as_str(), preview.issuer.as_str());
            let needed = !self.change.removes()
                && preview
                    .issuer_flags
                    .as_ref()
                    .is_some_and(|flags| flags.auth_clawback_enabled);
            if !needed || self.opted_in(profile, asset, Some(policy), gate_now_ms()?) {
                return Ok(());
            }
        }
        Err(Envelope::err_raw(
            "trustline.clawback_opt_in_required",
            "the clawback opt-in expired, was removed or changed after the trustline read it; \
             re-invoke trustline to request a new one",
        ))
    }

    fn approvals(&self) -> Result<PendingApprovalStore, Box<dyn std::error::Error>> {
        let path = default_approval_dir()?.join(format!("{}.toml", self.name));
        Ok(open_with_retry(
            &path,
            DEFAULT_RETRY_ATTEMPTS,
            DEFAULT_RETRY_BACKOFF,
        )?)
    }

    /// Returns the answer that names the asset's waiting opt-in request, which
    /// it parks for the operator to approve when none waits.
    fn request_opt_in(
        &self,
        network: &str,
        asset: &TrustlineAsset,
        warning: &str,
        uid: &str,
        now_ms: u64,
    ) -> Result<Envelope<serde_json::Value>, Box<dyn std::error::Error>> {
        std::fs::create_dir_all(default_approval_dir()?)?;
        let mut store = self.approvals()?;
        let (nonce, expires_at_unix_ms) = store.request_trustline_clawback_opt_in(
            network,
            &asset.code,
            &asset.issuer,
            uid,
            now_ms,
        )?;
        Ok(Envelope::ok(json!({
            "outcome": "clawback_opt_in_required",
            "warning": warning,
            "opt_in_approval": {
                "approval_nonce": nonce,
                "expires_at_unix_ms": expires_at_unix_ms,
                "instructions": format!(
                    "Run `{}` to record the clawback opt-in, then re-invoke trustline.",
                    approve_hint(&nonce, self.name)
                ),
            },
        })))
    }

    /// Applies the clawback gate after the audit log opened, which an ordinary
    /// write opens here. A line that opens for a clawback-enabled issuer without
    /// an opt-in parks a request that `stellar-agent approve` consents to. A
    /// removal reads no opt-in and parks none.
    fn consent(
        &self,
        profile: &Profile,
        asset: &TrustlineAsset,
        flags: Option<&AccountFlagsView>,
        policy: Option<&VerifiedPolicy>,
    ) -> Result<(), Envelope<()>> {
        if !profile.protection_requirements().is_protected() {
            crate::commands::value_audit::require_value_audit_writer(profile, self.name)
                .map_err(|e| Envelope::err(&e))?;
        }
        let network = profile.chain_id.caip2_str();
        let opted_in = !self.change.removes()
            && self.opted_in(
                profile,
                (&asset.code, &asset.issuer),
                policy,
                gate_now_ms()?,
            );
        let resolved = ResolvedAsset {
            code: asset.code.clone(),
            issuer: asset.issuer.clone(),
            is_pinned: asset.is_pinned,
        };
        let preview = TrustlinePreview::build(resolved, self.change, flags, opted_in);
        tracing::info!(
            subcommand = "trustline",
            chain = %network,
            code = %asset.code,
            issuer = %redact_strkey_first5_last5(&asset.issuer),
            decision = ?preview.gate_decision,
            "clawback gate decided"
        );
        match &preview.gate_decision {
            GateDecisionView::Proceed => {
                self.gate.get_or_init(|| ConsentGate::Passed(preview));
                Ok(())
            }
            GateDecisionView::RefuseWithWarning { warning } => {
                let uid = process_uid_for_attestation()
                    .map_err(|e| Envelope::err_raw("trustline.uid_unavailable", e.to_string()))?;
                match self.request_opt_in(network, asset, warning, &uid, gate_now_ms()?) {
                    Ok(request) => {
                        self.gate.get_or_init(|| ConsentGate::Requested(request));
                    }
                    Err(error) => tracing::warn!(
                        subcommand = "trustline",
                        %error,
                        "clawback opt-in request not parked"
                    ),
                }
                Err(Envelope::err_raw(
                    "trustline.clawback_gate_refused",
                    warning,
                ))
            }
            GateDecisionView::Refuse { reason } => {
                Err(Envelope::err_raw("trustline.gate_refused", reason))
            }
        }
    }
}

/// The time at which an opt-in is read or requested.
fn gate_now_ms() -> Result<u64, Envelope<()>> {
    stellar_agent_network::clock::now_ms().map_err(|e| Envelope::err(&e))
}

/// Renders a refusal of the workflow under this verb's codes.
fn trustline_error(error: PaymentError) -> Envelope<()> {
    match error {
        PaymentError::Submission(e, signed_xdr) => trustline_submission_error(&e, &signed_xdr),
        error => payment_error(error, "trustline"),
    }
}

/// The success payload of a submitted `ChangeTrust` transaction.
#[derive(Debug, serde::Serialize)]
struct TrustlineSubmitted {
    status: &'static str,
    action: &'static str,
    code: String,
    issuer_redacted: String,
    limit_stroops: Option<String>,
    is_pinned: bool,
    tx_hash: String,
    ledger: u32,
    cross_check: CrossCheckView,
    /// The business id the run named. Absent when the run named none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    business_id: Option<String>,
}

/// Refuses a result without its preview, submission or witness status.
fn submitted(
    args: &TrustlineArgs,
    chain: stellar_agent_core::profile::caip2::Caip2,
    preview: Option<&TrustlinePreview>,
    result: &PaymentResult,
) -> Result<TrustlineSubmitted, Envelope<()>> {
    let (Some(preview), Some(sent), Some(cross_check)) =
        (preview, &result.submitted, &result.cross_check)
    else {
        return Err(Envelope::err(&WalletError::Internal(
            InternalError::UnexpectedState {
                detail: "the trustline result lacks its preview, submission or witness status; \
                         check the account before a retry"
                    .to_owned(),
            },
        )));
    };
    let issuer_redacted = redact_strkey_first5_last5(&preview.issuer);
    tracing::info!(
        subcommand = "trustline",
        chain = %chain.caip2_str(),
        code = %preview.code,
        issuer = %issuer_redacted,
        tx_hash = %redact_tx_hash(&sent.tx_hash),
        ledger = sent.ledger,
        "ChangeTrust tx submitted"
    );
    Ok(TrustlineSubmitted {
        status: "submitted",
        action: "change_trust",
        code: preview.code.clone(),
        issuer_redacted,
        limit_stroops: args.limit_stroops.map(|v| v.to_string()),
        is_pinned: preview.is_pinned,
        tx_hash: sent.tx_hash.clone(),
        ledger: sent.ledger,
        cross_check: cross_check.view(),
        business_id: args.business_id.clone(),
    })
}

/// Preserves the no-send timeout envelope so callers can distinguish it from
/// an unknown submission outcome.
fn trustline_submission_error(error: &WalletError, signed_xdr: &str) -> Envelope<()> {
    if matches!(
        error,
        WalletError::Network(NetworkError::PreSendTimeout { .. })
    ) {
        return crate::commands::submission_record::error_envelope(error, signed_xdr, "trustline");
    }
    crate::commands::submission_record::error_envelope_with_fallback(
        error,
        signed_xdr,
        "trustline",
        "trustline.submit_failed",
    )
}

/// Validates `--from` as a Stellar G-strkey.
fn validate_from_address(from: &str) -> Result<(), Envelope<()>> {
    stellar_strkey::ed25519::PublicKey::from_string(from)
        .map(|_| ())
        .map_err(|err| {
            Envelope::<()>::err_raw(
                "trustline.invalid_from",
                format!("invalid from address (expected G-strkey): {err}"),
            )
        })
}

/// Parses and resolves the trustline asset denomination.
fn resolve_trustline_asset(
    asset: &str,
    change: TrustlineChange,
    chain: stellar_agent_core::profile::caip2::Caip2,
) -> Result<ResolvedAsset, Envelope<()>> {
    let input = parse_denomination_input(asset);
    resolve_denomination(input, change, chain.network_passphrase()).map_err(|e| {
        tracing::info!(
            subcommand = "trustline",
            chain = %chain.caip2_str(),
            error = %e,
            "denomination resolver refused trustline"
        );
        Envelope::<()>::err_raw("trustline.denomination_refused", e.to_string())
    })
}

/// The typed preview as the nested `preview` object of the output envelope.
fn trustline_preview_view(preview: &TrustlinePreview) -> serde_json::Value {
    json!({
        "code": &preview.code,
        "issuer": &preview.issuer,
        "issuer_redacted": redact_strkey_first5_last5(&preview.issuer),
        "limit_stroops": preview.limit_stroops.map(|v| v.to_string()),
        "is_pinned": preview.is_pinned,
        "issuer_flags": &preview.issuer_flags,
        "gate_decision": &preview.gate_decision,
    })
}

/// Writes the outcome as one envelope and returns the exit code.
///
/// The preview sits in `data.preview` on success and in
/// `error.details.preview` on a failure after the clawback gate. An envelope
/// that cannot be written or flushed exits `1` with the failure on stderr,
/// whatever the outcome.
fn render_trustline_outcome<T: serde::Serialize>(
    out: &mut dyn Write,
    preview: Option<serde_json::Value>,
    outcome: Result<T, Envelope<()>>,
) -> i32 {
    match (outcome, preview) {
        (Ok(result), preview) => {
            write_envelope(out, &Envelope::ok(WithPreview { result, preview }), 0)
        }
        (Err(envelope), Some(preview)) => {
            write_envelope(out, &with_preview_detail(envelope, preview), 1)
        }
        (Err(envelope), None) => write_envelope(out, &envelope, 1),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only fixture construction"
    )]

    #[tokio::test]
    #[serial_test::serial]
    async fn loaded_protection_survives_missing_or_downgraded_profile() {
        use stellar_agent_core::profile::{ProtectionSetting, halt, loader};
        for state in [
            "missing",
            "downgraded",
            "disk-protected",
            "halted",
            "unreadable",
        ] {
            for stage in 0..1 {
                let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
                let profile = Profile::builder_testnet_named("entry", "s", "a", "n", "a")
                    .rpc_url("https://rpc.example.invalid")
                    .protections(if state == "disk-protected" {
                        ProtectionSetting::Standard
                    } else {
                        ProtectionSetting::MainnetEquivalent
                    })
                    .with_noop_engine()
                    .build();
                if state == "downgraded" || state == "disk-protected" {
                    let stored = Profile::builder_testnet_named("entry", "s", "a", "n", "a")
                        .rpc_url("https://rpc.example.invalid")
                        .protections(if state == "downgraded" {
                            ProtectionSetting::Standard
                        } else {
                            ProtectionSetting::MainnetEquivalent
                        })
                        .with_noop_engine()
                        .build();
                    loader::save_to_dir("entry", &stored, &home.path().join("profiles")).unwrap();
                }
                if state == "halted" {
                    halt::write_halt(home.path(), "entry", &halt::HaltMarker::now(None).unwrap())
                        .unwrap();
                } else if state == "unreadable" {
                    std::fs::create_dir_all(home.path().join("profiles/entry.halt")).unwrap();
                }
                let mut args = TrustlineArgs {
                    profile: None,
                    from: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN".into(),
                    asset: "USDC".into(),
                    limit_stroops: None,
                    classic_base: None,
                    timeout_seconds: None,
                    business_id: None,
                };
                args.profile = Some("entry".into());
                args.business_id = Some("admission-control".into());

                let init = std::cell::Cell::new(0);
                let mut output = Vec::new();
                let exit = run_with_dependencies(
                    &args,
                    |_| Ok(profile.clone()),
                    || {
                        init.set(init.get() + 1);
                        Err(WalletError::Network(
                            stellar_agent_core::error::NetworkError::MainnetWriteForbidden,
                        ))
                    },
                    &mut output,
                )
                .await;
                let result: serde_json::Value = serde_json::from_slice(&output).unwrap();
                assert_eq!(exit, 1);
                let expected = match state {
                    "halted" => "profile.halted",
                    "unreadable" => "profile.halt_unreadable",
                    "missing" if stage == 0 => "validation.profile_not_found",
                    "disk-protected" => "profile.protections_enablement_invalid",
                    "downgraded" if stage == 0 => "validation.config_invalid",
                    _ => "profile.protected_writes_unavailable",
                };
                assert_eq!(
                    result["error"]["code"], expected,
                    "{state} stage {stage}: {result}"
                );
                assert_eq!(init.get(), 0);
                for path in [
                    "policies",
                    "policy",
                    "approvals",
                    "operations",
                    "headless-keyring",
                ] {
                    assert!(
                        !home.path().join(path).exists(),
                        "entry must create no {path}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn protected_trustline_build_uses_profile_bounds() {
        use crate::test_rpc::bounds;
        let _home = crate::test_rpc::zero_config();
        let clock = stellar_agent_network::clock::set_now_ms_for_test(bounds::NOW);
        let mut profile = Profile::builder_testnet("s", "a", "n", "a")
            .with_noop_engine()
            .build();
        let from = bounds::source();
        let issuer = bounds::destination();
        let mut args = TrustlineArgs {
            profile: None,
            from: from.clone(),
            asset: format!("USD:{issuer}"),
            limit_stroops: None,
            classic_base: Some("137".into()),
            timeout_seconds: None,
            business_id: None,
        };
        let source = AccountView::new(
            from,
            91,
            0,
            vec![],
            stellar_agent_network::ThresholdsView::new(1, 0, 0, 0),
            vec![],
            None,
            None,
        );
        let build = async |args: &TrustlineArgs, profile: &Profile, source: &AccountView| {
            TrustlineRun::new(args, "bounds")
                .unwrap()
                .request()
                .build_for_test(
                    &StellarRpcClient::new("http://127.0.0.1:9").unwrap(),
                    &NetworkContext::from_profile(profile),
                    profile,
                    source.clone(),
                )
                .await
        };
        for limit in [None, Some(12345), Some(0)] {
            args.limit_stroops = limit;
            profile = bounds::profile(false, &args.from, "https://rpc.example");
            let standard = build(&args, &profile, &source).await.unwrap();
            profile = bounds::profile(true, &args.from, "https://rpc.example");
            let protected = build(&args, &profile, &source).await.unwrap();
            bounds::terms(&standard.envelope_xdr, &protected.envelope_xdr);
        }
        let mut exhausted = source.clone();
        exhausted.sequence_number = i64::MAX;
        let failure = build(&args, &profile, &exhausted).await.unwrap_err();
        let error = failure.error.unwrap();
        assert_eq!(error.code, "trustline.envelope_build_failed");
        assert_eq!(
            error.message,
            "XDR codec operation failed: the source account's sequence has no successor"
        );
        args.limit_stroops = None;
        args.asset = format!("xlm:{issuer}");
        let named = build(&args, &profile, &source).await.unwrap();
        let stellar_xdr::TransactionEnvelope::Tx(envelope) = bounds::decode(&named.envelope_xdr)
        else {
            panic!("classic envelope expected")
        };
        assert!(
            matches!(
                &envelope.tx.operations[0].body,
                stellar_xdr::OperationBody::ChangeTrust(op)
                    if matches!(&op.line, stellar_xdr::ChangeTrustAsset::CreditAlphanum4(line)
                        if line.asset_code.0 == *b"xlm\0")
            ),
            "{envelope:?}"
        );
        drop(clock);
        let _failure = stellar_agent_network::clock::set_clock_error_for_test();
        for (bid, code) in [
            ("137", "wallet.clock_error"),
            ("99", "trustline.fee_resolution_failed"),
        ] {
            args.classic_base = Some(bid.into());
            let failure = build(&args, &profile, &source).await.unwrap_err();
            let value = serde_json::to_value(failure).unwrap();
            assert_eq!(value["error"]["code"], code, "{bid}");
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn classic_structural_refusal_precedes_halt() {
        use stellar_agent_core::profile::halt;
        for stage in 0..1 {
            for bad_flags in [false, true] {
                let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
                let profile = Profile::builder_mainnet_named(
                    "entry",
                    "https://rpc.example.invalid",
                    "s",
                    "a",
                    "n",
                    "a",
                )
                .with_noop_engine()
                .build();
                halt::write_halt(home.path(), "entry", &halt::HaltMarker::now(None).unwrap())
                    .unwrap();
                let mut args = TrustlineArgs {
                    profile: None,
                    from: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN".into(),
                    asset: "USDC".into(),
                    limit_stroops: None,
                    classic_base: None,
                    timeout_seconds: None,
                    business_id: None,
                };
                args.profile = Some("entry".into());

                let _ = bad_flags;
                let init = std::cell::Cell::new(0);
                let mut output = Vec::new();
                let exit = run_with_dependencies(
                    &args,
                    |_| Ok(profile.clone()),
                    || {
                        init.set(init.get() + 1);
                        Err(WalletError::Network(
                            stellar_agent_core::error::NetworkError::MainnetWriteForbidden,
                        ))
                    },
                    &mut output,
                )
                .await;
                let result: serde_json::Value = serde_json::from_slice(&output).unwrap();
                let expected = if !stellar_agent_core::build_info::MAINNET_WRITE {
                    "network.mainnet_write_forbidden"
                } else {
                    "profile.halted"
                };
                assert_eq!(exit, 1);
                assert_eq!(
                    result["error"]["code"], expected,
                    "stage {stage}, flags {bad_flags}: {result}"
                );
                if expected == "network.mainnet_write_forbidden" {
                    assert_eq!(
                        result["error"]["message"],
                        "this mainnet write is structurally refused"
                    );
                }
                assert_eq!(init.get(), 0);
            }
        }
    }

    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use keyring_core::Entry as KeyringEntry;
    use std::sync::Arc;
    use stellar_agent_network::{AccountView, StellarRpcClient};

    #[test]
    fn pre_send_timeout_preserves_classic_value_envelope() {
        let error = WalletError::Network(NetworkError::PreSendTimeout {
            read: "signer-set read".to_owned(),
            budget_secs: 30,
        });
        let envelope = trustline_submission_error(&error, "");
        let detail = envelope.error.as_ref().unwrap();
        assert_eq!(detail.code, "network.pre_send_timeout");
        assert!(detail.details.is_none());
        for verb in ["pay", "claim", "accounts create"] {
            let mut expected = crate::commands::submission_record::error_envelope(&error, "", verb);
            // Each envelope gets a fresh correlation ID.
            expected.request_id.clone_from(&envelope.request_id);
            assert_eq!(
                serde_json::to_value(&envelope).unwrap(),
                serde_json::to_value(expected).unwrap(),
                "trustline must preserve the same envelope as {verb}"
            );
        }
    }

    // ── Resolution under the change ───────────────────────────────────────────

    /// The change of an explicit `limit`, or of none.
    fn change(limit: Option<i64>) -> TrustlineChange {
        TrustlineChange::from_limit(limit).unwrap()
    }

    /// A line that opens refuses USDT and a lookalike under this verb's code,
    /// and a removal names them as written. `USDT` alone names no asset.
    #[test]
    fn refused_assets_resolve_for_a_removal_only() {
        let testnet = stellar_agent_core::profile::caip2::Caip2::Testnet;
        let refused = |asset: &str, limit| {
            let refusal = resolve_trustline_asset(asset, change(limit), testnet).unwrap_err();
            assert_eq!(
                refusal.error.unwrap().code,
                "trustline.denomination_refused"
            );
        };
        for asset in [USDT, EURAU_LOOKALIKE] {
            refused(asset, None);
            refused(asset, Some(1));
            let removed = resolve_trustline_asset(asset, change(Some(0)), testnet).unwrap();
            assert_eq!(format!("{}:{}", removed.code, removed.issuer), asset);
        }
        refused("USDT", Some(0));
    }

    // ── mainnet refusal ahead of the keyring and the endpoint ────────────────

    /// Runs a trustline on the mainnet profile `trustline-mainnet`, which the
    /// injected loader answers and nothing persists, and returns the exit
    /// code, the rendered envelope, the requests the endpoint received and
    /// the initializer's calls.
    async fn run_unpersisted_mainnet() -> (i32, serde_json::Value, usize, usize) {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let _env = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut output = Vec::new();
        let rpc = wiremock::MockServer::start().await;
        let args = TrustlineArgs {
            profile: Some("trustline-mainnet".to_owned()),
            from: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN".to_owned(),
            asset: "USDC".to_owned(),
            limit_stroops: None,
            classic_base: None,
            timeout_seconds: None,
            business_id: None,
        };
        let code = run_with_dependencies(
            &args,
            crate::test_rpc::ImplicitSelection::loader(&rpc.uri()),
            crate::test_rpc::counting_initializer(&calls),
            &mut output,
        )
        .await;
        let rendered: serde_json::Value = serde_json::from_slice(&output).unwrap();
        let requests = rpc.received_requests().await.unwrap().len();
        (code, rendered, requests, calls.get())
    }

    /// Without `mainnet-write` a mainnet profile is refused at entry,
    /// before halt, the keyring initializer and any request.
    #[cfg(not(feature = "mainnet-write"))]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn run_refuses_mainnet_before_keyring_and_any_request() {
        let (code, rendered, requests, calls) = run_unpersisted_mainnet().await;
        assert_eq!(code, 1, "a mainnet trustline must exit with code 1");
        assert_eq!(rendered["error"]["code"], "network.mainnet_write_forbidden");
        assert_eq!(requests, 0, "a mainnet trustline must send no request");
        assert_eq!(calls, 0, "the keyring is never initialized");
    }

    /// With `mainnet-write` the write context loads the stored profile, and
    /// an absent profile file refuses before the keyring initializer and
    /// before any request.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn run_refuses_mainnet_before_keyring_and_any_request() {
        let (code, rendered, requests, calls) = run_unpersisted_mainnet().await;
        assert_eq!(code, 1, "a mainnet trustline must exit with code 1");
        assert_eq!(rendered["error"]["code"], "validation.profile_not_found");
        assert_eq!(requests, 0, "a mainnet trustline must send no request");
        assert_eq!(calls, 0, "the keyring is never initialized");
    }

    /// A mainnet profile selected without `--profile` refuses before the
    /// keyring, in both builds.
    async fn assert_implicit_selection_refused(source: crate::test_rpc::ImplicitSource) {
        let selection = crate::test_rpc::ImplicitSelection::new(source);
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut output = Vec::new();
        let args = usdc_args();
        let code = run_with_dependencies(
            &args,
            crate::test_rpc::ImplicitSelection::loader("https://rpc.example.invalid"),
            crate::test_rpc::counting_initializer(&calls),
            &mut output,
        )
        .await;
        assert_eq!(code, 1);
        let rendered: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(
            rendered["error"]["code"], "profile.protected_requires_explicit_profile",
            "{}: {rendered}",
            selection.name
        );
        assert_eq!(calls.get(), 0, "the keyring is never initialized");
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_mainnet_profile_named_by_the_variable_refuses() {
        assert_implicit_selection_refused(crate::test_rpc::ImplicitSource::Env).await;
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn a_mainnet_profile_saved_as_default_refuses() {
        assert_implicit_selection_refused(crate::test_rpc::ImplicitSource::Default).await;
    }

    // ── keyring store initialisation ordering ─────────────────────────────────

    #[tokio::test]
    #[serial_test::serial]
    async fn run_initialises_keyring_store_before_signer_resolution() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use stellar_agent_core::error::AuthError;

        // The keyring initialiser must be invoked on the run() path, after the
        // profile load and before the signer is resolved from the keyring.
        // Both dependencies are injected, so no OS keychain or on-disk profile
        // is touched and no process-global keyring store is registered — hence
        // this test needs no `#[serial]`.  The injected initialiser returns an
        // error so the run bails at that step, which proves the store
        // initialisation gates the path ahead of signer resolution.
        let profile_loaded = Arc::new(AtomicBool::new(false));
        let init_invoked = Arc::new(AtomicBool::new(false));

        let loaded_writer = Arc::clone(&profile_loaded);
        let loaded_reader = Arc::clone(&profile_loaded);
        let init_writer = Arc::clone(&init_invoked);
        let mut output = Vec::new();

        let args = TrustlineArgs {
            profile: Some("keyring-order-test".to_owned()),
            from: String::new(),
            asset: String::new(),
            limit_stroops: None,
            classic_base: None,
            timeout_seconds: None,
            business_id: Some(String::new()),
        };

        let code = run_with_dependencies(
            &args,
            move |_name| {
                loaded_writer.store(true, Ordering::SeqCst);
                Ok(Profile::builder_testnet_named(
                    "keyring-order-test",
                    "stellar-agent-signer",
                    "keyring-order-test",
                    "stellar-agent-nonce",
                    "keyring-order-test",
                )
                .build())
            },
            move || {
                assert!(
                    loaded_reader.load(Ordering::SeqCst),
                    "profile must be loaded before the keyring store is initialised"
                );
                init_writer.store(true, Ordering::SeqCst);
                Err(WalletError::Auth(AuthError::KeyringNotFound {
                    cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
                }))
            },
            &mut output,
        )
        .await;

        let rendered: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(
            rendered["error"]["code"], "auth.keyring_not_found",
            "the initialization precedes the checks of the arguments"
        );
        assert!(
            init_invoked.load(Ordering::SeqCst),
            "run must initialise the keyring store before resolving the signer"
        );
        assert_eq!(
            code, 1,
            "run must surface the keyring init failure instead of reaching signer resolution"
        );
    }

    /// The limit is checked first, then the holder, the business id and the asset.
    #[test]
    #[serial_test::serial]
    fn arguments_are_checked_in_order() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let profile = Profile::builder_testnet_named("order", "s", "a", "n", "a").build();
        let mut args = TrustlineArgs {
            profile: Some("order".to_owned()),
            from: String::new(),
            asset: String::new(),
            limit_stroops: Some(-1),
            classic_base: None,
            timeout_seconds: None,
            business_id: Some(String::new()),
        };
        let code = |args: &TrustlineArgs| {
            let refused =
                TrustlineRun::new(args, "order").and_then(|run| run.resolve(&profile).map(drop));
            refused.err().and_then(|e| e.error).unwrap().code
        };
        let limit = code(&args);
        args.limit_stroops = None;
        let holder = code(&args);
        args.from = ONE_ENVELOPE_FROM.to_owned();
        let id = code(&args);
        args.business_id = None;
        let asset = code(&args);
        assert_eq!(
            [limit.as_str(), holder.as_str(), id.as_str(), asset.as_str()],
            [
                "trustline.invalid_limit",
                "trustline.invalid_from",
                "validation.business_id_required",
                "trustline.denomination_refused"
            ]
        );
    }

    // ── One envelope on stdout ────────────────────────────────────────────────

    const ONE_ENVELOPE_FROM: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    /// The testnet issuer the wallet pins for USDC.
    const ONE_ENVELOPE_ISSUER: &str = stellar_agent_stablecoin::pins::USDC_TESTNET_ISSUER;

    /// A `USDT` line, which the wallet opens for no issuer.
    const USDT: &str = "USDT:GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    /// An entry of the denylist of known lookalikes.
    const EURAU_LOOKALIKE: &str = "EURAU:GCMHTNLK3N2QYQENZTJAKO34J3GGNL26BILAWPWVRB37JLV7TXDBHNFT";

    /// A `USDC` trustline of [`ONE_ENVELOPE_FROM`] that sets no option.
    fn usdc_args() -> TrustlineArgs {
        TrustlineArgs {
            profile: None,
            from: ONE_ENVELOPE_FROM.to_owned(),
            asset: "USDC".to_owned(),
            limit_stroops: None,
            classic_base: None,
            timeout_seconds: None,
            business_id: None,
        }
    }

    /// The preview a `USDC:<issuer>` trustline renders when the issuer sets
    /// no flags.
    fn usdc_preview() -> TrustlinePreview {
        let resolved = resolve_trustline_asset(
            &format!("USDC:{ONE_ENVELOPE_ISSUER}"),
            change(None),
            stellar_agent_core::profile::caip2::Caip2::Testnet,
        )
        .unwrap();
        let flags = AccountFlagsView::from_raw(0);
        TrustlinePreview::build(resolved, change(None), Some(&flags), false)
    }

    /// The result of the workflow for a submitted `USDC` trustline.
    fn usdc_result() -> PaymentResult {
        PaymentResult {
            envelope_xdr: String::new(),
            fee: None,
            cross_check: Some(
                stellar_agent_network::cross_check::CrossCheckOutcome::Skipped(
                    stellar_agent_core::cross_check::CrossCheckSkip::OracleNotConfigured,
                ),
            ),
            submitted: serde_json::from_value(json!({
                "tx_hash": "ab".repeat(32), "ledger": 7, "signer_kind": "keyring",
            }))
            .unwrap(),
            sac_payment: None,
        }
    }

    /// The success payload `result` gives a `USDC` trustline.
    fn submitted_usdc(
        preview: Option<&TrustlinePreview>,
        result: &PaymentResult,
    ) -> Result<TrustlineSubmitted, Envelope<()>> {
        let chain = stellar_agent_core::profile::caip2::Caip2::Testnet;
        submitted(&usdc_args(), chain, preview, result)
    }

    /// A result without its preview, submission or witness status is an error,
    /// never `null` under `"status": "submitted"`.
    #[test]
    fn an_incomplete_result_is_an_error() {
        let preview = usdc_preview();
        let mut unsent = usdc_result();
        unsent.submitted = None;
        let mut unwitnessed = usdc_result();
        unwitnessed.cross_check = None;
        for (part, preview, result) in [
            ("preview", None, usdc_result()),
            ("submission", Some(&preview), unsent),
            ("witness", Some(&preview), unwitnessed),
        ] {
            let refused = submitted_usdc(preview, &result).unwrap_err();
            assert_eq!(
                refused.error.unwrap().code,
                "internal.unexpected_state",
                "{part}"
            );
        }
    }

    /// A submitted trustline prints exactly one JSON document: the result
    /// envelope, with the preview nested at `data.preview`.
    #[test]
    fn a_submitted_trustline_prints_one_envelope_with_the_preview_in_data() {
        let preview = usdc_preview();
        let mut out = Vec::new();
        let code = render_trustline_outcome(
            &mut out,
            Some(trustline_preview_view(&preview)),
            submitted_usdc(Some(&preview), &usdc_result()),
        );
        assert_eq!(code, 0);
        let envelope = crate::common::render::single_json_document(&out);
        assert_eq!(envelope["ok"], true, "{envelope}");
        let data = &envelope["data"];
        assert_eq!(data["status"], "submitted", "{envelope}");
        assert_eq!(data["tx_hash"], "ab".repeat(32), "{envelope}");
        assert_eq!(data["ledger"], 7, "{envelope}");
        assert_eq!(
            data["cross_check"],
            json!({"status": "skipped", "reason": "oracle_not_configured"}),
            "{envelope}"
        );
        assert_eq!(data["preview"]["code"], "USDC", "{envelope}");
        assert_eq!(data["preview"]["issuer"], ONE_ENVELOPE_ISSUER, "{envelope}");
        assert_eq!(
            data["preview"]["gate_decision"]["kind"], "proceed",
            "{envelope}"
        );
        assert!(data.get("stage").is_none(), "{envelope}");
    }

    /// A submitted trustline whose envelope cannot be written or flushed
    /// exits `1`: the result never reached the caller.
    #[test]
    fn a_submitted_trustline_whose_output_fails_exits_one() {
        use crate::common::render::FailingWriter;
        let preview = usdc_preview();
        for mut writer in [FailingWriter::Write, FailingWriter::Flush] {
            let code = render_trustline_outcome(
                &mut writer,
                Some(trustline_preview_view(&preview)),
                submitted_usdc(Some(&preview), &usdc_result()),
            );
            assert_eq!(code, 1, "{writer:?}");
        }
    }

    /// Returns only the account entries from `accounts` whose ledger keys the
    /// `getLedgerEntries` request `body` asked for.
    fn requested_ledger_entries_for(
        body: &serde_json::Value,
        accounts: &[&str],
    ) -> serde_json::Value {
        let requested: Vec<&str> = body["params"]["keys"]
            .as_array()
            .map(|keys| keys.iter().filter_map(serde_json::Value::as_str).collect())
            .unwrap_or_default();
        let mut result =
            stellar_agent_test_support::signed_envelope::ledger_entries_result_for(accounts);
        if let Some(entries) = result["entries"].as_array_mut() {
            entries.retain(|entry| {
                entry["key"]
                    .as_str()
                    .is_some_and(|key| requested.contains(&key))
            });
        }
        result
    }

    /// Runs a `USDC` trustline of profile `name` with `--fee fee` against a
    /// mocked endpoint, under a profile fee cap of 1000 stroops, and returns
    /// the one envelope it printed and the methods the endpoint received.
    async fn run_with_fee(name: &str, fee: &str) -> (serde_json::Value, Vec<String>) {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let rpc = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(|request: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let result = match body["method"].as_str().unwrap_or("") {
                    "getLedgerEntries" => requested_ledger_entries_for(
                        &body,
                        &[ONE_ENVELOPE_FROM, ONE_ENVELOPE_ISSUER],
                    ),
                    "getNetwork" => {
                        stellar_agent_test_support::signed_envelope::get_network_result(
                            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                        )
                    }
                    other => crate::test_rpc::operational_result(other)
                        .unwrap_or_else(|| serde_json::json!({})),
                };
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": result,
                }))
            })
            .mount(&rpc)
            .await;
        let mut profile =
            Profile::builder_testnet_named(name, "svc-one-envelope", ONE_ENVELOPE_FROM, "n", "a")
                .with_noop_engine()
                .build();
        profile.rpc_url = rpc.uri();
        profile.classic_max_fee_per_op_stroops = Some(1000);
        profile.audit_log_path = home.path().join("audit").join(format!("{name}.jsonl"));
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let audit_key = &profile.audit_log_hash_chain_key_id;
        KeyringEntry::new(&audit_key.service, &audit_key.account)
            .unwrap()
            .set_password(&URL_SAFE_NO_PAD.encode([0x3a; 32]))
            .unwrap();

        let args = TrustlineArgs {
            profile: Some(name.to_owned()),
            from: ONE_ENVELOPE_FROM.to_owned(),
            asset: format!("USDC:{ONE_ENVELOPE_ISSUER}"),
            limit_stroops: None,
            classic_base: Some(fee.to_owned()),
            timeout_seconds: None,
            business_id: None,
        };
        let mut out = Vec::new();
        let loaded = profile.clone();
        let code =
            run_with_dependencies(&args, move |_| Ok(loaded.clone()), || Ok(()), &mut out).await;
        assert_eq!(code, 1);
        let envelope = crate::common::render::single_json_document(&out);
        let methods: Vec<String> = rpc
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter_map(|request| {
                serde_json::from_slice::<serde_json::Value>(&request.body)
                    .ok()
                    .and_then(|body| body["method"].as_str().map(str::to_owned))
            })
            .collect();
        (envelope, methods)
    }

    /// A failure after the preview stage prints exactly one JSON document:
    /// the error envelope, with the preview nested at `error.details.preview`.
    ///
    /// `--fee 5000` above the profile's 1000-stroop cap passes every gate up
    /// to the preview and fails at the fee cap check after it, before any
    /// submission.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_failure_after_the_preview_prints_one_envelope_with_the_preview_in_details() {
        let (envelope, methods) = run_with_fee("trustline-one-envelope", "5000").await;

        assert_eq!(envelope["ok"], false, "{envelope}");
        assert_eq!(
            envelope["error"]["code"], "fees.percentile_exceeds_cap",
            "{envelope}"
        );
        let preview = &envelope["error"]["details"]["preview"];
        assert_eq!(preview["code"], "USDC", "{envelope}");
        assert_eq!(preview["issuer"], ONE_ENVELOPE_ISSUER, "{envelope}");
        assert_eq!(preview["gate_decision"]["kind"], "proceed", "{envelope}");
        assert!(
            !methods
                .iter()
                .any(|m| m == "getFeeStats" || m == "sendTransaction"),
            "the fee cap check fails before any later request: {methods:?}"
        );
    }

    /// The fee is parsed with the envelope build, before the policy and the
    /// preview, so a malformed fee refuses with one envelope that carries no
    /// preview, before the fee-statistics request or any submission.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_malformed_fee_refuses_before_the_preview() {
        let (envelope, methods) = run_with_fee("trustline-malformed-fee", "bogus").await;

        assert_eq!(envelope["ok"], false, "{envelope}");
        assert_eq!(
            envelope["error"]["code"], "trustline.invalid_fee",
            "{envelope}"
        );
        assert!(envelope["error"].get("details").is_none(), "{envelope}");
        assert!(
            !methods
                .iter()
                .any(|m| m == "getFeeStats" || m == "sendTransaction"),
            "the fee parse fails before any later request: {methods:?}"
        );
        let invalid_from = validate_from_address("not-a-g-strkey")
            .expect_err("non-G-strkey must produce trustline.invalid_from");
        assert_eq!(invalid_from.error.unwrap().code, "trustline.invalid_from");
        assert!(validate_from_address(ONE_ENVELOPE_FROM).is_ok());
    }

    // ── Endpoint identity: one client, checked before the issuer read ──────

    /// A persisted `Noop` profile named `name` whose endpoint is `rpc_url`,
    /// with its audit key and the signer of `SEED` seeded in the mock keyring
    /// store, under a temporary data root. Returns the profile, the signer's
    /// G-strkey, and the guards to hold.
    fn seeded_trustline_profile(
        name: &str,
        rpc_url: &str,
    ) -> (
        Profile,
        String,
        stellar_agent_test_support::sandbox::StateSandbox,
        stellar_agent_test_support::StellarAgentHomeGuard,
    ) {
        const SEED: [u8; 32] = [0x5d; 32];
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let home_guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let from = stellar_agent_test_support::signed_envelope::account_id_for_seed(SEED);
        let mut profile = Profile::builder_testnet_named(name, "svc-endpoint", &from, "n", "a")
            .with_noop_engine()
            .build();
        profile.rpc_url = rpc_url.to_owned();
        profile.audit_log_path = home.path().join("audit").join(format!("{name}.jsonl"));
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let audit_key = &profile.audit_log_hash_chain_key_id;
        KeyringEntry::new(&audit_key.service, &audit_key.account)
            .unwrap()
            .set_password(&URL_SAFE_NO_PAD.encode([0x3a; 32]))
            .unwrap();
        let signer = &profile.mcp_signer_default;
        KeyringEntry::new(&signer.service, &signer.account)
            .unwrap()
            .set_password(
                &stellar_agent_test_support::testnet_strkeys::strkey_from_seed(
                    stellar_agent_test_support::testnet_strkeys::VERSION_PRIVATE_KEY,
                    &SEED,
                ),
            )
            .unwrap();
        crate::common::identity_fixture::store_signer_identity_of_seed(name, &profile, SEED);
        (profile, from, home, home_guard)
    }

    /// A `USDC` trustline builds one client: the endpoint check is its first
    /// request, ahead of the issuer read, and the reads and the send go
    /// through it. The submit layer checks it again, so two `getNetwork`. A
    /// submission of the same arguments records the keyring signer.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_trustline_checks_the_endpoint_first_and_sends_through_one_client() {
        const NAME: &str = "trustline-one-client";
        let from = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x5d; 32]);
        let server = crate::test_rpc::ClassicRpc::testnet(&[&from, ONE_ENVELOPE_ISSUER])
            .serve()
            .await;
        let (profile, from, _home, _home_guard) = seeded_trustline_profile(NAME, &server.uri());
        let args = TrustlineArgs {
            profile: Some(NAME.to_owned()),
            from,
            asset: format!("USDC:{ONE_ENVELOPE_ISSUER}"),
            limit_stroops: None,
            classic_base: Some("auto".to_owned()),
            timeout_seconds: None,
            business_id: None,
        };
        let mut out = Vec::new();
        let loaded = profile.clone();
        let (code, built) = crate::test_rpc::clients_built_by(run_with_dependencies(
            &args,
            move |_| Ok(loaded.clone()),
            || Ok(()),
            &mut out,
        ))
        .await;
        let envelope = crate::common::render::single_json_document(&out);
        let methods = crate::test_rpc::methods(&server).await;

        assert_eq!(code, 0, "{envelope}");
        assert_eq!(built, 1, "one client reads and sends");
        assert_eq!(methods.first().map(String::as_str), Some("getNetwork"));
        assert_eq!(crate::test_rpc::network_checks(&methods), 2, "{methods:?}");
        assert!(
            methods.iter().any(|m| m == "sendTransaction"),
            "{methods:?}"
        );

        let result = run_payment(
            &args.flags(),
            Request::Trustline(&TrustlineRun::new(&args, NAME).unwrap().request()),
            &ResolvedProfileName::from_flag(NAME),
            &profile,
            ProfileOrigin::Persisted,
            &NetworkContext::from_profile(&profile),
            || Ok(()),
        )
        .await
        .map_err(trustline_error)
        .unwrap()
        .continue_value()
        .unwrap();
        assert_eq!(
            result.submitted.unwrap().signer_kind,
            Some(stellar_agent_network::SubmissionSignerKind::Keyring)
        );
    }

    /// An endpoint serving another network is refused before the issuer read,
    /// with the mismatch code and no preview.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_endpoint_serving_another_network_is_refused_before_the_issuer_read() {
        const NAME: &str = "trustline-endpoint-mismatch";
        let from = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x5d; 32]);
        let endpoint = crate::test_rpc::ClassicRpc::testnet(&[&from, ONE_ENVELOPE_ISSUER]);
        endpoint.report("Test SDF Future Network ; October 2022");
        let server = endpoint.serve().await;
        let (profile, from, _home, _home_guard) = seeded_trustline_profile(NAME, &server.uri());
        let args = TrustlineArgs {
            profile: Some(NAME.to_owned()),
            from,
            asset: format!("USDC:{ONE_ENVELOPE_ISSUER}"),
            limit_stroops: None,
            classic_base: None,
            timeout_seconds: None,
            business_id: None,
        };
        let mut out = Vec::new();
        let loaded = profile.clone();
        let code =
            run_with_dependencies(&args, move |_| Ok(loaded.clone()), || Ok(()), &mut out).await;
        let envelope = crate::common::render::single_json_document(&out);

        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            envelope["error"]["code"], "network.endpoint_network_mismatch",
            "{envelope}"
        );
        assert!(
            envelope["error"].get("details").is_none(),
            "an endpoint refusal carries no preview: {envelope}"
        );
        assert_eq!(
            crate::test_rpc::methods(&server).await,
            ["getNetwork"],
            "the endpoint check precedes the issuer read and every later read"
        );
        let unusable = Profile::builder_testnet_named(NAME, "svc-endpoint", "a", "n", "a")
            .rpc_url("not a url")
            .with_noop_engine()
            .build();
        let mut out = Vec::new();
        let code = run_admitted(
            &args,
            &ResolvedProfileName::from_flag(NAME),
            &unusable,
            &NetworkContext::from_profile(&unusable),
            || Ok(()),
            &mut out,
        )
        .await;
        let envelope = crate::common::render::single_json_document(&out);
        assert_eq!(code, 1, "{envelope}");
        assert_eq!(envelope["error"]["code"], "trustline.rpc_init_failed");
    }

    /// Runs a `USDC` trustline of the seeded profile `name` against `server`
    /// and returns the exit code and the printed envelope.
    async fn readiness_run(name: &str, server: &wiremock::MockServer) -> (i32, serde_json::Value) {
        let (profile, from, _home, _home_guard) = seeded_trustline_profile(name, &server.uri());
        let args = TrustlineArgs {
            profile: Some(name.to_owned()),
            from,
            asset: format!("USDC:{ONE_ENVELOPE_ISSUER}"),
            limit_stroops: None,
            classic_base: None,
            timeout_seconds: None,
            business_id: None,
        };
        let mut out = Vec::new();
        let loaded = profile.clone();
        let code =
            run_with_dependencies(&args, move |_| Ok(loaded.clone()), || Ok(()), &mut out).await;
        (code, crate::common::render::single_json_document(&out))
    }

    /// A trustline checks the endpoint's identity, then its health and the
    /// close time of its latest ledger, and reads the issuer only after both
    /// checks.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_trustline_checks_readiness_before_the_issuer_read() {
        let from = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x5d; 32]);
        let server = crate::test_rpc::ClassicRpc::testnet(&[&from, ONE_ENVELOPE_ISSUER])
            .serve()
            .await;

        let (code, envelope) = readiness_run("trustline-readiness-order", &server).await;
        let methods = crate::test_rpc::methods(&server).await;

        assert_eq!(code, 0, "{envelope}");
        assert_eq!(
            methods[..4],
            ["getNetwork", "getHealth", "getLedgers", "getLedgerEntries"],
            "identity, then readiness, then the issuer read: {methods:?}"
        );
    }

    /// An endpoint whose latest ledger closed beyond the readiness bound is
    /// refused with `network.endpoint_not_ready` before the issuer read.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_stale_endpoint_is_refused_before_the_issuer_read() {
        let from = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x5d; 32]);
        let endpoint = crate::test_rpc::ClassicRpc::testnet(&[&from, ONE_ENVELOPE_ISSUER]);
        endpoint.close_ledgers_ago(120);
        let server = endpoint.serve().await;

        let (code, envelope) = readiness_run("trustline-readiness-stale", &server).await;

        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            envelope["error"]["code"], "network.endpoint_not_ready",
            "{envelope}"
        );
        assert_eq!(
            crate::test_rpc::methods(&server).await,
            ["getNetwork", "getHealth", "getLedgers"],
            "a stale endpoint answers no issuer read"
        );
    }

    /// An endpoint that reports a status other than healthy is refused with
    /// `network.endpoint_not_ready` before its latest ledger and the issuer
    /// are read.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_unhealthy_endpoint_is_refused_before_the_issuer_read() {
        let from = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x5d; 32]);
        let endpoint = crate::test_rpc::ClassicRpc::testnet(&[&from, ONE_ENVELOPE_ISSUER]);
        endpoint.report_health("unhealthy");
        let server = endpoint.serve().await;

        let (code, envelope) = readiness_run("trustline-readiness-unhealthy", &server).await;

        assert_eq!(code, 1, "{envelope}");
        assert_eq!(
            envelope["error"]["code"], "network.endpoint_not_ready",
            "{envelope}"
        );
        assert!(
            envelope["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("status \"unhealthy\"")),
            "the refusal names the status: {envelope}"
        );
        assert_eq!(
            crate::test_rpc::methods(&server).await,
            ["getNetwork", "getHealth"],
            "an unhealthy endpoint answers no ledger or issuer read"
        );
    }

    /// `--timeout-seconds` bounds the confirmation poll; without it the
    /// profile's `submit_timeout_seconds` does.
    #[tokio::test]
    #[serial_test::serial]
    async fn timeout_flag_falls_back_to_the_profile() {
        for (name, configured, flag) in [
            ("trustline-timeout-flag", 17, Some(1)),
            ("trustline-timeout-set", 1, None),
        ] {
            let from = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x5d; 32]);
            let server = crate::test_rpc::ClassicRpc::testnet(&[&from, ONE_ENVELOPE_ISSUER])
                .with_script(|method, _, body| {
                    (method == "getTransaction").then(|| {
                        json!({
                            "status": "NOT_FOUND",
                            "txHash": body["params"]["hash"],
                            "latestLedger": 2000,
                            "oldestLedger": 1
                        })
                    })
                })
                .serve()
                .await;
            let (mut profile, from, _home, _home_guard) =
                seeded_trustline_profile(name, &server.uri());
            profile.submit_timeout_seconds = Some(configured);
            let args = TrustlineArgs {
                profile: Some(name.to_owned()),
                from,
                asset: format!("USDC:{ONE_ENVELOPE_ISSUER}"),
                limit_stroops: None,
                classic_base: None,
                timeout_seconds: flag,
                business_id: None,
            };
            let mut out = Vec::new();
            let code =
                run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(()), &mut out).await;
            let envelope = crate::common::render::single_json_document(&out);
            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["details"]["timeout_seconds"], 1,
                "{envelope}"
            );
        }
    }

    mod enrolled_failure_tests {
        use super::*;
        use stellar_agent_core::error::AuthError;

        #[test]
        fn signer_load_failure_codes() {
            let cases: [(WalletError, &str); 4] = [
                (
                    WalletError::Auth(AuthError::EnrolledSignerUnpinned {
                        profile: "mainnet".into(),
                        reason: "placeholder",
                    }),
                    "auth.enrolled_signer_unpinned",
                ),
                (
                    WalletError::Auth(AuthError::EnrolledSignerMismatch {
                        profile: "mainnet".into(),
                        enrolled: "A".into(),
                        derived: "B".into(),
                    }),
                    "auth.enrolled_signer_mismatch",
                ),
                (
                    WalletError::Auth(AuthError::KeyringNotFound {
                        cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
                    }),
                    "auth.keyring_not_found",
                ),
                (
                    WalletError::Auth(AuthError::KeyringPlatformError {
                        detail: "credential store unavailable".into(),
                    }),
                    "auth.keyring_platform_error",
                ),
            ];
            for (e, code) in cases {
                let message = e.to_string();
                let envelope = trustline_error(PaymentError::Wallet(e));
                let err = envelope.error.expect("error envelope");
                assert_eq!(err.code, code);
                assert_eq!(err.message, message);
            }
        }

        // ── A consent row queued after the pre-flight ────────────────────────────

        /// A consent row queued after the audit pre-flight, while the verb reads
        /// the clawback opt-in, is in the log before the signing key loads.
        ///
        /// The writer is cached in-process by an earlier keyed call. A read hook at
        /// the attestation key queues the row during the opt-in read; a read hook
        /// at the signer coordinate records whether the row is in the log when the
        /// signing key loads. No signer is seeded, so the verb refuses there.
        #[tokio::test]
        #[serial_test::serial]
        #[allow(clippy::unwrap_used, reason = "test-only fixture construction")]
        async fn trustline_logs_a_consent_row_queued_after_its_pre_flight_before_the_signer_loads()
        {
            use std::sync::atomic::{AtomicBool, Ordering};
            use std::sync::{Arc, Mutex};

            use base64::Engine as _;
            use stellar_agent_core::audit_log::{AuditEntry, AuditOutbox, AuditWriterRegistry};
            use stellar_agent_test_support::keyring_mock::{ReadHook, install_with_read_hooks};

            const NAME: &str = "trustline-drain";
            const FROM: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
            use stellar_agent_stablecoin::pins::USDC_TESTNET_ISSUER as ISSUER;

            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                home.path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let rpc = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(|request: &wiremock::Request| {
                    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                    let result = match body["method"].as_str().unwrap_or("") {
                        "getLedgerEntries" => requested_ledger_entries_for(&body, &[FROM, ISSUER]),
                        "getNetwork" => {
                            stellar_agent_test_support::signed_envelope::get_network_result(
                                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                            )
                        }
                        "getFeeStats" => serde_json::json!({}),
                        other => crate::test_rpc::operational_result(other)
                            .unwrap_or_else(|| serde_json::json!({})),
                    };
                    wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": body["id"],
                        "result": result,
                    }))
                })
                .mount(&rpc)
                .await;
            let mut profile = Profile::builder_testnet_named(
                NAME,
                "svc-trustline-drain",
                FROM,
                "n-svc",
                "n-acct",
            )
            .with_noop_engine()
            .build();
            profile.rpc_url = rpc.uri();
            profile.audit_log_path = home.path().join("audit").join(format!("{NAME}.jsonl"));
            let log_path = profile.audit_log_path.clone();

            let queued = Arc::new(AtomicBool::new(false));
            let seen = Arc::new(Mutex::new(Vec::new()));
            let queue_hook = {
                let queued = Arc::clone(&queued);
                let log_path = log_path.clone();
                let outbox_store = stellar_agent_network::keyring::KeyringTipAnchorStore::shared(
                    &profile.audit_log_hash_chain_key_id,
                    &log_path,
                );
                Arc::new(move || {
                    if queued.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    AuditOutbox::for_log(&log_path, outbox_store.clone())
                        .append(&AuditEntry::new_approval_attested(
                            "TrustlineClawbackOptIn",
                            "stellar_trustline_commit",
                            None,
                            "queued-trustline-consent",
                            "cli",
                            "queued-consent",
                        ))
                        .unwrap();
                }) as Arc<dyn Fn() + Send + Sync>
            };
            let signer_hook = {
                let seen = Arc::clone(&seen);
                let log_path = log_path.clone();
                Arc::new(move || {
                    seen.lock().unwrap().push(
                        std::fs::read_to_string(&log_path)
                            .unwrap_or_default()
                            .contains(r#""kind":"approval_attested""#),
                    );
                }) as Arc<dyn Fn() + Send + Sync>
            };
            install_with_read_hooks(vec![
                ReadHook::new(
                    &profile.attestation_key_id.service,
                    &profile.attestation_key_id.account,
                    queue_hook,
                ),
                ReadHook::new(
                    &profile.mcp_signer_default.service,
                    &profile.mcp_signer_default.account,
                    signer_hook,
                ),
            ])
            .unwrap();
            for coord in [
                &profile.audit_log_hash_chain_key_id,
                &profile.attestation_key_id,
            ] {
                keyring_core::Entry::new(&coord.service, &coord.account)
                    .unwrap()
                    .set_password(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x3a; 32]),
                    )
                    .unwrap();
            }
            crate::common::identity_fixture::store_signer_identity_of_account(NAME, &profile);

            // An earlier keyed call caches the writer in this process.
            let _cached = AuditWriterRegistry::get_or_open_keyed(
                NAME,
                &log_path,
                stellar_agent_network::keyring::keyed_audit_access(
                    &profile,
                    NAME,
                    stellar_agent_core::audit_log::BindingCheck::Enforce,
                )
                .unwrap(),
            )
            .unwrap();

            let args = TrustlineArgs {
                profile: Some(NAME.to_owned()),
                from: FROM.to_owned(),
                asset: format!("USDC:{ISSUER}"),
                limit_stroops: None,
                classic_base: None,
                timeout_seconds: None,
                business_id: None,
            };
            let loaded = profile.clone();
            let code = run_with_dependencies(
                &args,
                move |_| Ok(loaded.clone()),
                || Ok(()),
                &mut std::io::sink(),
            )
            .await;
            assert_eq!(code, 1, "no signer is seeded");
            assert!(
                queued.load(Ordering::SeqCst),
                "the opt-in read loaded the attestation key"
            );
            let seen = seen.lock().unwrap().clone();
            assert!(!seen.is_empty(), "the verb reached the signer load");
            assert!(
                seen.iter().all(|in_log| *in_log),
                "the consent row must be in the log when the signing key loads: {seen:?}"
            );
        }
    }

    mod witness {
        use super::*;
        use crate::test_rpc::{
            ACCOUNT_SEQUENCE, ClassicRpc, PRIMARY_CREDENTIAL, PRIMARY_CREDENTIAL_TOKEN,
            account_key, account_xdr, assert_pending_row_carries_witness, credential_primary,
            fail_read_of_with_text, methods, sent,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use stellar_agent_test_support::keyring_mock::{ReadHook, install_with_read_hooks};

        #[derive(Debug)]
        enum Case {
            Pass,
            Source,
            Issuer,
            Unavailable,
            Invalid,
            Skipped,
            Cap(Option<u32>),
            Transport,
            Absent,
            Clawback,
            /// The account read after this many prompt ones stalls.
            Slow(usize),
            Cosigner,
            /// Another signed policy takes its place while the signer loads.
            Replaced,
            /// The signer's entry disappears between its load and the signature.
            Lost,
            /// The removal of this asset, whose issuer has these flags or is gone.
            Removal(String, Option<u32>),
        }

        async fn exercise(case: Case) {
            let from = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x5d; 32]);
            let removal = matches!(case, Case::Removal(..));
            let (asset, issuer_flags) = match &case {
                Case::Removal(asset, flags) => (asset.clone(), *flags),
                // `YUSDC` would be another asset.
                Case::Clawback => (format!("yUSDC:{ONE_ENVELOPE_ISSUER}"), Some(8)),
                _ => (format!("USDC:{ONE_ENVELOPE_ISSUER}"), Some(0)),
            };
            let issuer = asset.split_once(':').unwrap().1;
            let with_issuer = |rpc: ClassicRpc, flags: Option<u32>| match flags {
                Some(flags) => {
                    rpc.with_entry(account_key(issuer), account_xdr(issuer, 0, flags, ""))
                }
                None => rpc,
            };
            let cosigned =
                stellar_agent_test_support::signed_envelope::account_id_for_seed([0x6e; 32]);
            let primary_rpc = ClassicRpc::testnet(&[&from, &cosigned]);
            let primary_flags = issuer_flags.filter(|_| !matches!(case, Case::Absent));
            let primary_rpc = with_issuer(primary_rpc, primary_flags);
            let primary = primary_rpc.clone().serve().await;
            let oracle_rpc = ClassicRpc::testnet(&[&cosigned]).with_entry(
                account_key(&from),
                account_xdr(
                    &from,
                    if matches!(case, Case::Source) {
                        ACCOUNT_SEQUENCE + 9
                    } else {
                        ACCOUNT_SEQUENCE
                    },
                    0,
                    "",
                ),
            );
            let oracle_flags = if matches!(case, Case::Issuer) {
                Some(2)
            } else {
                issuer_flags
            };
            let oracle_rpc = with_issuer(oracle_rpc, oracle_flags);
            if matches!(case, Case::Unavailable) {
                oracle_rpc.report(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE);
            }
            let oracle = oracle_rpc.serve().await;
            // A profile name holds at most 64 characters and no colon.
            let label = if removal {
                let code = asset.split_once(':').unwrap().0;
                format!("removal {code} {issuer_flags:?}")
            } else {
                format!("{case:?}")
            };
            let name = format!("trustline witness {label}").to_ascii_lowercase();
            let (mut profile, from, _dir, _home) = seeded_trustline_profile(&name, &primary.uri());
            profile.oracle_provider_url = if matches!(case, Case::Skipped) {
                None
            } else {
                Some(url::Url::parse(&oracle.uri()).unwrap())
            };
            if matches!(case, Case::Invalid) {
                profile.oracle_provider_url = Some(url::Url::parse("ftp://oracle.test").unwrap());
            }
            if let Case::Cap(fee) = case {
                profile.classic_fee_per_op_stroops = fee;
                profile.classic_max_fee_per_op_stroops = Some(99);
            }
            let policy = crate::test_rpc::rate_limit_policy(&name, "stellar_trustline");
            let replacement = matches!(case, Case::Replaced).then(|| {
                profile.policy.engine = stellar_agent_core::profile::schema::PolicyEngineKind::V1;
                let next = policy.replace("sequence = 1", "sequence = 2");
                let (path, _) = crate::test_rpc::install_signed_policy(&profile, &name, &next);
                let staged = path.with_extension("next");
                std::fs::rename(&path, &staged).unwrap();
                (staged, path)
            });
            let replaced = replacement.is_some();
            let reads = Arc::new(AtomicUsize::new(0));
            let count = reads.clone();
            let signer = profile.mcp_signer_default.clone();
            let lost = matches!(case, Case::Lost);
            let consent_reads = Arc::new(AtomicUsize::new(0));
            let consent_count = consent_reads.clone();
            install_with_read_hooks(vec![
                ReadHook::new(
                    &profile.mcp_signer_default.service,
                    &profile.mcp_signer_default.account,
                    Arc::new(move || {
                        let read = count.fetch_add(1, Ordering::SeqCst);
                        if read == 0
                            && let Some((staged, path)) = &replacement
                        {
                            std::fs::rename(staged, path).unwrap();
                        }
                        if read == 1 && lost {
                            KeyringEntry::new(&signer.service, &signer.account)
                                .unwrap()
                                .delete_credential()
                                .unwrap();
                        }
                    }),
                ),
                ReadHook::new(
                    &profile.attestation_key_id.service,
                    &profile.attestation_key_id.account,
                    Arc::new(move || {
                        consent_count.fetch_add(1, Ordering::SeqCst);
                    }),
                ),
            ])
            .unwrap();
            if replaced {
                crate::test_rpc::install_signed_policy(&profile, &name, &policy);
            }
            if matches!(case, Case::Transport) {
                // The primary carries a configured credential, and the issuer
                // read fails with server text that echoes it beside a URL with
                // a path; the scrub is what keeps both out of the output.
                credential_primary(&mut profile);
                fail_read_of_with_text(
                    &primary,
                    &account_key(ONE_ENVELOPE_ISSUER),
                    format!(
                        "upstream {PRIMARY_CREDENTIAL} refused at https://rpc.test/private-route"
                    ),
                )
                .await;
            }
            KeyringEntry::new(
                &profile.audit_log_hash_chain_key_id.service,
                &profile.audit_log_hash_chain_key_id.account,
            )
            .unwrap()
            .set_password(&URL_SAFE_NO_PAD.encode([0x3a; 32]))
            .unwrap();
            KeyringEntry::new(
                &profile.mcp_signer_default.service,
                &profile.mcp_signer_default.account,
            )
            .unwrap()
            .set_password(
                stellar_strkey::ed25519::PrivateKey([0x5d; 32])
                    .as_unredacted()
                    .to_string()
                    .as_str(),
            )
            .unwrap();
            crate::common::identity_fixture::store_signer_identity_of_seed(
                &name, &profile, [0x5d; 32],
            );
            let mut args = TrustlineArgs {
                profile: Some(name.clone()),
                from,
                asset: asset.clone(),
                limit_stroops: removal.then_some(0),
                classic_base: None,
                timeout_seconds: None,
                business_id: None,
            };
            if matches!(case, Case::Cosigner) {
                args.from = cosigned;
            }
            let budget = std::time::Duration::from_secs(1);
            let _budget = if let Case::Slow(prompt) = case {
                primary_rpc.stall_after("getLedgerEntries", prompt, budget * 3);
                Some(stellar_agent_network::operational::set_readiness_budget_for_test(budget))
            } else {
                None
            };
            if matches!(case, Case::Clawback) {
                opt_in(&name, &args, &profile).await;
                assert_eq!(reads.load(Ordering::SeqCst), 0);
                assert!(!sent(&primary).await);
            }
            let mut out = Vec::new();
            let started = std::time::Instant::now();
            let rc =
                run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(()), &mut out).await;
            if matches!(case, Case::Slow(_)) {
                assert!(started.elapsed() < budget * 3, "the read is cut");
            }
            let value = crate::common::render::single_json_document(&out);
            let refusal = match case {
                Case::Source | Case::Issuer => Some("simulation.divergence"),
                Case::Unavailable | Case::Invalid => Some("network.witness_unavailable"),
                Case::Cap(Some(99)) => Some("trustline.fee_resolution_failed"),
                Case::Cap(_) => Some("fees.percentile_exceeds_cap"),
                Case::Transport => Some("network.rpc_unreachable"),
                Case::Absent => Some("trustline.gate_refused"),
                Case::Slow(_) => Some("network.endpoint_not_ready"),
                Case::Cosigner => Some("auth.signer_key_mismatch"),
                Case::Replaced => Some("trustline.submit_failed"),
                Case::Lost => Some("trustline.sign_failed"),
                _ => None,
            };
            if let Some(code) = refusal {
                assert_eq!(rc, 1, "{value}");
                assert_eq!(value["error"]["code"], code, "{value}");
                // Only the signer load itself can tell a key that is not the
                // source's, and the recorder follows the signature.
                assert_eq!(
                    reads.load(Ordering::SeqCst),
                    match case {
                        Case::Cosigner => 1,
                        Case::Replaced | Case::Lost => 2,
                        _ => 0,
                    }
                );
                assert!(!sent(&primary).await);
                if !matches!(
                    case,
                    Case::Transport | Case::Absent | Case::Slow(_) | Case::Cap(Some(99))
                ) {
                    assert_eq!(value["error"]["details"]["preview"]["code"], "USDC");
                }
                let message = value["error"]["message"].as_str().unwrap();
                if matches!(case, Case::Source) {
                    assert!(
                        message.contains("source account sequence (sequence delta 9)"),
                        "{message}"
                    );
                }
                if matches!(case, Case::Replaced) {
                    assert!(
                        message.contains("the signed policy changed after trustline evaluated it"),
                        "{message}"
                    );
                }
                if matches!(case, Case::Issuer) {
                    assert!(message.contains("issuer account flags"), "{message}");
                }
                if let Case::Cap(fee) = case {
                    assert!(methods(&oracle).await.is_empty());
                    let expected = match fee {
                        Some(99) => "is below the minimum of 100 stroops",
                        Some(_) => "classic_fee_per_op_stroops must not exceed",
                        None => "the default per-operation fee 100 stroops exceeds",
                    };
                    assert!(message.contains(expected), "{message}");
                }
                if matches!(case, Case::Transport) {
                    let rendered = value.to_string();
                    assert!(!rendered.contains(PRIMARY_CREDENTIAL_TOKEN), "{rendered}");
                    assert!(!rendered.contains("private-route"), "{rendered}");
                    // The echoed host remains: the server text reached the
                    // refusal, and the scrub removed the rest.
                    assert!(message.contains("rpc.test"), "{message}");
                }
            } else {
                assert_eq!(rc, 0, "{value}");
                // The signer entry is read twice, both after the witness: once
                // when the signer loads and once when it signs.
                assert_eq!(reads.load(Ordering::SeqCst), 2);
                assert_eq!(
                    value["data"]["cross_check"]["status"],
                    if matches!(case, Case::Skipped) {
                        "skipped"
                    } else {
                        "passed"
                    }
                );
                if matches!(case, Case::Skipped) {
                    assert!(methods(&oracle).await.is_empty());
                } else {
                    assert_pending_row_carries_witness(&profile, &oracle.uri());
                }
            }
            let preview = &value["data"]["preview"];
            if refusal.is_none() {
                let (code, issuer) = asset.split_once(':').unwrap();
                assert_eq!(
                    (&preview["code"], &preview["issuer"]),
                    (&json!(code), &json!(issuer))
                );
            }
            if removal {
                assert_eq!(preview["limit_stroops"], "0", "{preview}");
                assert_eq!(preview["gate_decision"]["kind"], "proceed", "{preview}");
                assert_eq!(
                    preview["issuer_flags"]["auth_clawback_enabled"].as_bool(),
                    issuer_flags.map(|flags| flags == 8),
                    "{preview}"
                );
                assert!(sent(&primary).await);
                assert_eq!(consent_reads.load(Ordering::SeqCst), 0);
                let store = default_approval_dir().unwrap().join(format!("{name}.toml"));
                assert!(!store.exists(), "a removal parks no opt-in request");
            }
        }

        /// The ordinary opt-in stands under its attestation key alone: a key
        /// with spaces around it, a key equal to the owner's and an
        /// unreadable key each read as no opt-in, with the code at `warn` and
        /// no key in the log. A protected profile without a policy accepts no
        /// opt-in, and this one lacks the owner's presence.
        fn assert_opt_in_readers(name: &str, args: &TrustlineArgs, profile: &Profile) {
            use stellar_agent_core::profile::schema::KeyringEntryRef;
            let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let run = TrustlineRun::new(args, name).unwrap();
            let (code, issuer) = args.asset.split_once(':').unwrap();
            let read = || {
                let mut found = false;
                let logs = stellar_agent_test_support::with_captured_logs(|| {
                    found = run.opted_in(profile, (code, issuer), None, now_ms);
                });
                (found, logs)
            };
            let entry = |at: &KeyringEntryRef| KeyringEntry::new(&at.service, &at.account).unwrap();
            let attestation = entry(&profile.attestation_key_id);
            let owner = entry(&KeyringEntryRef::default_owner_key(name));
            let key = attestation.get_password().unwrap();
            assert!(read().0, "the consented opt-in stands");
            let upper = code.to_ascii_uppercase();
            assert!(
                !run.opted_in(profile, (&upper, issuer), None, now_ms),
                "a consent to {code} covers no {upper}"
            );

            let protected = Profile::builder_testnet_named(name, "svc-endpoint", "a", "n", "a")
                .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
                .build();
            assert_eq!(protected.attestation_key_id, profile.attestation_key_id);
            assert!(!run.opted_in(&protected, (code, issuer), None, now_ms));

            attestation.set_password(&format!(" {key} ")).unwrap();
            let padded = read();
            attestation.set_password(&key).unwrap();
            owner.set_password(&key).unwrap();
            let owned = read();
            owner.delete_credential().unwrap();
            for ((found, logs), code) in [
                (padded, "approval.key_decode_failed"),
                (owned, "validation.key_matches_owner_public_key"),
            ] {
                assert!(!found, "{code}");
                assert!(logs.contains("WARN") && logs.contains(code), "{logs}");
                assert!(!logs.contains(&key), "the raw value is never logged");
            }
            stellar_agent_test_support::keyring_mock::inject_no_logon_session(
                &profile.attestation_key_id.service,
                &profile.attestation_key_id.account,
            )
            .unwrap();
            assert!(!read().0, "an unreadable key reads as no opt-in");
            assert!(read().0, "the injected failure is spent");
        }

        /// Without the audit key the run refuses and parks no opt-in. With it
        /// the run and its repeat name one parked opt-in, which `approve`
        /// consents to.
        async fn opt_in(name: &str, args: &TrustlineArgs, profile: &Profile) {
            profile_loader::save_to_dir(
                name,
                profile,
                &stellar_agent_core::profile::schema::default_profile_dir().unwrap(),
            )
            .unwrap();
            let audit = KeyringEntry::new(
                &profile.audit_log_hash_chain_key_id.service,
                &profile.audit_log_hash_chain_key_id.account,
            )
            .unwrap();
            let key = audit.get_password().unwrap();
            audit.delete_credential().unwrap();
            let store = default_approval_dir().unwrap().join(format!("{name}.toml"));
            for audited in [false, true] {
                if audited {
                    audit.set_password(&key).unwrap();
                }
                let mut out = Vec::new();
                let rc =
                    run_with_dependencies(args, |_| Ok(profile.clone()), || Ok(()), &mut out).await;
                let value = crate::common::render::single_json_document(&out);
                assert_eq!(rc, 1, "{value}");
                assert_eq!(store.exists(), audited, "{value}");
                if audited {
                    let mut out = Vec::new();
                    let rc =
                        run_with_dependencies(args, |_| Ok(profile.clone()), || Ok(()), &mut out)
                            .await;
                    let again = crate::common::render::single_json_document(&out);
                    assert_eq!(rc, 1, "{again}");
                    assert_one_opt_in_request(name, &value, &again);
                    KeyringEntry::new(
                        &profile.attestation_key_id.service,
                        &profile.attestation_key_id.account,
                    )
                    .unwrap()
                    .set_password(&URL_SAFE_NO_PAD.encode([0x4b; 32]))
                    .unwrap();
                    approve_opt_in(name, &value, true).await;
                    assert_opt_in_readers(name, args, profile);
                } else {
                    assert_eq!(value["error"]["code"], "audit.chain_key_unavailable");
                }
            }
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn an_account_read_past_the_readiness_deadline_refuses() {
            exercise(Case::Slow(0)).await;
            exercise(Case::Slow(1)).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn a_signer_other_than_the_source_is_refused() {
            exercise(Case::Cosigner).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn a_failed_signature_keeps_its_code() {
            exercise(Case::Lost).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn a_policy_replaced_after_the_evaluation_refuses_before_the_send() {
            exercise(Case::Replaced).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn clawback_opt_in_is_parked_after_the_audit_and_then_accepted() {
            exercise(Case::Clawback).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn trustline_witness_records_result_and_rows() {
            exercise(Case::Pass).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn source_disagreement_precedes_signer() {
            exercise(Case::Source).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn issuer_disagreement_keeps_preview() {
            exercise(Case::Issuer).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn unavailable_oracle_precedes_signer() {
            exercise(Case::Unavailable).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn invalid_oracle_precedes_signer() {
            exercise(Case::Invalid).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn no_oracle_reports_skipped() {
            exercise(Case::Skipped).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn profile_fee_cap_keeps_preview_before_witness() {
            exercise(Case::Cap(Some(101))).await;
            exercise(Case::Cap(None)).await;
            exercise(Case::Cap(Some(99))).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn issuer_transport_error_is_scrubbed() {
            exercise(Case::Transport).await;
        }
        #[tokio::test]
        #[serial_test::serial]
        async fn absent_issuer_refuses_gate() {
            exercise(Case::Absent).await;
        }

        /// A holder removes a line that the wallet refuses to open, one whose
        /// issuer allows clawback and one whose issuer is gone. `usdc` of the
        /// USDC issuer is a line of its own.
        #[tokio::test]
        #[serial_test::serial]
        async fn a_removal_sends_without_the_checks_of_a_new_line() {
            for (asset, issuer_flags) in [
                (USDT.to_owned(), Some(0)),
                (EURAU_LOOKALIKE.to_owned(), Some(0)),
                (format!("usdc:{ONE_ENVELOPE_ISSUER}"), Some(8)),
                (format!("USDC:{ONE_ENVELOPE_ISSUER}"), None),
            ] {
                exercise(Case::Removal(asset, issuer_flags)).await;
            }
        }
    }

    /// The mainnet pipeline over the fixture's stored profile, ceremony and
    /// routed endpoints.
    #[cfg(feature = "mainnet-write")]
    pub(crate) mod protected_full {
        use super::*;
        use std::sync::Arc;

        use serde_json::Value;
        use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
        use stellar_agent_test_support::WarningCapture;
        use stellar_agent_test_support::signed_envelope::get_network_result;

        use crate::common::protected_write_fixture::{
            AGENT_SEED, DESTINATION, ISSUER, PinnedClock, ProtectedWriteFixture, Spec,
            TRUSTLINE_ASSET, assert_no_invalidation, balance_floor, minimum_reserve,
            refusal_warnings, trustline_rule,
        };
        use crate::common::signer_ceremony::signer_resolutions_on_this_thread;
        use crate::test_rpc::{ACCOUNT_SEQUENCE, ClassicRpc, account_key, account_xdr};

        use stellar_agent_stablecoin::pins::USDC_TESTNET_ISSUER as TESTNET_ISSUER;

        /// The native balance the mocked endpoints report for every account.
        const BALANCE: i64 = 100_000_000_000;
        /// The protocol reserve of an account without subentries.
        const RESERVE: i64 = 10_000_000;
        /// The issuer flag that enables clawback on the assets it issues.
        const AUTH_CLAWBACK_ENABLED: u32 = 0x8;

        fn agent() -> String {
            stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED)
        }

        /// An endpoint funding the agent and the destination, and reporting
        /// the network's USDC issuer with `issuer_flags`.
        pub(crate) fn ledger(mainnet: bool, issuer_flags: u32) -> ClassicRpc {
            let agent = agent();
            let (rpc, issuer) = if mainnet {
                (ClassicRpc::mainnet(&[&agent, DESTINATION]), ISSUER)
            } else {
                (ClassicRpc::testnet(&[&agent, DESTINATION]), TESTNET_ISSUER)
            };
            rpc.with_entry(
                account_key(issuer),
                account_xdr(issuer, ACCOUNT_SEQUENCE, issuer_flags, ""),
            )
        }

        pub(crate) fn spec(name: &'static str) -> Spec {
            Spec::new(name)
                .primary(ledger(true, 0))
                .oracle(ledger(true, 0))
        }

        /// A trustline from the agent to [`TRUSTLINE_ASSET`] on the
        /// fixture's profile.
        pub(crate) fn protected_args(fixture: &ProtectedWriteFixture) -> TrustlineArgs {
            TrustlineArgs {
                profile: Some(fixture.name.to_owned()),
                from: fixture.agent.g.clone(),
                asset: TRUSTLINE_ASSET.to_owned(),
                limit_stroops: None,
                classic_base: None,
                timeout_seconds: None,
                business_id: Some(crate::common::business_entry::fresh_business_id()),
            }
        }

        pub(crate) struct Run {
            pub(crate) code: i32,
            pub(crate) envelope: Value,
        }

        impl Run {
            fn code(&self) -> &str {
                self.envelope["error"]["code"].as_str().unwrap_or("")
            }
            fn message(&self) -> &str {
                self.envelope["error"]["message"].as_str().unwrap_or("")
            }
        }

        pub(crate) async fn run(fixture: &ProtectedWriteFixture, args: &TrustlineArgs) -> Run {
            let mut out = Vec::new();
            let code =
                run_with_dependencies(args, fixture.loader(), fixture.initializer(), &mut out)
                    .await;
            Run {
                code,
                envelope: crate::common::render::single_json_document(&out),
            }
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        async fn cli_primary_success_keeps_receipt_unresolved() {
            use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
            let oracle = ledger(true, 0).with_script(|method, _, body| {
                (method == "getTransaction").then(|| {
                    serde_json::json!({
                        "status": "NOT_FOUND",
                        "txHash": body["params"]["hash"],
                        "latestLedger": 2000,
                        "oldestLedger": 1
                    })
                })
            });
            let fixture = Spec::new("trustline-primary-observation")
                .primary(ledger(true, 0))
                .oracle(oracle)
                .rules(vec![trustline_rule("allow", "")])
                .build()
                .await;
            let result = run(&fixture, &protected_args(&fixture)).await;
            assert_eq!(result.code, 0, "{}", result.envelope);
            let tx_hash = result.envelope["data"]["tx_hash"]
                .as_str()
                .unwrap()
                .to_owned();
            assert_eq!(fixture.sent_envelopes().await.len(), 1);
            let receipts = ReceiptStore::open(fixture.name).unwrap().all().unwrap();
            assert_eq!(receipts.len(), 1);
            assert_eq!(receipts[0].status, ReceiptStatus::Pending);
            assert_eq!(receipts[0].ledger, None);
            assert!(receipts[0].submitted);
            assert_eq!(receipts[0].tx_hash, tx_hash);
            assert_eq!(receipts[0].sequence, ACCOUNT_SEQUENCE + 1);
            assert!(receipts[0].unsigned_envelope_sha256.is_some());
            assert_eq!(
                fixture.window_body()["operations"]["records"][0]["state"],
                "sent_outcome_unknown"
            );
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        async fn cli_unresolved_pair_refuses_before_signing() {
            let primary = ledger(true, 0);
            let oracle = ledger(true, 0).with_script(|method, _, body| {
                (method == "getTransaction").then(|| {
                    serde_json::json!({
                        "status": "NOT_FOUND",
                        "txHash": body["params"]["hash"],
                        "latestLedger": 2000,
                        "oldestLedger": 1
                    })
                })
            });
            let fixture = Spec::new("trustline-unresolved-pair")
                .primary(primary.clone())
                .oracle(oracle)
                .rules(vec![trustline_rule("allow", "")])
                .build()
                .await;
            let base_ms = now();
            let clock = PinnedClock::new(base_ms);
            let first = run(&fixture, &protected_args(&fixture)).await;
            assert_eq!(first.code, 0, "{}", first.envelope);
            let a_tx_hash = first.envelope["data"]["tx_hash"]
                .as_str()
                .unwrap()
                .to_owned();
            primary.advance_sequence(&agent(), -1);
            clock.hand.set(base_ms + 5_000);
            let signers_before = signer_resolutions_on_this_thread();

            let mut second = protected_args(&fixture);
            second.limit_stroops = Some(50_000_000);
            let refused = run(&fixture, &second).await;
            assert_eq!(refused.code, 1, "{}", refused.envelope);
            assert_eq!(
                refused.code(),
                "submission.tx_already_submitted",
                "{}",
                refused.envelope
            );
            assert_eq!(
                refused.envelope["error"]["details"]["tx_hash"], a_tx_hash,
                "{}",
                refused.envelope
            );
            assert!(
                refused.envelope["error"]["details"]
                    .get("envelope_hash")
                    .is_none()
            );
            assert!(
                refused.envelope["error"]["details"]
                    .get("earliest_retry_ms")
                    .is_none()
            );
            assert!(
                refused.envelope["error"]["details"]["recovery"]
                    .get("earliest_retry_ms")
                    .is_none()
            );
            assert_eq!(
                refused.envelope["error"]["details"]["recovery"]["retry_time_unavailable"],
                "MissingBound"
            );
            assert_eq!(signer_resolutions_on_this_thread(), signers_before);
            assert_eq!(fixture.sent_envelopes().await.len(), 1);
        }

        /// A real browser listener gates the signer, authorization, and submission.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn direct_mainnet_confirmation_requires_uv_before_signing() {
            for (name, flags, verdict) in [
                ("trustline-browser-no-uv", 1, "allow"),
                ("trustline-browser-uv", 5, "allow"),
                ("trustline-browser-required-no-uv", 1, "require_approval"),
                ("trustline-browser-required-uv", 5, "require_approval"),
            ] {
                let mut fixture = spec(name)
                    .rules(vec![trustline_rule(verdict, "")])
                    .build()
                    .await;
                fixture.present_in_browser(flags);
                let before = signer_resolutions_on_this_thread();
                let result = run(&fixture, &protected_args(&fixture)).await;
                if verdict == "require_approval" && flags == 1 {
                    assert_eq!(
                        result.code(),
                        "approval.presence_invalid",
                        "{}",
                        result.envelope
                    );
                    assert!(fixture.authorization_records().is_empty());
                    assert!(fixture.sent_envelopes().await.is_empty());
                    assert!(fixture.audit_rows("approval_attested").is_empty());
                    assert_eq!(signer_resolutions_on_this_thread(), before);
                } else {
                    assert_eq!(result.code, 0, "{}", result.envelope);
                    assert_eq!(fixture.sent_envelopes().await.len(), 1);
                    assert_eq!(signer_resolutions_on_this_thread(), before + 1);
                    crate::common::protected_authority_tests::assert_authorized(
                        &fixture,
                        verdict == "require_approval",
                        0,
                    )
                    .await;
                }
            }
        }

        fn now() -> u64 {
            stellar_agent_core::timefmt::now_unix_ms().unwrap()
        }

        async fn assert_refused_before_confirmation(
            fixture: &ProtectedWriteFixture,
            run: &Run,
            code: &str,
        ) {
            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.code(), code, "{}", run.envelope);
            assert!(
                fixture.authorization_records().is_empty(),
                "no authorization record"
            );
            assert!(
                fixture.pending_entries().is_empty(),
                "no confirmation entry"
            );
            assert!(fixture.sent_envelopes().await.is_empty(), "nothing is sent");
        }

        /// The audit writer is acquired before the signing key loads, at the
        /// business id lookup of `classic_start`. With the profile's keyed
        /// audit writer held from the start by another handle, as a writer of
        /// another process holds it, the mainnet trustline refuses with the
        /// writer's refusal before the confirmation: no authorization record,
        /// no confirmation entry, no signer resolution, no consent ceremony,
        /// and nothing sent.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_writer_held_from_the_start_refuses_at_the_lookup_before_the_signer() {
            let fixture = spec("mainnet-trustline-held-writer").build().await;
            let profile = fixture.profile();
            // The enrollment ceremony left this process's registry holding the
            // writer; dropping that entry leaves the log to the handle below.
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(fixture.name);
            let _held = stellar_agent_network::audit_acquisition::open_unregistered(
                &profile,
                fixture.name,
                crate::common::profile_access::ProfileOrigin::Persisted,
            )
            .unwrap_or_else(|e| panic!("the test holds the keyed writer: {e}"));
            let resolutions = signer_resolutions_on_this_thread();

            let run = run(&fixture, &protected_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "audit.chain_key_unavailable").await;
            assert!(
                run.message().contains("audit.writer_locked"),
                "{}",
                run.envelope
            );
            assert_eq!(
                signer_resolutions_on_this_thread(),
                resolutions,
                "no signer resolution"
            );
            fixture.assert_no_consent_ceremony();
        }

        /// The audit writer is acquired before the signing key loads, at the
        /// trustline's own audit preflight. A first run under a business id
        /// cancels its ceremony and leaves the operation waiting. The rerun
        /// under the same id resumes it, so the lookup in `classic_start`
        /// finds the record, and another handle then takes the writer at the
        /// rerun's fee statistics read, which an automatic fee makes in the
        /// build between the lookup and the preflight. The rerun
        /// refuses with the writer's code at the preflight: it shows no
        /// summary, runs no ceremony, leaves the waiting entry as it was,
        /// resolves no signer and sends nothing.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_trustline_preflight_refuses_a_writer_taken_after_the_lookup() {
            use stellar_agent_core::error::{ApprovalFailure, WalletError};
            let late = crate::common::protected_write_fixture::LateWriter::default();
            let mut fixture = Spec::new("mainnet-trustline-late-writer")
                .primary(late.on(ledger(true, 0), "getFeeStats"))
                .oracle(ledger(true, 0))
                .build()
                .await;
            let mut args = protected_args(&fixture);
            args.business_id = Some("late-writer".to_owned());
            // An automatic fee reads the fee statistics in the build, which
            // follows the lookup and precedes the preflight.
            args.classic_base = Some("auto".to_owned());
            fixture.present_with(|_: &crate::common::presence::driver::Ceremony| {
                Err(WalletError::Approval(ApprovalFailure::PresenceCanceled))
            });
            let first = run(&fixture, &args).await;
            assert_eq!(first.code, 1, "canceled: {}", first.envelope);
            let entries = fixture.pending_entries();
            assert_eq!(entries.len(), 1, "{entries:?}");
            let (summaries, ceremonies) = (fixture.summaries().len(), fixture.ceremonies().len());
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(fixture.name);
            late.arm(&fixture);
            let resolutions = signer_resolutions_on_this_thread();

            let run = run(&fixture, &args).await;

            assert_eq!(late.held(), Ok(true), "the late handle holds the writer");
            assert_eq!(run.code, 1, "late writer: {}", run.envelope);
            assert_eq!(
                run.code(),
                "audit.chain_key_unavailable",
                "late writer: {}",
                run.envelope
            );
            assert!(
                run.message().contains("audit.writer_locked"),
                "late writer: {}",
                run.envelope
            );
            assert_eq!(
                fixture.summaries().len(),
                summaries,
                "late writer: no summary is shown"
            );
            assert_eq!(
                fixture.ceremonies().len(),
                ceremonies,
                "late writer: no ceremony runs"
            );
            assert_eq!(
                fixture.pending_entries(),
                entries,
                "late writer: the waiting entry stays as it was"
            );
            assert_eq!(
                signer_resolutions_on_this_thread(),
                resolutions,
                "late writer: no signer resolution"
            );
            assert!(
                fixture.sent_envelopes().await.is_empty(),
                "late writer: nothing is sent"
            );
        }

        /// Operational check: the build checks the primary's identity, then
        /// its health and latest ledger, and reads the issuer only after
        /// both checks.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_endpoint_checks_precede_the_issuer_read() {
            let fixture = Spec::new("mainnet-trustline-readiness-order")
                .primary(ledger(true, 0))
                .oracle(ledger(true, 0))
                .build()
                .await;

            let _run = run(&fixture, &protected_args(&fixture)).await;

            let methods = fixture.primary_methods().await;
            assert_eq!(
                methods.get(..4),
                Some(
                    ["getNetwork", "getHealth", "getLedgers", "getLedgerEntries"]
                        .map(str::to_owned)
                        .as_slice()
                ),
                "identity, then readiness, then the issuer read: {methods:?}"
            );
            let checks = methods.iter().filter(|m| *m == "getHealth").count();
            assert_eq!(checks, 2, "once per build: {methods:?}");
        }

        /// Operational check: a primary whose latest ledger closed beyond the
        /// readiness bound refuses with `network.endpoint_not_ready` before
        /// any account read, before the summary is shown and before an entry
        /// is parked.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_stale_endpoint_refuses_before_the_issuer_read() {
            let primary = ledger(true, 0);
            let fixture = Spec::new("mainnet-trustline-readiness-stale")
                .primary(primary.clone())
                .oracle(ledger(true, 0))
                .build()
                .await;
            primary.close_ledgers_ago(120);

            let run = run(&fixture, &protected_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "network.endpoint_not_ready").await;
            assert_eq!(
                fixture.primary_methods().await,
                ["getNetwork", "getHealth", "getLedgers"],
                "a stale endpoint answers no account read"
            );
            fixture.assert_no_consent_ceremony();
        }

        /// Accept: the trustline is witnessed through the routed oracle,
        /// signed through the keyring handle and sent once.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        async fn mainnet_time_bounds_trustline() {
            let fixture = spec("mainnet-trustline-accept").build().await;

            let built_at_ms = now();
            let _clock = PinnedClock::new(built_at_ms);
            let (capture, _guard) = WarningCapture::capture(None);
            let run = run(&fixture, &protected_args(&fixture)).await;

            assert_eq!(run.code, 0, "{}", run.envelope);
            let sent = fixture.sent_envelopes().await;
            assert_eq!(sent.len(), 1);
            fixture.assert_signed_by_agent(&sent[0]);
            crate::common::protected_write_fixture::assert_deadline_bound(&sent[0], built_at_ms);
            let data = &run.envelope["data"];
            assert_eq!(data["status"], "submitted", "{}", run.envelope);
            assert_eq!(data["action"], "change_trust");
            assert_eq!(data["code"], "USDC");
            assert_eq!(data["ledger"], 1005);
            assert!(!fixture.oracle_methods().await.is_empty());
            assert!(fixture.open_authorizations(now()).is_empty());
            assert_no_invalidation(&fixture, &capture);
            crate::common::protected_authority_tests::assert_consumption_owed(&fixture);
        }

        /// Elapsed bound: a confirmation one second past the prepared
        /// envelope's on-chain deadline covers the stored intent, so the
        /// verb rebuilds the envelope with a deadline from the confirmation
        /// time and signs it once; no refusal is logged and nothing is
        /// invalidated.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        async fn mainnet_time_bounds_trustline_elapsed_rebuilds_after_consent() {
            let mut fixture = spec("mainnet-trustline-elapsed").build().await;
            let clock = PinnedClock::new(now());
            fixture.present_past_the_deadline(Arc::clone(&clock.hand));
            let args = protected_args(&fixture);
            let resolutions = signer_resolutions_on_this_thread();
            let (capture, _guard) = WarningCapture::capture(None);

            let run = run(&fixture, &args).await;

            let confirmed_at_ms = stellar_agent_network::clock::now_ms().unwrap();
            drop(clock);
            assert_eq!(run.code, 0, "{}", run.envelope);
            assert!(refusal_warnings(&capture, "resolve_canonical_tx_sign").is_empty());
            let sent = fixture.sent_envelopes().await;
            assert_eq!(sent.len(), 1, "signed once");
            crate::common::protected_write_fixture::assert_deadline_bound(
                &sent[0],
                confirmed_at_ms,
            );
            assert_no_invalidation(&fixture, &capture);
            assert_eq!(signer_resolutions_on_this_thread(), resolutions + 1);
        }

        /// Engine kind: a Noop profile refuses at the engine check.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_noop_engine_refuses_before_the_keyring() {
            let fixture = spec("mainnet-trustline-noop").noop_engine().build().await;

            let run = run(&fixture, &protected_args(&fixture)).await;

            assert_eq!(
                run.code(),
                "network.protected_write_refused",
                "{}",
                run.envelope
            );
            assert!(run.message().contains("Noop"), "{}", run.message());
            assert_eq!(fixture.initializer_calls(), 0);
            assert!(fixture.primary_methods().await.is_empty());
        }

        /// Engine proofs: a signed policy without a `[mainnet]` table refuses
        /// before the confirmation.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_policy_without_the_mainnet_table_refuses() {
            let fixture = spec("mainnet-trustline-pre-enable")
                .pre_enable()
                .build()
                .await;

            let run = run(&fixture, &protected_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "network.mainnet_write_forbidden")
                .await;
            assert!(run.message().contains("[mainnet]"), "{}", run.message());
            assert!(
                run.message().contains("profile enable-mainnet"),
                "{}",
                run.message()
            );
        }

        /// Engine proofs: a tampered policy signature fails the engine build
        /// with the trustline's code.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_tampered_policy_signature_refuses() {
            let fixture = spec("mainnet-trustline-tampered").build().await;
            fixture.tamper_policy_signature();

            let run = run(&fixture, &protected_args(&fixture)).await;

            assert_refused_before_confirmation(
                &fixture,
                &run,
                "trustline.policy_engine_unavailable",
            )
            .await;
        }

        /// Enrollment: a placeholder pin refuses before the confirmation.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_placeholder_pin_refuses_before_the_confirmation() {
            let fixture = spec("mainnet-trustline-unpinned").build().await;
            fixture.unpin_signer();

            let run = run(&fixture, &protected_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "auth.enrolled_signer_unpinned")
                .await;
            fixture.assert_no_consent_ceremony();
        }

        /// Enrollment: a `--from` other than the enrolled key refuses with the
        /// identity rule.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_holder_other_than_the_enrolled_key_refuses() {
            let fixture = spec("mainnet-trustline-other-holder").build().await;
            let mut args = protected_args(&fixture);
            args.from = DESTINATION.to_owned();

            let run = run(&fixture, &args).await;

            assert_refused_before_confirmation(&fixture, &run, "auth.enrolled_identity_unusable")
                .await;
            assert!(
                run.message().contains("public_key_mismatch"),
                "{}",
                run.message()
            );
            assert!(
                run.message().contains(&fixture.agent.g),
                "must name the enrolled signer address: {}",
                run.message()
            );
            assert!(
                run.message()
                    .contains("pass it as the source with `--from`"),
                "must tell the operator to pass the enrolled signer with `--from`: {}",
                run.message()
            );
            assert!(
                !run.message().contains("--repair-identity"),
                "must not suggest --repair-identity: {}",
                run.message()
            );
            assert!(
                !run.message().contains("bind-signer"),
                "must not suggest bind-signer: {}",
                run.message()
            );
            fixture.assert_no_consent_ceremony();
        }

        /// Clawback: a clawback-enabled issuer without an opt-in mints the
        /// opt-in entry and reports the outcome, before any mainnet
        /// confirmation or authorization.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_clawback_issuer_requires_the_opt_in_first() {
            let fixture = Spec::new("mainnet-trustline-clawback")
                .primary(ledger(true, AUTH_CLAWBACK_ENABLED))
                .oracle(ledger(true, AUTH_CLAWBACK_ENABLED))
                .build()
                .await;

            // A fee over the cap refuses before the opt-in is parked.
            let mut args = protected_args(&fixture);
            args.classic_base = Some("501".to_owned());
            let capped = self::run(&fixture, &args).await;
            assert_refused_before_confirmation(&fixture, &capped, "fees.percentile_exceeds_cap")
                .await;

            let run = run(&fixture, &protected_args(&fixture)).await;

            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.envelope["ok"], true, "{}", run.envelope);
            assert_eq!(run.envelope["data"]["outcome"], "clawback_opt_in_required");
            let entries = fixture.pending_entries();
            assert_eq!(entries.len(), 1, "{entries:?}");
            assert_eq!(entries[0].kind_name, "TrustlineClawbackOptIn");
            assert!(fixture.open_authorizations(now()).is_empty());
            assert!(fixture.authorization_records().is_empty());
            assert!(fixture.summaries().is_empty(), "no mainnet confirmation");

            approve_opt_in(fixture.name, &run.envelope, false).await;
            let accepted = self::run(&fixture, &protected_args(&fixture)).await;
            assert_eq!(accepted.code, 0, "{}", accepted.envelope);
            assert_eq!(
                accepted.envelope["data"]["preview"]["issuer_flags"]["auth_clawback_enabled"],
                true
            );
            assert_eq!(fixture.sent_envelopes().await.len(), 1);
            fixture.assert_signed_by_agent(&fixture.sent_envelopes().await[0]);
        }

        /// The home domain an issuer names itself is no identity for the policy.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_issuer_home_domain_is_no_identity() {
            let testnet_asset = format!("USDC:{TESTNET_ISSUER}");
            let criterion = "{ kind = \"home_domain_resolved\" },\n";
            let fixture = Spec::new("testnet-trustline-home-domain")
                .testnet()
                .primary(ClassicRpc::testnet(&[&agent()]).with_entry(
                    account_key(TESTNET_ISSUER),
                    account_xdr(TESTNET_ISSUER, ACCOUNT_SEQUENCE, 0, "issuer.example"),
                ))
                .rules(vec![
                    trustline_rule("allow", criterion).replace(TRUSTLINE_ASSET, &testnet_asset),
                ])
                .build()
                .await;
            let mut args = protected_args(&fixture);
            args.asset = testnet_asset;

            let run = run(&fixture, &args).await;

            assert!(
                run.message().contains("identity_view was not populated"),
                "{}",
                run.envelope
            );
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// The issuer read precedes the reconciliation: when it fails, an
        /// expired hold stays as it is.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_failed_issuer_read_refuses_before_the_reconciliation() {
            for (name, mainnet, issuer) in [
                ("mainnet-trustline-failed-read", true, ISSUER),
                ("testnet-trustline-failed-read", false, TESTNET_ISSUER),
            ] {
                let spec =
                    Spec::new(name).primary(ledger(mainnet, 0).with_script(|method, _, _| {
                        (method == "getLedgerEntries").then(|| serde_json::json!({}))
                    }));
                let fixture = if mainnet {
                    spec.oracle(ledger(true, 0))
                } else {
                    spec.testnet()
                }
                .build()
                .await;
                fixture.seed_expired_hold(&"e3".repeat(32), &"f4".repeat(32));
                let held = fixture.window_body();
                let mut args = protected_args(&fixture);
                args.asset = format!("USDC:{issuer}");

                let run = run(&fixture, &args).await;

                assert_refused_before_confirmation(&fixture, &run, "network.rpc_unreachable").await;
                assert_eq!(fixture.window_body(), held, "{name}");
            }
        }

        /// Clawback: an opt-in removed, changed or expired while the owner
        /// confirms refuses after the rebuild. No authorization opens, no signer
        /// resolves and nothing is sent.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        async fn an_opt_in_lost_during_the_confirmation_withholds_the_signature() {
            for (name, removed, expired) in [
                ("mainnet-trustline-opt-in-removed", true, false),
                ("mainnet-trustline-opt-in-changed", false, false),
                ("mainnet-trustline-opt-in-expired", false, true),
            ] {
                let mut fixture = Spec::new(name)
                    .primary(ledger(true, AUTH_CLAWBACK_ENABLED))
                    .oracle(ledger(true, AUTH_CLAWBACK_ENABLED))
                    .build()
                    .await;
                let requested = run(&fixture, &protected_args(&fixture)).await;
                approve_opt_in(name, &requested.envelope, false).await;
                let opt_in = &requested.envelope["data"]["opt_in_approval"];
                let nonce = opt_in["approval_nonce"].as_str().unwrap().to_owned();
                let expires_ms = opt_in["expires_at_unix_ms"].as_u64().unwrap();
                let clock = expired.then(|| PinnedClock::new(expires_ms - 1_000));
                let hand = clock.as_ref().map(|clock| clock.hand.clone());
                let path = fixture.approval_store_path();
                let mut answer = crate::common::presence::driver::fixture_credential();
                fixture.present_with(move |ceremony| {
                    if let Some(hand) = &hand {
                        hand.set(expires_ms + 1);
                        return answer(ceremony);
                    }
                    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
                    let blob = store
                        .get(&nonce)
                        .unwrap()
                        .attestation_blob_b64
                        .clone()
                        .unwrap();
                    if removed {
                        assert!(store.remove(&nonce).unwrap());
                    }
                    drop(store);
                    let text = std::fs::read_to_string(&path).unwrap();
                    let forged = URL_SAFE_NO_PAD.encode([9; 32]);
                    std::fs::write(&path, text.replace(&blob, &forged)).unwrap();
                    answer(ceremony)
                });
                let resolutions = signer_resolutions_on_this_thread();

                let refused = run(&fixture, &protected_args(&fixture)).await;

                assert_eq!(refused.code, 1, "{}", refused.envelope);
                assert_eq!(
                    refused.code(),
                    "trustline.clawback_opt_in_required",
                    "{}",
                    refused.envelope
                );
                assert!(
                    refused
                        .message()
                        .ends_with(" The signature was withheld and nothing was sent."),
                    "{}",
                    refused.message()
                );
                assert_eq!(
                    refused.envelope["error"]["details"]["preview"]["code"],
                    "USDC"
                );
                assert_eq!(fixture.ceremonies().len(), 1, "the owner confirmed");
                assert_eq!(signer_resolutions_on_this_thread(), resolutions);
                assert!(fixture.authorization_records().is_empty());
                assert!(fixture.audit_rows("value_action_pending").is_empty());
                assert!(fixture.sent_envelopes().await.is_empty());
            }
        }

        /// Clawback: an opt-in entry that cannot be written refuses the
        /// trustline.
        #[cfg(unix)]
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn an_unwritable_approval_directory_refuses_the_clawback_gate() {
            use std::os::unix::fs::PermissionsExt as _;
            let fixture = Spec::new("mainnet-trustline-clawback-store")
                .primary(ledger(true, AUTH_CLAWBACK_ENABLED))
                .oracle(ledger(true, AUTH_CLAWBACK_ENABLED))
                .build()
                .await;
            let dir = fixture
                .approval_store_path()
                .parent()
                .unwrap()
                .to_path_buf();
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();

            let run = run(&fixture, &protected_args(&fixture)).await;

            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(
                run.code(),
                "trustline.clawback_gate_refused",
                "{}",
                run.envelope
            );
            assert!(fixture.authorization_records().is_empty());
            assert!(fixture.summaries().is_empty(), "no mainnet confirmation");
        }

        /// Trustline keyring seed: the enrolled proof reads only the identity
        /// record, so a deleted seed entry surfaces at the signing call as
        /// the keyring's refusal, after the claim. The claimed record keeps
        /// its holds, and its invalidation refuses `NotOpen`.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_deleted_seed_entry_is_signer_unavailable() {
            // The rate limit makes the authorization hold one call.
            let fixture = spec("mainnet-trustline-seed-deleted")
                .rules(vec![trustline_rule(
                    "require_approval",
                    "{ kind = \"rate_limit\", window = \"1d\", max_calls = 10 },\n",
                )])
                .build()
                .await;
            fixture.delete_keyring_entry(&fixture.profile().mcp_signer_default);
            let (capture, _guard) = WarningCapture::capture(None);

            let run = run(&fixture, &protected_args(&fixture)).await;

            assert_eq!(run.code, 1, "{}", run.envelope);
            assert!(run.code().starts_with("auth."), "{}", run.envelope);
            assert!(
                run.message()
                    .ends_with(" The signature was withheld and nothing was sent."),
                "{}",
                run.message()
            );
            capture.assert_cleanup_warning("not_open", "SignerUnavailable");
            let auths = fixture.authorization_records();
            assert_eq!(auths.len(), 1, "{auths:?}");
            assert_eq!(auths[0]["state"], "claimed");
            assert!(auths[0]["claimed_ms"].is_u64());
            assert!(auths[0]["invalidation"].is_null());
            let body = fixture.window_body();
            assert!(
                body["holds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|hold| hold["authorization_id"] == auths[0]["id"]
                        && hold["amount"] == "1"),
                "{body}"
            );
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// Rendering: a resolver refusal renders the withheld text under the
        /// generic code, never as a submit failure.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn a_resolver_refusal_renders_the_withheld_text() {
            let fixture = Spec::new("mainnet-trustline-resolver")
                .primary(ledger(true, 0).with_script(|method, index, _| {
                    (method == "getNetwork" && index == 1)
                        .then(|| get_network_result(TESTNET_PASSPHRASE))
                }))
                .oracle(ledger(true, 0))
                .build()
                .await;

            let run = run(&fixture, &protected_args(&fixture)).await;

            assert_eq!(
                run.code(),
                "network.protected_authorization_refused",
                "{}",
                run.envelope
            );
            assert_eq!(
                run.message(),
                "the protected write was refused; the signature was withheld and nothing was sent"
            );
        }

        /// Rendering: a refusal inside the submit renders the after-signing
        /// text under the generic code.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        async fn a_submit_refusal_renders_the_after_signing_text() {
            let started_at = now();
            let clock = PinnedClock::new(started_at);
            // The script lives on in the pooled mock server after the test,
            // so it holds the clock weakly: the override ends with `clock`.
            let advance = Arc::downgrade(&clock.hand);
            let fixture = Spec::new("mainnet-trustline-submit")
                .primary(ledger(true, 0).with_script(move |method, index, _| {
                    if method == "getNetwork"
                        && index == 2
                        && let Some(clock) = advance.upgrade()
                    {
                        clock.set(started_at + 3_600_000);
                    }
                    None
                }))
                .oracle(ledger(true, 0))
                .build()
                .await;

            // Issuance and authorization share the clock after a delayed setup.
            clock.hand.set(started_at + 6_000);
            let run = run(&fixture, &protected_args(&fixture)).await;

            assert_eq!(
                run.code(),
                "network.protected_authorization_refused",
                "{}",
                run.envelope
            );
            assert_eq!(
                run.message(),
                "the protected write was refused; the submission was refused after signing and \
                 nothing was sent"
            );
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// The base reserve the new trustline adds to the source's reserve.
        const ADDED_RESERVE: i64 = stellar_agent_core::BASE_RESERVE_STROOPS;

        /// The margin at which the trustline, which debits nothing, passes
        /// the reserve it opens alone and crosses it with any fee.
        pub(crate) const FEE_CROSSING_MARGIN: i64 = BALANCE - RESERVE - ADDED_RESERVE;

        /// The envelope fee of the one-operation trustline.
        const TRUSTLINE_FEE: i64 = stellar_agent_core::DEFAULT_CLASSIC_FEE_STROOPS as i64;

        /// The trustline opens a subentry on mainnet: at the raised reserve
        /// plus the fee it signs and sends, and one stroop under it refuses
        /// before any signer is resolved and sends nothing.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_opened_trustline_counts_toward_the_reserve_on_mainnet() {
            let boundary = FEE_CROSSING_MARGIN - TRUSTLINE_FEE;
            for (name, margin) in [
                ("mainnet-trustline-opened-reserve", boundary),
                ("mainnet-trustline-opened-reserve-under", boundary + 1),
            ] {
                let fixture = spec(name)
                    .rules(vec![trustline_rule("allow", &minimum_reserve(margin))])
                    .build()
                    .await;
                let args = protected_args(&fixture);
                let before = signer_resolutions_on_this_thread();

                let run = run(&fixture, &args).await;

                if margin == boundary {
                    assert_eq!(run.code, 0, "{}", run.envelope);
                    assert_eq!(fixture.sent_envelopes().await.len(), 1);
                    assert_eq!(signer_resolutions_on_this_thread(), before + 1);
                } else {
                    assert_eq!(
                        run.code(),
                        "policy.deny.minimum_reserve_breached",
                        "{}",
                        run.envelope
                    );
                    assert_eq!(signer_resolutions_on_this_thread(), before);
                    assert!(fixture.sent_envelopes().await.is_empty());
                }
            }
        }

        /// The agent holds one USDC trustline: 1.6 XLM against a reserve of
        /// 1.5 XLM. Removing it with limit 0 at margin 0 opens no subentry,
        /// so it signs and sends on mainnet and on testnet, however the
        /// caller spells the asset the resolver accepts.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn removing_a_held_trustline_adds_no_reserve() {
            let agent = agent();
            // The code as the caller spells it, and whether it names the issuer.
            // With an issuer the code names the held line in its exact case.
            for (name, mainnet, code, with_issuer) in [
                ("mainnet-trustline-held-removal", true, "USDC", true),
                ("mainnet-trustline-held-lower", true, "usdc", true),
                ("mainnet-trustline-held-bare", true, "usdc", false),
                ("testnet-trustline-held-removal", false, "USDC", true),
                ("testnet-trustline-held-lower", false, "usdc", true),
            ] {
                let issuer = if mainnet { ISSUER } else { TESTNET_ISSUER };
                let (spelling, held) = if with_issuer {
                    (format!("{code}:{issuer}"), code)
                } else {
                    (code.to_owned(), "USDC")
                };
                let (key, entry) = crate::test_rpc::trustline_xdr(&agent, held, issuer, 0, 1, 0);
                let endpoint = || {
                    ledger(mainnet, 0)
                        .with_account(&agent, 16_000_000, 1, 0)
                        .with_entry(key.clone(), entry.clone())
                };
                let asset = format!("{held}:{issuer}");
                let spec = Spec::new(name).primary(endpoint()).rules(vec![
                    trustline_rule("allow", &minimum_reserve(0)).replace(TRUSTLINE_ASSET, &asset),
                ]);
                let fixture = if mainnet {
                    spec.oracle(endpoint())
                } else {
                    spec.testnet()
                }
                .build()
                .await;
                let mut args = protected_args(&fixture);
                args.asset = spelling;
                args.limit_stroops = Some(0);

                let run = run(&fixture, &args).await;

                assert_eq!(run.code, 0, "{name}: {}", run.envelope);
                assert_eq!(fixture.sent_envelopes().await.len(), 1, "{name}");
            }
        }

        /// Under a met balance floor the gate and the resolver read the
        /// floor source, which requests the trustline too: removing the
        /// held trustline at 1.6 XLM against 1.5 XLM signs and sends.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        async fn removing_a_held_trustline_under_a_floor_adds_no_reserve() {
            let agent = agent();
            let criteria = format!("{}{}", minimum_reserve(0), balance_floor(1));
            for (name, mainnet, issuer) in [
                ("mainnet-trustline-floored-removal", true, ISSUER),
                ("testnet-trustline-floored-removal", false, TESTNET_ISSUER),
            ] {
                let (key, entry) = crate::test_rpc::trustline_xdr(&agent, "USDC", issuer, 0, 1, 0);
                let endpoint = || {
                    ledger(mainnet, 0)
                        .with_account(&agent, 16_000_000, 1, 0)
                        .with_entry(key.clone(), entry.clone())
                };
                let asset = format!("USDC:{issuer}");
                let spec = Spec::new(name)
                    .primary(endpoint().entries_at_readiness_ledger())
                    .rules(vec![
                        trustline_rule("allow", &criteria).replace(TRUSTLINE_ASSET, &asset),
                    ]);
                let fixture = if mainnet {
                    spec.oracle(endpoint())
                } else {
                    spec.testnet()
                }
                .build()
                .await;
                fixture.cover_native_history();
                let mut args = protected_args(&fixture);
                args.asset = asset;
                args.limit_stroops = Some(0);

                let run = run(&fixture, &args).await;

                assert_eq!(run.code, 0, "{name}: {}", run.envelope);
                assert_eq!(fixture.sent_envelopes().await.len(), 1, "{name}");
            }
        }

        /// Fee in the policy arguments, mainnet.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_fee_counts_toward_the_reserve_on_mainnet() {
            let fixture = spec("mainnet-trustline-fee-reserve")
                .rules(vec![trustline_rule(
                    "require_approval",
                    &minimum_reserve(FEE_CROSSING_MARGIN),
                )])
                .build()
                .await;

            let run = run(&fixture, &protected_args(&fixture)).await;

            assert_refused_before_confirmation(
                &fixture,
                &run,
                "policy.deny.minimum_reserve_breached",
            )
            .await;
        }

        /// A matched balance floor reads the operating account: the
        /// trustline's fee takes the observed balance below a floor at that
        /// balance.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        async fn the_floor_reads_the_observed_account_on_mainnet() {
            let fixture = Spec::new("mainnet-trustline-floor")
                .primary(ledger(true, 0).entries_at_readiness_ledger())
                .oracle(ledger(true, 0))
                .rules(vec![trustline_rule(
                    "require_approval",
                    &balance_floor(BALANCE),
                )])
                .build()
                .await;
            fixture.cover_native_history();

            let run = run(&fixture, &protected_args(&fixture)).await;

            assert_refused_before_confirmation(&fixture, &run, "account.floor_refused").await;
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_floor_unread_denial_renders_the_trustline_policy_envelope_on_mainnet() {
            let fixture = Spec::new("mainnet-trustline-floor-unread-wire")
                .primary(ledger(true, 0).entries_at_readiness_ledger())
                .oracle(ledger(true, 0))
                .rules(vec![trustline_rule("require_approval", &balance_floor(1))])
                .build()
                .await;
            let signs_before =
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread();
            let mut out = Vec::new();
            let code = run_with_dependencies(
                &protected_args(&fixture),
                fixture.loader(),
                fixture.initializer(),
                &mut out,
            )
            .await;
            let raw = String::from_utf8(out).unwrap();
            assert_eq!(code, 1, "{raw}");
            assert_eq!(
                crate::test_rpc::normalize_request_id(&raw),
                "{\"ok\":false,\"error\":{\"code\":\"account.unread\",\"message\":\"trustline operation denied by operator policy; the operation can be repeated after 300 seconds\"},\"request_id\":\"REQUEST_ID\"}\n"
            );
            assert_eq!(
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(),
                signs_before
            );
            assert!(fixture.sent_envelopes().await.is_empty());
            assert!(
                crate::common::protected_write_fixture::open_authorizations_of(
                    fixture.name,
                    stellar_agent_core::timefmt::now_unix_ms().unwrap()
                )
                .is_empty()
            );
            fixture.assert_no_consent_ceremony();
        }

        /// Fee in the policy arguments, testnet.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn the_fee_counts_toward_the_reserve_on_testnet() {
            let testnet_asset = format!("USDC:{TESTNET_ISSUER}");
            let fixture = Spec::new("testnet-trustline-fee-reserve")
                .testnet()
                .primary(ledger(false, 0))
                .rules(vec![
                    trustline_rule("allow", &minimum_reserve(FEE_CROSSING_MARGIN))
                        .replace(TRUSTLINE_ASSET, &testnet_asset),
                ])
                .build()
                .await;
            let mut args = protected_args(&fixture);
            args.asset = testnet_asset;

            let run = run(&fixture, &args).await;

            assert_eq!(
                run.code(),
                "policy.deny.minimum_reserve_breached",
                "{}",
                run.envelope
            );
            assert!(fixture.sent_envelopes().await.is_empty());
        }

        /// Mainnet `trustline` through the shared submission workflow: a
        /// primary `FAILED` the oracle confirms for the requested hash exits
        /// with the oracle's failure after one send and one oracle lookup.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn mainnet_trustline_failure_the_oracle_confirms_exits_with_its_code() {
            let fixture = Spec::new("mainnet-trustline-oracle-failed")
                .primary(ledger(true, 0).with_script(|method, _, _| {
                    (method == "getTransaction").then(|| {
                        serde_json::json!({"status": "FAILED", "latestLedger": 1006,
                            "oldestLedger": 1, "resultXdr": "AAAAAAAAAGT////7AAAAAA=="})
                    })
                }))
                .oracle(ledger(true, 0).with_script(|method, _, body| {
                    (method == "getTransaction").then(|| {
                        serde_json::json!({"status": "FAILED", "txHash": body["params"]["hash"],
                            "latestLedger": 1006, "oldestLedger": 1,
                            "resultXdr": "AAAAAAAAAGT////3AAAAAA=="})
                    })
                }))
                .build()
                .await;

            let run = run(&fixture, &protected_args(&fixture)).await;

            assert_eq!(run.code, 1, "{}", run.envelope);
            assert_eq!(run.code(), "ledger.op_failed", "{}", run.envelope);
            assert_eq!(fixture.sent_envelopes().await.len(), 1);
            assert_eq!(
                fixture
                    .oracle_methods()
                    .await
                    .iter()
                    .filter(|method| *method == "getTransaction")
                    .count(),
                1
            );
        }

        /// Mainnet `trustline` refuses an unsupported endpoint protocol before readiness reads.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial]
        async fn mainnet_trustline_rejects_unsupported_endpoint_protocol() {
            use std::sync::{
                Arc,
                atomic::{AtomicU32, Ordering},
            };
            let version = Arc::new(AtomicU32::new(30));
            let reported = Arc::clone(&version);
            let fixture = spec("mainnet-trustline-proto-31")
                .primary(ledger(true, 0).with_script(move |method, _, _| {
                    (method == "getNetwork").then(|| {
                        serde_json::json!({
                            "passphrase": stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
                            "protocolVersion": reported.load(Ordering::Relaxed),
                        })
                    })
                }))
                .build()
                .await;
            let args = protected_args(&fixture);

            version.store(31, Ordering::Relaxed);
            let before = fixture.primary.received_requests().await.unwrap().len();
            let refused = run(&fixture, &args).await;
            assert_eq!(refused.code, 1, "{}", refused.envelope);
            assert_eq!(
                refused.code(),
                "network.unsupported_protocol_version",
                "{}",
                refused.envelope
            );
            let methods = crate::test_rpc::methods(&fixture.primary).await;
            assert_eq!(&methods[before..], &["getNetwork"]);
            assert!(fixture.sent_envelopes().await.is_empty());
            fixture.assert_no_consent_ceremony();

            version.store(30, Ordering::Relaxed);
            let allowed = run(&fixture, &args).await;
            assert_eq!(allowed.code, 0, "{}", allowed.envelope);
        }
    }
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn early_observation_precedes_window_gate() {
        use crate::commands::submission_record::intent_gate_fixture::{IntentGateState, home};
        use wiremock::{Mock, MockServer, matchers::method};
        let (_home, _guard) = home();
        let primary = MockServer::start().await;
        let source = stellar_strkey::ed25519::PublicKey([1; 32])
            .to_string()
            .to_string();
        let issuer = stellar_strkey::ed25519::PublicKey([2; 32])
            .to_string()
            .to_string();
        Mock::given(method("POST"))
            .respond_with(crate::test_rpc::ClassicRpc::testnet(&[&source, &issuer]))
            .mount(&primary)
            .await;
        let name = "intent-trustline";
        let mut profile = Profile::builder_testnet_named(name, "signer", &source, "nonce", name)
            .rpc_url(primary.uri())
            .build();
        let state = IntentGateState::seed(name, &mut profile).await;
        let args = TrustlineArgs {
            profile: Some(name.into()),
            from: source,
            asset: format!("USD:{issuer}"),
            limit_stroops: None,
            classic_base: Some("100".into()),
            timeout_seconds: None,
            business_id: None,
        };
        for after in [false, false, true] {
            if after {
                state.after_retention();
            }
            let before = state.bytes();
            let mut out = Vec::new();
            assert_eq!(
                run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(()), &mut out).await,
                1
            );
            let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(
                value["error"]["code"],
                if after {
                    "audit.chain_key_unavailable"
                } else {
                    "policy.deny.rate_limit_exceeded"
                }
            );
            state.assert_closed(&profile, u32::from(!after)).await;
            if after {
                assert_eq!(state.bytes(), before);
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn trustline_policy_load_error_renders_code_and_verb() {
        use stellar_agent_core::profile::schema::PolicyEngineKind;
        use wiremock::{Mock, MockServer, matchers::method};
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let primary = MockServer::start().await;
        let source = stellar_strkey::ed25519::PublicKey([1; 32])
            .to_string()
            .to_string();
        let issuer = stellar_strkey::ed25519::PublicKey([2; 32])
            .to_string()
            .to_string();
        Mock::given(method("POST"))
            .respond_with(crate::test_rpc::ClassicRpc::testnet(&[&source, &issuer]))
            .mount(&primary)
            .await;

        let name = "trustline-load-err";
        let mut v1_profile = Profile::builder_testnet_named(name, "signer", &source, "nonce", name)
            .rpc_url(primary.uri())
            .build();
        v1_profile.policy.engine = PolicyEngineKind::V1;
        let args = TrustlineArgs {
            profile: Some(name.into()),
            from: source.clone(),
            asset: format!("USD:{issuer}"),
            limit_stroops: None,
            classic_base: Some("100".into()),
            timeout_seconds: None,
            business_id: None,
        };
        let mut out = Vec::new();
        let code =
            run_with_dependencies(&args, |_| Ok(v1_profile.clone()), || Ok(()), &mut out).await;
        assert_eq!(code, 1);
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            value["error"]["code"], "trustline.policy_engine_unavailable",
            "{value}"
        );
        let message = value["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("trustline") && message.contains("fail closed"),
            "{message}"
        );

        let mut noop_profile =
            Profile::builder_testnet_named(name, "signer", &source, "nonce", name)
                .rpc_url(primary.uri())
                .build();
        noop_profile.policy.engine = PolicyEngineKind::Noop;
        let entry = &noop_profile.policy_owner_key_id;
        stellar_agent_test_support::keyring_mock::inject_error(
            &entry.service,
            &entry.account,
            keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("locked"))),
        )
        .unwrap();
        let mut out = Vec::new();
        let code =
            run_with_dependencies(&args, |_| Ok(noop_profile.clone()), || Ok(()), &mut out).await;
        assert_eq!(code, 1);
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            value["error"]["code"], "auth.keyring_platform_error",
            "{value}"
        );
        let message = value["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("trustline") && message.contains("fail closed"),
            "{message}"
        );
    }

    /// A protected testnet profile accepts the opt-in the owner consented to
    /// with a passkey under the current policy, and only while it lives. A
    /// consent without the owner's presence is none, and does not hide a later
    /// valid one. A clock that cannot be read refuses as a failed clock.
    #[test]
    #[serial_test::serial]
    fn a_protected_testnet_opt_in_needs_the_policy_and_ends_with_its_lifetime() {
        use stellar_agent_core::approval::AttestedApprover;
        use stellar_agent_core::approval::attest::Surface;
        use stellar_agent_core::approval::fixtures::clawback_opt_in_pending;
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_agent_core::timefmt::{MockClock, now_unix_ms, test_clock};
        let fixture = ProtectedConsentFixture::on_chain("trustline-presence", Caip2::Testnet);
        fixture.write_signed(&fixture.policy_body(
            2,
            &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
        ));
        let policy = fixture.current_policy();
        let args = TrustlineArgs {
            profile: Some(fixture.name().to_owned()),
            from: stellar_agent_test_support::signed_envelope::account_id_for_seed([0x5d; 32]),
            asset: format!("USDC:{ONE_ENVELOPE_ISSUER}"),
            limit_stroops: None,
            classic_base: None,
            timeout_seconds: None,
            business_id: None,
        };
        let run = TrustlineRun::new(&args, fixture.name()).unwrap();
        let profile = fixture.profile();
        let asset = ("USDC", ONE_ENVELOPE_ISSUER);
        let requested = || clawback_opt_in_pending(profile.chain_id.caip2_str(), asset.1);
        drop(fixture.standard_consent(&requested(), &AttestedApprover::Local, Surface::Cli));
        let now_ms = now_unix_ms().unwrap();
        assert!(
            !run.opted_in(profile, asset, Some(&policy), now_ms),
            "a consent without the owner's presence"
        );
        let entry = requested();
        drop(fixture.consent(&entry));
        let now_ms = now_unix_ms().unwrap();
        assert!(run.opted_in(profile, asset, Some(&policy), now_ms));
        assert!(
            !run.opted_in(profile, asset, None, now_ms),
            "no policy, no opt-in"
        );

        let lost = |run: &TrustlineRun<'_>| {
            let refused = run.recheck_opt_in(profile, &policy);
            assert_eq!(
                refused.unwrap_err().error.unwrap().code,
                "trustline.clawback_opt_in_required"
            );
        };
        // The gate has not passed.
        lost(&run);
        let clawback = AccountFlagsView::from_raw(8);
        run.gate.get_or_init(|| {
            ConsentGate::Passed(TrustlinePreview::build(
                resolve_trustline_asset(&args.asset, run.change, profile.chain_id).unwrap(),
                run.change,
                Some(&clawback),
                true,
            ))
        });
        assert!(run.recheck_opt_in(profile, &policy).is_ok());
        let expired = entry.expires_at_unix_ms + 1;
        let _clock = test_clock::install(std::sync::Arc::new(MockClock::new(move || Ok(expired))));
        lost(&run);
        let unreadable = || {
            Err(
                stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                    detail: "clock unavailable".into(),
                    source: None,
                },
            )
        };
        let _failure = test_clock::install(std::sync::Arc::new(MockClock::new(unreadable)));
        let refused = run.recheck_opt_in(profile, &policy).unwrap_err();
        assert_eq!(refused.error.unwrap().code, "wallet.clock_error");

        // The gate reads the clock for the opt-in, then for its request.
        let reads = std::sync::atomic::AtomicUsize::new(0);
        let _second_fails = test_clock::install(std::sync::Arc::new(MockClock::new(move || {
            if reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                return Ok(expired);
            }
            unreadable()
        })));
        let asset = TrustlineAsset {
            code: asset.0.to_owned(),
            issuer: asset.1.to_owned(),
            is_pinned: false,
        };
        let refused = run
            .consent(profile, &asset, Some(&clawback), Some(&policy))
            .unwrap_err();
        assert_eq!(refused.error.unwrap().code, "wallet.clock_error");
    }

    /// On protected testnet two runs name one opt-in request, and after the
    /// owner's passkey consents to it the next run sends.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_protected_testnet_repeat_names_the_waiting_opt_in() {
        protected_testnet_clawback("cli-testnet-opt-in", None).await;
    }

    /// On protected testnet the first run that removes a line of a
    /// clawback-enabled issuer sends, and parks no opt-in request.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_protected_testnet_removal_needs_no_opt_in() {
        protected_testnet_clawback("cli-testnet-removal", Some(0)).await;
    }

    /// Changes the trustline of a clawback-enabled issuer on protected testnet.
    async fn protected_testnet_clawback(name: &str, limit_stroops: Option<i64>) {
        use crate::common::presence::driver;
        use crate::test_rpc::{ClassicRpc, account_key, account_xdr, sent};
        use stellar_agent_core::approval::protected_fixtures::{
            ENDPOINT_HOST, ORACLE_HOST, ProtectedConsentFixture, TRUSTLINE_ISSUER,
        };
        use stellar_agent_core::profile::caip2::Caip2;
        const SEED: [u8; 32] = [0x5d; 32];
        let source = stellar_agent_test_support::signed_envelope::account_id_for_seed(SEED);
        let fixture =
            ProtectedConsentFixture::with_chain_profile(name, Caip2::Testnet, |profile| {
                profile.mcp_signer_default.account.clone_from(&source);
            });
        fixture.write_signed(&fixture.policy_body(
            2,
            &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
        ));
        let audit = &fixture.profile().audit_log_hash_chain_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(&audit.service, &audit.account)
            .unwrap();
        fixture.enroll_agent(SEED);
        let rpc = ClassicRpc::testnet(&[&source])
            .with_entry(
                account_key(TRUSTLINE_ISSUER),
                account_xdr(TRUSTLINE_ISSUER, 0, 8, ""),
            )
            .serve()
            .await;
        let uri = rpc.uri();
        let _routes = crate::common::protected_write::set_test_routes(&[
            (ENDPOINT_HOST, &uri),
            (ORACLE_HOST, &uri),
        ]);
        let _driver = driver::install(driver::fixture_credential());
        let args = TrustlineArgs {
            profile: Some(name.to_owned()),
            from: source,
            asset: format!("USD:{TRUSTLINE_ISSUER}"),
            limit_stroops,
            classic_base: None,
            timeout_seconds: None,
            business_id: Some("opt-in-repeat".to_owned()),
        };
        let run = async || {
            let mut out = Vec::new();
            let code = run_with_dependencies(
                &args,
                |_| Ok(fixture.profile().clone()),
                || Ok(()),
                &mut out,
            )
            .await;
            (code, crate::common::render::single_json_document(&out))
        };
        if limit_stroops == Some(0) {
            let (code, removed) = run().await;
            assert_eq!(code, 0, "{removed}");
            assert!(sent(&rpc).await);
            let path = default_approval_dir().unwrap().join(format!("{name}.toml"));
            let parked = PendingApprovalStore::open(path).unwrap();
            let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            assert!(
                parked
                    .snapshot(now_ms)
                    .iter()
                    .all(|view| view.kind_name != "TrustlineClawbackOptIn")
            );
            return;
        }
        let ((first_code, first), (second_code, second)) = (run().await, run().await);
        assert_eq!((first_code, second_code), (1, 1), "{first} {second}");
        assert_one_opt_in_request(name, &first, &second);
        approve_opt_in(name, &first, false).await;
        assert!(!sent(&rpc).await);
        let (code, accepted) = run().await;
        assert_eq!(code, 0, "{accepted}");
        assert!(sent(&rpc).await);
    }

    /// Protected testnet reads the stored profile and
    /// its signed policy, and refuses protocol 31 at the endpoint check.
    #[tokio::test]
    #[serial_test::serial]
    async fn protected_trustline_rejects_unsupported_endpoint_protocol() {
        use stellar_agent_core::approval::protected_fixtures::{
            ENDPOINT_HOST, ORACLE_HOST, ProtectedConsentFixture,
        };
        use wiremock::{Mock, MockServer, matchers::method};
        let fixture = ProtectedConsentFixture::on_chain(
            "tl-probe",
            stellar_agent_core::profile::caip2::Caip2::Testnet,
        );
        fixture.write_signed(&fixture.policy_body(
            2,
            &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
        ));
        let source = stellar_strkey::ed25519::PublicKey([1; 32])
            .to_string()
            .as_str()
            .to_owned();
        let issuer = stellar_strkey::ed25519::PublicKey([2; 32])
            .to_string()
            .as_str()
            .to_owned();
        for (protected, signed, version) in [
            (true, true, 29u32),
            (true, true, 30),
            (true, true, 31),
            (false, true, 31),
            (true, false, 30),
        ] {
            let rpc = MockServer::start().await;
            Mock::given(method("POST"))
                .and(wiremock::matchers::body_partial_json(
                    serde_json::json!({"method": "getNetwork"}),
                ))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                    serde_json::json!({
                        "passphrase": stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                        "protocolVersion": version,
                    }),
                ))
                .mount(&rpc)
                .await;
            Mock::given(method("POST"))
                .and(wiremock::matchers::body_partial_json(
                    serde_json::json!({"method": "getHealth"}),
                ))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                    serde_json::json!({
                        "status": "unhealthy",
                        "latestLedger": 1,
                        "oldestLedger": 1,
                        "ledgerRetentionWindow": 1,
                    }),
                ))
                .mount(&rpc)
                .await;
            let standard;
            let profile = if protected {
                fixture.profile()
            } else {
                standard =
                    Profile::builder_testnet_named("tl-probe", "signer", &source, "n", "tl-probe")
                        .rpc_url(format!("https://{ENDPOINT_HOST}"))
                        .with_noop_engine()
                        .build();
                &standard
            };
            if !signed {
                std::fs::remove_file(fixture.policy_path()).unwrap();
            }
            let uri = rpc.uri();
            let routes = [(ENDPOINT_HOST, uri.as_str()), (ORACLE_HOST, uri.as_str())];
            let _routes = crate::common::protected_write::set_test_routes(&routes);
            let context = NetworkContext::from_profile(profile).with_test_transport_routes(&routes);
            let args = TrustlineArgs {
                profile: Some("tl-probe".into()),
                from: source.clone(),
                asset: format!("USD:{issuer}"),
                limit_stroops: None,
                classic_base: Some("100".into()),
                timeout_seconds: None,
                business_id: Some("tl-probe-bid".into()),
            };
            let mut out = Vec::new();
            let exit = run_admitted(
                &args,
                &ResolvedProfileName::from_flag("tl-probe"),
                profile,
                &context,
                || Ok(()),
                &mut out,
            )
            .await;
            assert_eq!(exit, 1);
            let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
            let methods = crate::test_rpc::methods(&rpc).await;
            if !signed {
                // The ordinary path asks the endpoint before it loads a policy.
                assert_eq!(
                    value["error"]["code"], "trustline.policy_engine_unavailable",
                    "{value}"
                );
                assert!(methods.is_empty(), "{methods:?}");
            } else if protected && version == 31 {
                assert_eq!(
                    value["error"]["code"], "network.unsupported_protocol_version",
                    "{value}"
                );
                assert_eq!(methods, vec!["getNetwork"]);
            } else {
                assert!(
                    methods.iter().any(|m| m == "getHealth"),
                    "protected={protected} version={version}: {methods:?}"
                );
            }
        }

        if !stellar_agent_core::build_info::MAINNET_WRITE {
            let profile = Profile::builder_mainnet_named(
                "tl-mainnet-off",
                "https://rpc.example",
                "signer",
                &source,
                "nonce",
                "tl-mainnet-off",
            )
            .build();
            let args = TrustlineArgs {
                profile: Some("tl-mainnet-off".into()),
                from: source,
                asset: format!("USD:{issuer}"),
                limit_stroops: None,
                classic_base: Some("100".into()),
                timeout_seconds: None,
                business_id: None,
            };
            let mut out = Vec::new();
            let exit =
                run_with_dependencies(&args, |_| Ok(profile.clone()), || Ok(()), &mut out).await;
            assert_eq!(exit, 1);
            let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(
                value["error"]["code"], "network.mainnet_write_forbidden",
                "{value}"
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn classic_floor_refusals_preserve_effect_boundary() {
        use crate::test_rpc::classic_floor_fixture::{CliFloorFixture, FloorCase};
        use crate::test_rpc::{ACCOUNT_SEQUENCE, account_key, account_xdr};

        let seed = [0x9d; 32];
        let source = stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
        for case in FloorCase::ALL {
            let name = format!("cli-floor-trustline-{}", case.label());
            let f = CliFloorFixture::new(
                name.clone(),
                &source,
                &[],
                vec![(
                    account_key(ONE_ENVELOPE_ISSUER),
                    account_xdr(ONE_ENVELOPE_ISSUER, ACCOUNT_SEQUENCE, 0, ""),
                )],
                case,
                Some(seed),
            )
            .await;
            let args = TrustlineArgs {
                profile: Some(name),
                from: source.clone(),
                asset: format!("USDC:{ONE_ENVELOPE_ISSUER}"),
                limit_stroops: None,
                classic_base: Some("100".to_owned()),
                timeout_seconds: None,
                business_id: None,
            };

            let before = f.snapshot().await;
            let mut out = Vec::new();
            let rc =
                run_with_dependencies(&args, |_| Ok(f.profile.clone()), || Ok(()), &mut out).await;
            let rendered = crate::common::render::single_json_document(&out);

            f.assert_zero_effects(&before).await;
            assert_eq!(rc, 1, "{case:?}: {rendered}");
            assert_eq!(
                rendered["error"]["code"],
                case.expected_code(),
                "{case:?}: {rendered}"
            );
        }
    }

    /// The approval store of profile `name` holds one clawback opt-in request,
    /// whose nonce and expiry both refused runs name.
    fn assert_one_opt_in_request(
        name: &str,
        first: &serde_json::Value,
        second: &serde_json::Value,
    ) {
        assert_eq!(
            first["data"]["outcome"], "clawback_opt_in_required",
            "{first}"
        );
        assert_eq!(first["data"], second["data"]);
        let path = default_approval_dir().unwrap().join(format!("{name}.toml"));
        let requests: Vec<_> = PendingApprovalStore::open(path)
            .unwrap()
            .snapshot(stellar_agent_core::timefmt::now_unix_ms().unwrap())
            .into_iter()
            .filter(|view| view.kind_name == "TrustlineClawbackOptIn")
            .collect();
        assert_eq!(requests.len(), 1, "{requests:?}");
        let named = &first["data"]["opt_in_approval"];
        assert_eq!(named["approval_nonce"], requests[0].approval_nonce);
        assert_eq!(named["expires_at_unix_ms"], requests[0].expires_at_unix_ms);
    }

    /// Consents to the opt-in the refused run in `refused` parked. The answer
    /// holds the whole command, with a name that has a space in quotes.
    async fn approve_opt_in(name: &str, refused: &serde_json::Value, yes: bool) {
        let opt_in = &refused["data"]["opt_in_approval"];
        let nonce = opt_in["approval_nonce"].as_str().unwrap();
        let quote = if name.contains(' ') { "'" } else { "" };
        assert_eq!(
            opt_in["instructions"],
            format!(
                "Run `stellar-agent approve --id {nonce} --profile {quote}{name}{quote}` to record \
                 the clawback opt-in, then re-invoke trustline."
            )
        );
        let code = crate::commands::approve::run::run(crate::commands::approve::run::RunArgs {
            id: Some(nonce.to_owned()),
            profile: Some(name.to_owned()),
            yes,
            open_by_operator: false,
        })
        .await;
        assert_eq!(code, 0, "{:?}", crate::test_rpc::last_rendered());
    }

    pub(crate) async fn run_capturing(args: &TrustlineArgs) -> (i32, serde_json::Value) {
        let mut out = crate::common::render::ResponseCapture::default();
        let rc = run_with_dependencies(
            args,
            injected_profile_load,
            init_platform_keyring_store,
            &mut out,
        )
        .await;
        (rc, crate::common::render::single_json_document(&out.0))
    }
}
