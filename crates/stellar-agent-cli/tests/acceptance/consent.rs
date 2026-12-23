//! Caller-nonce consent delivery, real CLI child lifecycle, and strict keyed verification.
//!
//! The consent driver accepts a caller-supplied `approval_nonce` and verifies durable
//! consent delivery without seeding records itself. Test entries that need an eligible
//! pending Payment record delegate explicitly to `approval_fixture::seed_payment`.

use super::{
    approval_fixture, browser,
    payment_proof::{ExpectedPayment, ProvenPayment, failed_field},
    platform::{self, Adapter, ChildContext},
    providers::Refusal,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest as _, Sha256};
use std::{
    io::{BufRead as _, BufReader, Read as _},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use stellar_agent_core::{
    amount::StellarAmount,
    approval::{
        ApprovalKind, AttestationBinding, ClassicIntent, IntentAsset, IntentPayload, MemoFact,
        PendingApproval, PendingApprovalStore, fixtures, mainnet_consent_subject,
        process_uid_for_attestation,
        subject::SubjectKind,
        witness::{
            ApprovalExpectation, ApprovalWitness, ApprovedKind, verify_approval,
            verify_durable_approval, verify_durable_intent_approval,
        },
    },
    audit_log::{AuditEntry, AuditWriter, BindingCheck, EventKind},
    error::{ValidationError, WalletError},
    mainnet::{
        decision::{AuthorityScope, MainnetDecision},
        verified_policy::VerifiedPolicy,
    },
    policy::{ApprovalRequest, Decision, DenyReason},
    profile::{Profile, caip2::Caip2, protections::runtime_write_latch},
};
use stellar_agent_network::{
    PRE_SEND_BUDGET,
    fees::ClassicFeeChoice,
    operation_entry::{IntentBaseFacts, classic_intent, require_consent_delivery},
    policy_state::{
        ApprovalState, ApprovalStatus, OperationId, PersistedWindowStore, WireApproval,
        approvals::consent_evidence_outbox,
    },
};
use zeroize::Zeroizing;

pub(crate) fn refused(field: &'static str, category: &'static str) -> Refusal {
    Refusal {
        role: "consent",
        field,
        category,
        cleanup_failed: false,
    }
}

/// Which real CLI consent surface a spawned child serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConsentSurface {
    LocalInbox,
    SignedInbox,
    LocalOneShot {
        nonce: String,
    },
    SignedOneShot {
        nonce: String,
    },
    YesRefusal {
        nonce: String,
    },
    /// A protected `pay`, which hosts its own signed ceremony while it waits.
    Pay {
        arguments: Vec<String>,
    },
}

/// The variable that opens the protected testnet latch of one `pay` child.
pub(crate) const PROTECTED_WRITES: (&str, &str) = ("STELLAR_AGENT_TEST_PROTECTED_WRITES", "1");

impl ConsentSurface {
    pub(crate) fn pay(payment: &ExpectedPayment<'_>) -> Self {
        let amount = StellarAmount::from_stroops(payment.amount_stroops);
        Self::Pay {
            arguments: vec![
                "pay".to_owned(),
                payment.destination.to_owned(),
                amount.to_string(),
                "--source".to_owned(),
                payment.source.to_owned(),
                "--business-id".to_owned(),
                payment.business_id.to_owned(),
            ],
        }
    }

    pub(crate) fn cli_args(&self, profile_name: &str) -> Vec<String> {
        match self {
            Self::LocalInbox => [
                "approve",
                "serve",
                "--open-by-operator",
                "--profile",
                profile_name,
            ]
            .map(str::to_owned)
            .into(),
            Self::SignedInbox => [
                "approve",
                "serve",
                "--remote",
                "--confirm-remote-exposure",
                "--profile",
                profile_name,
            ]
            .map(str::to_owned)
            .into(),
            Self::LocalOneShot { nonce } => [
                "approve",
                "--id",
                nonce.as_str(),
                "--profile",
                profile_name,
                "--open-by-operator",
            ]
            .map(str::to_owned)
            .into(),
            Self::SignedOneShot { nonce } => {
                ["approve", "--id", nonce.as_str(), "--profile", profile_name]
                    .map(str::to_owned)
                    .into()
            }
            Self::YesRefusal { nonce } => [
                "approve",
                "--id",
                nonce.as_str(),
                "--profile",
                profile_name,
                "--yes",
            ]
            .map(str::to_owned)
            .into(),
            Self::Pay { arguments } => {
                let mut arguments = arguments.clone();
                arguments.extend(["--profile".to_owned(), profile_name.to_owned()]);
                arguments
            }
        }
    }
}

/// Verifies that the rendered approval detail page text displays the exact authoritative
/// subject (source, destination, nonce) and amount (decimal XLM/asset headline and stroops)
/// stored in the pending approval store and optional canonical intent.
pub(crate) fn rendered_page_matches_pending(
    body_text: &str,
    pending_path: &Path,
    target: &ConsentTarget<'_>,
) -> Result<bool, Refusal> {
    let pending = PendingApprovalStore::open(pending_path.to_path_buf())
        .map_err(|_| refused("pending", "store_unavailable"))?;
    let now_ms =
        stellar_agent_core::timefmt::now_unix_ms().map_err(|_| refused("clock", "unavailable"))?;
    let view = pending
        .snapshot(now_ms)
        .into_iter()
        .find(|item| item.approval_nonce == target.approval_nonce)
        .ok_or_else(|| refused("pending", "entry_missing"))?;
    let stellar_agent_core::approval::ApprovalSummaryView::Payment {
        source,
        to,
        asset,
        amount_stroops,
        ..
    } = &view.summary
    else {
        return Err(refused("pending", "kind_invalid"));
    };
    if let Some(intent) = target.expected_intent {
        let IntentPayload::Pay {
            destination,
            amount_stroops: intent_amount,
            ..
        } = intent.payload()
        else {
            return Err(refused("pending", "intent_kind_invalid"));
        };
        if intent.base().source() != source || destination != to || intent_amount != amount_stroops
        {
            return Err(refused("pending", "intent_mismatch"));
        }
    }
    let decimal = stellar_agent_core::amount::StellarAmount::from_stroops(*amount_stroops)
        .as_xlm_decimal_string();
    let asset_code = asset.split(':').next().unwrap_or(asset);
    let headline_amount = format!("{decimal} {asset_code}");
    let stroops_text = format!("{amount_stroops} stroops");
    Ok(body_text.contains(target.approval_nonce)
        && body_text.contains(to)
        && body_text.contains(source)
        && body_text.contains(&headline_amount)
        && body_text.contains(&stroops_text))
}

/// Builds a validated, isolated, cleared-environment CLI consent child command.
pub(crate) fn consent_command(
    adapter: &(impl Adapter + ?Sized),
    context: &ChildContext<'_>,
    profile_name: &str,
    surface: &ConsentSurface,
) -> Result<Command, Refusal> {
    let mut command = adapter.command(context.binary, context.home)?;
    platform::validate_child(&command, context, adapter.grant())?;
    browser::apply_cli_child_allowlist(&mut command, context, None);
    command.args(surface.cli_args(profile_name));
    if matches!(surface, ConsentSurface::Pay { .. }) {
        command.env(PROTECTED_WRITES.0, PROTECTED_WRITES.1);
    }
    Ok(command)
}

/// Longer than all waits of one `pay` in sequence, so a child that outlives it
/// is not merely slow.
pub(crate) fn payment_limit(profile: &Profile) -> Duration {
    // Identity, first readiness, readiness with the source read, floor,
    // rebuild, resolver endpoint, resolver floor and the reads before the send.
    PRE_SEND_BUDGET * 8
        // Two oracle witnesses of three 15 s reads and two 7 s pauses. The
        // constants are private to `stellar_agent_network::cross_check`.
        + Duration::from_secs(2 * (3 * 15 + 2 * 7))
        // The memo, destination and resolver source reads, each under the
        // RPC client's own 60 s.
        + Duration::from_secs(3 * 60)
        // The send and the confirmation.
        + profile.submit_timeout()
        // Process start, keyring, stores and the audit log.
        + Duration::from_secs(60)
}

/// String literals returned by match arms in `code()` and `wire_code()`.
fn arm_codes(source: &str) -> impl Iterator<Item = &str> {
    source
        .split("fn ")
        .skip(1)
        .filter_map(|function| {
            let (name, body) = function.split_once('(')?;
            matches!(name, "code" | "wire_code").then_some(body)
        })
        .filter_map(|text| text.split_once("\n    }\n"))
        .flat_map(|(body, _)| body.split("=>").skip(1))
        .filter_map(|arm| {
            let arm = arm.trim_start();
            let value = arm.strip_prefix('{').unwrap_or(arm).trim_start();
            let (code, rest) = value.strip_prefix('"')?.split_once('"')?;
            rest.trim_start().starts_with([',', '}']).then_some(code)
        })
}

impl OneShotOutcome {
    /// Returns the matching Rust literal or `unlisted_code` so a failed `pay`
    /// cannot put arbitrary child output in the report.
    pub(crate) fn payment_category(&self) -> Option<&'static str> {
        if self.ok {
            return None;
        }
        let code = self.error_code.as_deref()?;
        let known = [
            include_str!("../../../stellar-agent-core/src/error.rs"),
            include_str!("../../../stellar-agent-core/src/policy/mod.rs"),
            include_str!("../../src/common/profile_access.rs"),
        ]
        .into_iter()
        .flat_map(arm_codes)
        .find(|known| *known == code);
        Some(known.unwrap_or("unlisted_code"))
    }
}

/// The 300 s of the floor and a minute for the ledger that closes past them.
pub(crate) const FLOOR_TIMEOUT: Duration = Duration::from_secs(360);

/// Repeats `read` while the policy's floor refuses `account.unread`.
/// [`FLOOR_TIMEOUT`] bounds the reads and the pauses between them.
pub(crate) async fn wait_for_floor(
    adapter: &(impl Adapter + ?Sized),
    mut read: impl AsyncFnMut() -> Result<(), WalletError>,
) -> Result<(), Refusal> {
    let failed = |category| Err(platform::refused("payment", category));
    let unread = DenyReason::AccountUnread.code();
    tokio::time::timeout(FLOOR_TIMEOUT, async {
        loop {
            match read().await.map_err(|error| error.code()) {
                Ok(()) => return Ok(()),
                Err(code) if code != unread => return failed(code),
                Err(_) if adapter.cancelled() => return failed("cancelled"),
                Err(_) => tokio::time::sleep(Duration::from_secs(5)).await,
            }
        }
    })
    .await
    .unwrap_or_else(|_| failed(unread))
}

/// `None` when the output is no envelope of a refusal.
fn payment_category(stdout: &[u8]) -> Option<&'static str> {
    parse_oneshot_envelope(false, stdout)
        .ok()?
        .payment_category()
}

/// Runs the approved `pay` to its end. A cancelled attempt starts none; once it
/// runs nothing kills it, because the payment may already have left.
pub(crate) fn send_payment(
    adapter: &(impl Adapter + ?Sized),
    context: &ChildContext<'_>,
    profile_name: &str,
    surface: &ConsentSurface,
    limit: Duration,
) -> Result<serde_json::Value, Refusal> {
    if adapter.cancelled() {
        return Err(platform::refused("payment", "cancelled"));
    }
    platform::execute_to_end(
        &mut consent_command(adapter, context, profile_name, surface)?,
        "payment",
        limit,
        payment_category,
    )
    .and_then(|output| platform::response_data("payment", &output))
    .map_err(|error| Refusal {
        // A child whose end is unconfirmed can still send.
        field: if error.cleanup_failed {
            "payment_sent"
        } else {
            failed_field(profile_name)
        },
        ..error
    })
}

/// Compare both retries with the state immediately after recovery. Any
/// failure here ends the funded attempt, even if a store has disappeared.
pub(crate) async fn settle_and_replay<T: Eq>(
    adapter: &dyn Adapter,
    context: &ChildContext<'_>,
    name: &str,
    payment: ExpectedPayment<'_>,
    proven: &ProvenPayment,
    limit: Duration,
    snapshot: impl AsyncFn() -> Result<T, &'static str>,
) -> Result<(), Refusal> {
    let stop = |error: Refusal| Refusal {
        field: "payment_sent",
        ..error
    };
    let failed = |category| platform::refused("payment_sent", category);
    let deadline = Instant::now() + PRE_SEND_BUDGET * 3;
    let args = ["tx", "status", &proven.tx_hash, "--profile", name].map(str::to_owned);
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| failed("status_timeout"))?;
        let output = platform::child_output(
            adapter,
            context,
            "payment_sent",
            &args,
            None,
            None,
            remaining,
        )
        .map_err(stop)?;
        let data = platform::response_data("payment_sent", &output)?;
        if data["tx_hash"] != proven.tx_hash {
            return Err(failed("status_hash_mismatch"));
        }
        match data["chain_status"].as_str() {
            Some("SUCCESS") if data["ledger"] == proven.ledger => break,
            Some("UNKNOWN") => {
                tokio::time::sleep(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_secs(1)),
                )
                .await
            }
            _ => return Err(failed("status_mismatch")),
        }
    }
    let observe = async || {
        tokio::time::timeout(limit, snapshot())
            .await
            .map_err(|_| failed("snapshot_timeout"))?
            .map_err(failed)
    };
    let settled = observe().await?;
    let other = ExpectedPayment {
        amount_stroops: if payment.amount_stroops == 1 {
            2
        } else {
            payment.amount_stroops - 1
        },
        ..payment
    };
    for request in [payment, other] {
        let conflict = request.amount_stroops != payment.amount_stroops;
        match send_payment(
            adapter,
            context,
            name,
            &ConsentSurface::pay(&request),
            PRE_SEND_BUDGET * 2 + Duration::from_secs(60),
        ) {
            Err(error)
                if conflict
                    && error.category == "operation.business_id_conflict"
                    && !error.cleanup_failed => {}
            Err(error) => return Err(stop(error)),
            Ok(_) if conflict => return Err(failed("conflict_accepted")),
            Ok(data) => {
                let operation = &data["operation"];
                if data["status"] != "replayed"
                    || data["business_id"] != payment.business_id
                    || operation["state"] != "succeeded"
                    || operation["tx_hash"] != proven.tx_hash
                    || operation["ledger"] != proven.ledger
                {
                    return Err(failed("replay_mismatch"));
                }
            }
        }
        if observe().await? != settled {
            return Err(failed("replay_changed_stores"));
        }
    }
    Ok(())
}

/// Opens a fresh unregistered keyed, anchored writer using the strict constructor.
pub(crate) fn open_unregistered_keyed_writer(
    profile: &Profile,
    profile_name: &str,
) -> Result<AuditWriter, WalletError> {
    approval_fixture::seed_writer(profile, profile_name)
}

/// Seeds one unapproved Payment record through the shared fixture and verifies
/// authenticated evidence initialization plus full writer release.
pub(crate) fn seed_payment_subject(
    profile_name: &str,
    profile: &Profile,
    policy: &VerifiedPolicy,
    entry: &mut PendingApproval,
    intent: Option<&ClassicIntent>,
    pending_path: &Path,
) -> Result<WireApproval, Refusal> {
    let record =
        approval_fixture::seed_payment(profile_name, profile, policy, entry, intent, pending_path)
            .map_err(|_| refused("seed", "payment_failed"))?;
    let outbox = consent_evidence_outbox(profile, profile_name, BindingCheck::Enforce)
        .map_err(|_| refused("seed", "evidence_unavailable"))?;
    let initialized = outbox
        .evidence()
        .map_err(|_| refused("seed", "evidence_unavailable"))?
        .is_some();
    drop(outbox);
    if !initialized {
        return Err(refused("seed", "evidence_uninitialized"));
    }
    let writer = open_unregistered_keyed_writer(profile, profile_name)
        .map_err(|_| refused("seed", "writer_not_released"))?;
    drop(writer);
    Ok(record)
}

/// Attempt-owned unregistered keyed draining writer held to trigger real one-shot
/// outbox contention and post-verification delivery refusal.
pub(crate) struct ContentionHolder {
    writer: Option<AuditWriter>,
}

impl ContentionHolder {
    pub(crate) fn acquire(profile: &Profile, profile_name: &str) -> Result<Self, Refusal> {
        let writer = open_unregistered_keyed_writer(profile, profile_name)
            .map_err(|_| refused("contention", "writer_unavailable"))?;
        Ok(Self {
            writer: Some(writer),
        })
    }

    pub(crate) fn release(mut self) {
        drop(self.writer.take());
    }
}

/// The canonical intent of a native payment from the profile's signer with the
/// profile's fee and no memo.
pub(crate) fn payment_intent(
    profile: &Profile,
    policy: &VerifiedPolicy,
    destination: &str,
    amount_stroops: i64,
) -> Result<ClassicIntent, Refusal> {
    let base = IntentBaseFacts::new(
        profile,
        &profile.mcp_signer_default.account,
        policy,
        ClassicFeeChoice::ProfileDefault,
        MemoFact::None,
    );
    let payload = IntentPayload::Pay {
        destination: destination.to_owned(),
        asset: IntentAsset::Native,
        amount_stroops,
    };
    classic_intent(base, payload).map_err(|_| refused("seed", "intent_failed"))
}

/// Builds and seeds one eligible unapproved Payment subject (canonical intent or
/// envelope) through `seed_payment_subject` (`approval_fixture::seed_payment`).
#[allow(
    clippy::too_many_arguments,
    reason = "explicit payment subject parameters for offline and live seeding"
)]
pub(crate) fn build_and_seed_payment(
    profile_name: &str,
    profile: &Profile,
    policy: &VerifiedPolicy,
    pending_path: &Path,
    destination: &str,
    amount_stroops: i64,
    approval_ttl_ms: u64,
    canonical_intent: bool,
) -> Result<browser::SeededSubject, Refusal> {
    let source = profile.mcp_signer_default.account.as_str();
    if source.is_empty() {
        return Err(refused("seed", "signer_missing"));
    }
    let uid = process_uid_for_attestation().map_err(|_| refused("seed", "uid_unavailable"))?;
    let mut entry = fixtures::payment_pending(
        source,
        destination,
        "XLM",
        amount_stroops,
        None,
        100,
        1_000_000,
        uid,
        approval_ttl_ms,
    );
    let intent = canonical_intent
        .then(|| payment_intent(profile, policy, destination, amount_stroops))
        .transpose()?;
    let record = seed_payment_subject(
        profile_name,
        profile,
        policy,
        &mut entry,
        intent.as_ref(),
        pending_path,
    )?;
    let (subject_kind, subject) = match &intent {
        Some(intent) => (SubjectKind::IntentDigest, *intent.digest().as_bytes()),
        None => {
            let binding = AttestationBinding::new(profile_name, profile.chain_id.caip2_str());
            let digest = mainnet_consent_subject(&entry, &binding)
                .map_err(|_| refused("seed", "subject_failed"))?;
            (SubjectKind::EnvelopeText, digest)
        }
    };
    if !matches!(entry.kind, ApprovalKind::PaymentSimulated { .. }) {
        return Err(refused("seed", "kind_invalid"));
    }
    Ok(browser::SeededSubject {
        entry,
        intent,
        operation_id: record.operation_id,
        subject_kind,
        subject,
        approval_ttl_ms,
    })
}

/// Caller-supplied expectation for verifying durable delivered consent of one nonce.
pub(crate) struct ConsentTarget<'a> {
    pub(crate) approval_nonce: &'a str,
    pub(crate) operation_id: OperationId,
    pub(crate) expected_subject_kind: SubjectKind,
    pub(crate) expected_subject: [u8; 32],
    pub(crate) expected_origin: &'a str,
    pub(crate) expected_pin_hex: Option<&'a str>,
    pub(crate) expected_credential_id: &'a str,
    pub(crate) expected_intent: Option<&'a ClassicIntent>,
    pub(crate) approval_ttl_ms: u64,
}

/// Sanitized observation of verified durable consent delivery.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct VerifiedConsent {
    pub(crate) operation_id: String,
    pub(crate) subject_kind: &'static str,
    pub(crate) credential_fingerprint: String,
    pub(crate) consented_at_ms: u64,
    pub(crate) execution_expires_at_ms: u64,
    pub(crate) origin: String,
    pub(crate) cert_spki_sha256: Option<String>,
    pub(crate) delivered: bool,
    pub(crate) audit_row_count: usize,
    pub(crate) runtime_write_latched: bool,
}

/// Outcome of the queued-contention delivery failure and once-only recovery sequence.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct QueuedRecovery {
    pub(crate) refused_while_held: bool,
    pub(crate) partial_queued_state_observed: bool,
    pub(crate) recovered: VerifiedConsent,
    pub(crate) repeat_matches_identity: bool,
}

/// Parses one consent witness and verifies policy, actual chain, profile, subject,
/// challenge, enrolled credential, origin/pin, and execution deadline.
pub(crate) fn verify_consent_witness(
    profile: &Profile,
    profile_name: &str,
    pending_path: &Path,
    policy: &VerifiedPolicy,
    target: &ConsentTarget<'_>,
) -> Result<(ApprovalWitness, u64), Refusal> {
    if profile.chain_id != Caip2::Testnet || !profile.protection_requirements().is_protected() {
        return Err(refused("profile", "protected_testnet_required"));
    }
    let window = PersistedWindowStore::for_profile(profile_name);
    let view = ApprovalStatus::new(&window, profile)
        .find_by_nonce(target.approval_nonce)
        .map_err(|_| refused("durable", "status_unavailable"))?
        .ok_or_else(|| refused("durable", "record_missing"))?;
    let record = &view.record;
    if record.state != ApprovalState::Pending
        || record.operation_id != target.operation_id
        || record.subject_kind != target.expected_subject_kind
        || record.subject != target.expected_subject
        || record.consent.is_none()
    {
        return Err(refused("durable", "consent_incomplete"));
    }
    let facts = ApprovalStatus::new(&window, profile)
        .facts_by_nonce(target.approval_nonce)
        .map_err(|_| refused("durable", "status_unavailable"))?
        .ok_or_else(|| refused("durable", "record_missing"))?;
    let pending = PendingApprovalStore::open(pending_path.to_path_buf())
        .map_err(|_| refused("pending", "store_unavailable"))?;
    let entry = pending
        .get(target.approval_nonce)
        .ok_or_else(|| refused("pending", "entry_missing"))?;
    let receipt = entry
        .mainnet_presence
        .as_ref()
        .ok_or_else(|| refused("receipt", "missing"))?;
    if !receipt.names_policy(policy)
        || receipt.expected_origin() != target.expected_origin
        || receipt.cert_spki_sha256_hex() != target.expected_pin_hex
        || receipt.credential_id_b64url() != target.expected_credential_id
    {
        return Err(refused("receipt", "binding_mismatch"));
    }
    if target.expected_pin_hex.is_some()
        && receipt.listener_policy_digest_hex() != Some(receipt.policy_digest_hex())
    {
        return Err(refused("receipt", "listener_policy_mismatch"));
    }
    let blob_b64 = entry
        .attestation_blob_b64
        .as_deref()
        .ok_or_else(|| refused("attestation", "missing"))?;
    let blob: [u8; 32] = URL_SAFE_NO_PAD
        .decode(blob_b64)
        .map_err(|_| refused("attestation", "invalid_encoding"))?
        .try_into()
        .map_err(|_| refused("attestation", "invalid_length"))?;
    let now = stellar_agent_core::timefmt::now_unix_ms().map_err(|_| refused("clock", "failed"))?;
    let witness = match target.expected_intent {
        Some(intent) => {
            if target.expected_subject_kind != SubjectKind::IntentDigest {
                return Err(refused("subject", "kind_mismatch"));
            }
            let ttl_seconds = u32::try_from(target.approval_ttl_ms / 1_000).unwrap_or(u32::MAX);
            let decision = MainnetDecision::for_test(
                Decision::RequireApproval(ApprovalRequest::new(
                    target.approval_nonce.to_owned(),
                    ttl_seconds,
                )),
                None,
                policy.digest(),
                policy.sequence(),
                0,
                profile_name,
                profile.chain_id.caip2_str(),
                now,
                target.approval_ttl_ms,
                AuthorityScope::Classic,
            );
            verify_durable_intent_approval(
                Some(&facts),
                Some(target.operation_id.as_bytes()),
                &blob,
                profile,
                profile_name,
                intent,
                &decision,
                policy,
                now,
            )
            .map_err(|_| refused("verification", "intent_approval_invalid"))?
        }
        None => {
            if target.expected_subject_kind != SubjectKind::EnvelopeText {
                return Err(refused("subject", "kind_mismatch"));
            }
            let expectation = ApprovalExpectation {
                kind: ApprovedKind::Payment,
                subject: target.expected_subject,
            };
            let _inbox_witness = verify_approval(
                &pending,
                profile,
                profile_name,
                target.approval_nonce,
                &blob,
                &expectation,
                policy,
                now,
            )
            .map_err(|_| refused("verification", "envelope_approval_invalid"))?;
            verify_durable_approval(
                Some(&facts),
                Some(target.operation_id.as_bytes()),
                &blob,
                profile,
                profile_name,
                &expectation,
                policy,
                now,
            )
            .map_err(|_| refused("verification", "durable_envelope_invalid"))?
        }
    };
    if witness.chain() != Caip2::Testnet
        || witness.profile() != profile_name
        || witness.nonce() != target.approval_nonce
        || witness.subject_kind() != target.expected_subject_kind
        || witness.subject() != target.expected_subject
        || witness.execution_expires_at_ms() <= now
    {
        return Err(refused("verification", "witness_mismatch"));
    }
    let consented_at_ms = witness.consent_at_ms();
    Ok((witness, consented_at_ms))
}

/// Requires authenticated delivery through a fresh unregistered keyed writer,
/// checks the exact audit row count, and verifies the runtime write latch remains active.
pub(crate) fn verify_delivered_consent(
    profile: &Profile,
    profile_name: &str,
    pending_path: &Path,
    policy: &VerifiedPolicy,
    target: &ConsentTarget<'_>,
) -> Result<VerifiedConsent, Refusal> {
    let (witness, consented_at_ms) =
        verify_consent_witness(profile, profile_name, pending_path, policy, target)?;
    let window = PersistedWindowStore::for_profile(profile_name);
    require_consent_delivery(&window, profile, profile_name, &witness, || {
        let writer = open_unregistered_keyed_writer(profile, profile_name)?;
        Ok((Arc::new(Mutex::new(writer)), ()))
    })
    .map_err(|_| refused("delivery", "not_delivered"))?;
    let audit_row_count =
        count_attested_audit_rows(&profile.audit_log_path, target.approval_nonce)?;
    if audit_row_count != 1 {
        return Err(refused("delivery", "audit_row_count_invalid"));
    }
    let latched = matches!(
        runtime_write_latch(profile_name, profile.protection_requirements()),
        Err(WalletError::Validation(
            ValidationError::ProtectedWritesUnavailable { .. }
        ))
    );
    if !latched {
        return Err(refused("latch", "runtime_writes_not_latched"));
    }
    Ok(VerifiedConsent {
        operation_id: hex::encode(target.operation_id.as_bytes()),
        subject_kind: match target.expected_subject_kind {
            SubjectKind::IntentDigest => "intent_digest",
            SubjectKind::EnvelopeText => "envelope_text",
        },
        credential_fingerprint: credential_fingerprint(target.expected_credential_id),
        consented_at_ms,
        execution_expires_at_ms: witness.execution_expires_at_ms(),
        origin: target.expected_origin.to_owned(),
        cert_spki_sha256: target.expected_pin_hex.map(str::to_owned),
        delivered: true,
        audit_row_count,
        runtime_write_latched: latched,
    })
}

/// Proves queued contention delivery refusal while `holder` retains both writer locks,
/// then drains once after `holder` is released and confirms repeated recovery yields
/// the same consent identity/time with exactly one audit row.
pub(crate) fn verify_queued_delivery_recovery(
    profile: &Profile,
    profile_name: &str,
    pending_path: &Path,
    policy: &VerifiedPolicy,
    target: &ConsentTarget<'_>,
    holder: ContentionHolder,
) -> Result<QueuedRecovery, Refusal> {
    let (witness, _) = verify_consent_witness(profile, profile_name, pending_path, policy, target)?;
    let window = PersistedWindowStore::for_profile(profile_name);
    let partial_queued = ApprovalStatus::new(&window, profile)
        .find_by_nonce(target.approval_nonce)
        .map_err(|_| refused("durable", "status_unavailable"))?
        .is_some_and(|view| view.record.consent.is_some());
    if !partial_queued {
        holder.release();
        return Err(refused("delivery", "partial_queued_missing"));
    }
    let held_result = require_consent_delivery(&window, profile, profile_name, &witness, || {
        let writer = open_unregistered_keyed_writer(profile, profile_name)?;
        Ok((Arc::new(Mutex::new(writer)), ()))
    });
    if held_result.is_ok() {
        holder.release();
        return Err(refused("delivery", "succeeded_while_held"));
    }
    drop(window);
    holder.release();
    let first = verify_delivered_consent(profile, profile_name, pending_path, policy, target)?;
    let second = verify_delivered_consent(profile, profile_name, pending_path, policy, target)?;
    let repeat_matches = first.operation_id == second.operation_id
        && first.consented_at_ms == second.consented_at_ms
        && first.credential_fingerprint == second.credential_fingerprint
        && first.audit_row_count == 1
        && second.audit_row_count == 1;
    if !repeat_matches {
        return Err(refused("delivery", "repeat_identity_mismatch"));
    }
    Ok(QueuedRecovery {
        refused_while_held: true,
        partial_queued_state_observed: true,
        recovered: first,
        repeat_matches_identity: true,
    })
}

/// Requires a persisted rejection tombstone and an unconsented Pending policy record.
/// Reject changes the inbox; only revoke changes the policy record to Revoked.
pub(crate) fn verify_rejected_without_consent(
    profile: &Profile,
    profile_name: &str,
    pending_path: &Path,
    nonce: &str,
) -> Result<(), Refusal> {
    let pending = PendingApprovalStore::open(pending_path.to_path_buf())
        .map_err(|_| refused("pending", "store_unavailable"))?;
    if let Some(entry) = pending.get(nonce)
        && (entry.attestation_blob_b64.is_some() || entry.mainnet_presence.is_some())
    {
        return Err(refused("rejection", "unexpected_attestation"));
    }
    let window = PersistedWindowStore::for_profile(profile_name);
    let view = ApprovalStatus::new(&window, profile)
        .find_by_nonce(nonce)
        .map_err(|_| refused("durable", "status_unavailable"))?
        .ok_or_else(|| refused("durable", "record_missing"))?;
    if !pending
        .get(nonce)
        .is_some_and(|entry| matches!(entry.kind, ApprovalKind::Rejected { .. }))
        || view.record.state != ApprovalState::Pending
        || view.record.consent.is_some()
    {
        return Err(refused("rejection", "terminal_state_invalid"));
    }
    if count_attested_audit_rows(&profile.audit_log_path, nonce)? != 0 {
        return Err(refused("rejection", "unexpected_audit_row"));
    }
    Ok(())
}

/// Verifies that a canceled or refused ceremony left the pending record unapproved.
pub(crate) fn verify_no_consent_recorded(
    profile: &Profile,
    profile_name: &str,
    pending_path: &Path,
    nonce: &str,
) -> Result<(), Refusal> {
    let pending = PendingApprovalStore::open(pending_path.to_path_buf())
        .map_err(|_| refused("pending", "store_unavailable"))?;
    if let Some(entry) = pending.get(nonce)
        && (entry.attestation_blob_b64.is_some() || entry.mainnet_presence.is_some())
    {
        return Err(refused("cancel", "unexpected_attestation"));
    }
    let window = PersistedWindowStore::for_profile(profile_name);
    if let Some(view) = ApprovalStatus::new(&window, profile)
        .find_by_nonce(nonce)
        .map_err(|_| refused("durable", "status_unavailable"))?
        && view.record.consent.is_some()
    {
        return Err(refused("cancel", "unexpected_consent"));
    }
    if count_attested_audit_rows(&profile.audit_log_path, nonce)? != 0 {
        return Err(refused("cancel", "unexpected_audit_row"));
    }
    Ok(())
}

pub(crate) fn count_attested_audit_rows(audit_path: &Path, nonce: &str) -> Result<usize, Refusal> {
    if !audit_path.is_file() {
        return Ok(0);
    }
    let text =
        std::fs::read_to_string(audit_path).map_err(|_| refused("audit", "log_unreadable"))?;
    let expected_prefix: String = nonce.chars().take(8).collect();
    let mut count = 0usize;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let entry: AuditEntry =
            serde_json::from_str(line).map_err(|_| refused("audit", "row_invalid"))?;
        let matches = matches!(
            &entry.event_kind,
            EventKind::ApprovalAttested { nonce_prefix, .. }
                | EventKind::ApprovalAttestedRemote { nonce_prefix, .. }
                if *nonce_prefix == expected_prefix
        );
        if matches {
            count += 1;
        }
    }
    Ok(count)
}

pub(crate) fn credential_fingerprint(credential_id_b64url: &str) -> String {
    hex::encode(Sha256::digest(credential_id_b64url.as_bytes()))
}

/// Sanitized result of a one-shot `approve --id` CLI child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OneShotOutcome {
    pub(crate) exit_success: bool,
    pub(crate) ok: bool,
    pub(crate) error_code: Option<String>,
    pub(crate) approval_nonce: Option<String>,
    pub(crate) attested: bool,
    pub(crate) audit: Option<String>,
}

/// Parses the stdout JSON envelope of a CLI `approve` child into sanitized fields only.
pub(crate) fn parse_oneshot_envelope(
    exit_success: bool,
    stdout: &[u8],
) -> Result<OneShotOutcome, Refusal> {
    let envelope: serde_json::Value =
        serde_json::from_slice(stdout).map_err(|_| refused("oneshot", "invalid_envelope"))?;
    let ok = envelope["ok"]
        .as_bool()
        .ok_or_else(|| refused("oneshot", "invalid_envelope"))?;
    let error_code = envelope
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(|c| c.as_str())
        .map(str::to_owned);
    let data = envelope.get("data");
    let approval_nonce = data
        .and_then(|d| d.get("approval_nonce"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let attested = data
        .and_then(|d| d.get("attested"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let audit = data
        .and_then(|d| d.get("audit"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    Ok(OneShotOutcome {
        exit_success,
        ok,
        error_code,
        approval_nonce,
        attested,
        audit,
    })
}

/// Runs `approve --id <nonce> --profile <name> --yes` and asserts protected refusal.
pub(crate) fn assert_yes_refused(
    _permit: browser::ReadinessPermit,
    adapter: &(impl Adapter + ?Sized),
    context: &ChildContext<'_>,
    profile: &Profile,
    profile_name: &str,
    pending_path: &Path,
    nonce: &str,
) -> Result<(), Refusal> {
    let mut command = consent_command(
        adapter,
        context,
        profile_name,
        &ConsentSurface::YesRefusal {
            nonce: nonce.to_owned(),
        },
    )?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = command
        .output()
        .map_err(|_| refused("yes_refusal", "spawn_failed"))?;
    let stdout = Zeroizing::new(output.stdout);
    let _stderr = Zeroizing::new(output.stderr);
    let parsed = parse_oneshot_envelope(output.status.success(), &stdout)?;
    if parsed.exit_success
        || parsed.ok
        || parsed.attested
        || parsed.error_code.as_deref() != Some("approval.presence_required")
    {
        return Err(refused("yes_refusal", "unexpected_outcome"));
    }
    verify_no_consent_recorded(profile, profile_name, pending_path, nonce)
}

/// Extracts the handoff URL from a startup notice line without storing raw transcripts.
pub(crate) fn parse_startup_handoff(surface: &ConsentSurface, line: &str) -> Option<String> {
    let trimmed = line.trim();
    match surface {
        ConsentSurface::SignedInbox => trimmed
            .strip_prefix("Remote approval inbox: ")
            .map(|url| url.trim_end_matches('/').to_owned()),
        ConsentSurface::LocalInbox | ConsentSurface::LocalOneShot { .. } => trimmed
            .strip_prefix("Open this URL in your browser: ")
            .map(str::to_owned),
        ConsentSurface::SignedOneShot { .. } | ConsentSurface::Pay { .. } => trimmed
            .strip_prefix("Approve at the signed origin: ")
            .map(str::to_owned),
        ConsentSurface::YesRefusal { .. } => None,
    }
}

/// Owns a consent child from spawn through pipe joins and confirmed termination.
pub(crate) struct RunningInboxChild {
    paths: browser::AttemptPaths,
    field: &'static str,
    child: Option<Child>,
    handoff: Zeroizing<String>,
    stdout_join: Option<JoinHandle<Zeroizing<Vec<u8>>>>,
    stderr_join: Option<JoinHandle<()>>,
}

impl RunningInboxChild {
    pub(crate) fn start(
        paths: &browser::AttemptPaths,
        permit: browser::ReadinessPermit,
        command: Command,
        surface: &ConsentSurface,
        startup_timeout: Duration,
    ) -> Result<Self, Refusal> {
        Self::start_owned(
            paths,
            permit,
            command,
            surface,
            startup_timeout,
            "inbox_child",
        )
    }

    fn start_owned(
        paths: &browser::AttemptPaths,
        permit: browser::ReadinessPermit,
        mut command: Command,
        surface: &ConsentSurface,
        startup_timeout: Duration,
        field: &'static str,
    ) -> Result<Self, Refusal> {
        permit.consume();
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = command
            .spawn()
            .map_err(|_| refused(field, "spawn_failed"))?;
        let mut owned = Self {
            paths: paths.clone(),
            field,
            child: Some(child),
            handoff: Zeroizing::new(String::new()),
            stdout_join: None,
            stderr_join: None,
        };
        let started = owned.read_handoff(surface, startup_timeout);
        match started {
            Ok(handoff) => {
                owned.handoff = handoff;
                Ok(owned)
            }
            Err(primary) => {
                if primary.cleanup_failed {
                    owned.paths.record_cleanup_failure();
                }
                let output = owned.terminate_and_join();
                let category = match (surface, &output) {
                    (ConsentSurface::Pay { .. }, Ok(stdout))
                        if primary.category == "exited_before_ready" =>
                    {
                        payment_category(stdout)
                    }
                    _ => None,
                };
                let category = category.unwrap_or(primary.category);
                super::platform::finish_cleanup(
                    Err(Refusal {
                        category,
                        ..primary
                    }),
                    output,
                )
            }
        }
    }

    fn read_handoff(
        &mut self,
        surface: &ConsentSurface,
        startup_timeout: Duration,
    ) -> Result<Zeroizing<String>, Refusal> {
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| refused(self.field, "already_waited"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| refused(self.field, "pipe_missing"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| refused(self.field, "pipe_missing"))?;
        let expect_stdout = matches!(surface, ConsentSurface::SignedInbox);
        let (tx, rx) = mpsc::channel::<Zeroizing<String>>();
        let surface_out = surface.clone();
        let tx_out = tx.clone();
        self.stdout_join = Some(thread::spawn(move || {
            let mut captured = Zeroizing::new(Vec::new());
            let mut reader = BufReader::new(stdout.take(4 * 1024 * 1024));
            let mut line = Zeroizing::new(String::new());
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                if expect_stdout && let Some(url) = parse_startup_handoff(&surface_out, &line) {
                    let _ = tx_out.send(Zeroizing::new(url));
                }
                captured.extend_from_slice(line.as_bytes());
                line.clear();
            }
            captured
        }));
        let surface_err = surface.clone();
        self.stderr_join = Some(thread::spawn(move || {
            let mut reader = BufReader::new(stderr.take(4 * 1024 * 1024));
            let mut line = Zeroizing::new(String::new());
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                if !expect_stdout && let Some(url) = parse_startup_handoff(&surface_err, &line) {
                    let _ = tx.send(Zeroizing::new(url));
                }
                line.clear();
            }
        }));
        let deadline = Instant::now() + startup_timeout;
        loop {
            match rx.try_recv() {
                Ok(url) => return Ok(url),
                Err(mpsc::TryRecvError::Disconnected) => {
                    return Err(refused(self.field, "exited_before_ready"));
                }
                Err(mpsc::TryRecvError::Empty) => {
                    if child
                        .try_wait()
                        .map_err(|_| refused(self.field, "wait_failed").teardown())?
                        .is_some()
                    {
                        return Err(refused(self.field, "exited_before_ready"));
                    }
                    if Instant::now() >= deadline {
                        return Err(refused(self.field, "startup_timeout"));
                    }
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    pub(crate) fn handoff_url(&self) -> &str {
        &self.handoff
    }

    fn join_pipes(&mut self) -> Result<Zeroizing<Vec<u8>>, Refusal> {
        let stdout = self.stdout_join.take().map_or_else(
            || Ok(Zeroizing::new(Vec::new())),
            |handle| {
                handle
                    .join()
                    .map_err(|_| refused(self.field, "pipe_join_failed"))
            },
        );
        let stderr = self.stderr_join.take().map_or(Ok(()), |handle| {
            handle
                .join()
                .map_err(|_| refused(self.field, "pipe_join_failed"))
        });
        super::platform::finish_cleanup(stdout, stderr).map_err(|error| {
            self.paths.record_cleanup_failure();
            error.teardown()
        })
    }

    fn terminate_and_join(&mut self) -> Result<Zeroizing<Vec<u8>>, Refusal> {
        let termination = self.child.as_mut().map_or(Ok(()), platform::stop_child);
        // Joining a pipe of a surviving process could block forever.
        termination.inspect_err(|_| {
            self.paths.record_cleanup_failure();
        })?;
        self.child = None;
        self.join_pipes()
    }

    fn interrupt(&mut self) -> Result<(), Refusal> {
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| refused(self.field, "already_waited"))?;
        if browser::kill_command("-INT", child.id())
            .status()
            .is_ok_and(|status| status.success())
        {
            Ok(())
        } else {
            Err(refused(self.field, "interrupt_failed").teardown())
        }
    }

    fn wait(
        &mut self,
        timeout: Duration,
        timeout_category: &'static str,
    ) -> Result<std::process::ExitStatus, Refusal> {
        let paths = self.paths.clone();
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| refused(self.field, "already_waited"))?;
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.child = None;
                    return Ok(status);
                }
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                Ok(None) => {
                    paths.record_cleanup_failure();
                    return Err(refused(self.field, timeout_category).teardown());
                }
                Err(_) => {
                    paths.record_cleanup_failure();
                    return Err(refused(self.field, "wait_failed").teardown());
                }
            }
        }
    }

    /// Sends SIGINT and joins both pipes after the process has exited.
    pub(crate) fn stop_and_join(mut self, timeout: Duration) -> Result<(), Refusal> {
        let primary = self
            .interrupt()
            .and_then(|()| self.wait(timeout, "shutdown_timeout"))
            .and_then(|status| {
                if status.success() {
                    Ok(())
                } else {
                    Err(refused("inbox_child", "nonzero_shutdown"))
                }
            });
        super::platform::finish_cleanup(primary, self.terminate_and_join())
            .map_err(Refusal::teardown)
    }
}

impl Drop for RunningInboxChild {
    fn drop(&mut self) {
        // Explicit exits finalize above. A stage panic is a primary failure, not a cleanup failure.
        if (self.child.is_some() || self.stdout_join.is_some() || self.stderr_join.is_some())
            && self.terminate_and_join().is_err()
        {
            // Do not wait on pipes when termination could not be confirmed.
            self.stdout_join.take();
            self.stderr_join.take();
        }
    }
}

/// One-shot consent shares the same immediate process and pipe ownership as the inbox.
pub(crate) struct RunningOneShotChild(RunningInboxChild);

impl RunningOneShotChild {
    pub(crate) fn start(
        paths: &browser::AttemptPaths,
        permit: browser::ReadinessPermit,
        command: Command,
        surface: &ConsentSurface,
        startup_timeout: Duration,
    ) -> Result<Self, Refusal> {
        RunningInboxChild::start_owned(
            paths,
            permit,
            command,
            surface,
            startup_timeout,
            "oneshot_child",
        )
        .map(Self)
    }

    pub(crate) fn handoff_url(&self) -> &str {
        self.0.handoff_url()
    }

    pub(crate) fn wait_and_parse(mut self, timeout: Duration) -> Result<OneShotOutcome, Refusal> {
        let status = self.0.wait(timeout, "completion_timeout");
        let termination = self.0.child.as_mut().map_or(Ok(()), platform::stop_child);
        if termination.is_err() {
            return super::platform::finish_cleanup(status, termination)
                .and_then(|_| Err(refused(self.0.field, "termination_unconfirmed").teardown()));
        }
        self.0.child = None;
        let stdout = self.0.join_pipes();
        let status = super::platform::finish_cleanup(
            status,
            stdout
                .as_ref()
                .map(|_| ())
                .map_err(|_| refused(self.0.field, "pipe_join_failed")),
        )?;
        let stdout = stdout?;
        parse_oneshot_envelope(status.success(), &stdout)
    }

    pub(crate) fn interrupt_and_wait(
        mut self,
        timeout: Duration,
    ) -> Result<OneShotOutcome, Refusal> {
        if let Err(primary) = self.0.interrupt() {
            return super::platform::finish_cleanup(Err(primary), self.0.terminate_and_join());
        }
        self.wait_and_parse(timeout)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "unit-test fixture setup and failure assertions"
)]
mod lifecycle_tests {
    use super::*;

    #[test]
    #[serial_test::parallel]
    fn child_wait_timeout_retains_attempt_after_reaping() {
        const SLEEP_CHILD: &str = "CONSENT_SLEEP_CHILD";
        if std::env::var_os(SLEEP_CHILD).is_some() {
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        let attempt = browser::OwnedAttemptRoot::temporary().unwrap();
        let paths = attempt.paths().clone();
        let mut command = Command::new(std::env::current_exe().unwrap());
        browser::apply_minimal_runtime_env(&mut command, Some(&paths.tmp_dir()));
        command
            .args([
                "acceptance::consent::lifecycle_tests::child_wait_timeout_retains_attempt_after_reaping",
                "--exact",
            ])
            .env(SLEEP_CHILD, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = RunningInboxChild {
            paths: paths.clone(),
            field: "oneshot_child",
            child: Some(command.spawn().unwrap()),
            handoff: Zeroizing::new(String::new()),
            stdout_join: None,
            stderr_join: None,
        };
        let primary = child
            .wait(Duration::ZERO, "completion_timeout")
            .unwrap_err();
        let failure = platform::finish_cleanup::<(), _>(Err(primary), child.terminate_and_join())
            .unwrap_err();
        assert_eq!(
            (failure.field, failure.category),
            ("oneshot_child", "completion_timeout")
        );
        assert!(failure.cleanup_failed && paths.cleanup_failed());
        assert!(child.child.is_none(), "timed-out child was not reaped");
        drop(child);
        drop(attempt);
        assert!(paths.root().exists());
        std::fs::remove_dir_all(paths.root()).unwrap();
    }

    #[test]
    #[serial_test::parallel]
    fn pipe_join_failure_retains_attempt_and_preserves_primary() {
        for failure in ["stdout", "stderr", "drop"] {
            let attempt = browser::OwnedAttemptRoot::temporary().unwrap();
            let paths = attempt.paths().clone();
            let state = paths.create_private_dir("consent-control-").unwrap();
            let state_path = state.path().to_path_buf();
            let mut child = RunningInboxChild {
                paths: paths.clone(),
                field: "inbox_child",
                child: None,
                handoff: Zeroizing::new(String::new()),
                stdout_join: Some(thread::spawn(move || {
                    assert!(failure == "stderr", "injected stdout join failure");
                    Zeroizing::new(Vec::new())
                })),
                stderr_join: Some(thread::spawn(move || {
                    assert!(failure != "stderr", "injected stderr join failure");
                })),
            };
            if failure != "drop" {
                let result = platform::finish_cleanup::<(), _>(
                    Err(refused("primary", "original_failure")),
                    child.join_pipes(),
                )
                .unwrap_err();
                assert_eq!(
                    (result.field, result.category),
                    ("primary", "original_failure")
                );
                assert!(result.cleanup_failed);
                assert!(child.stdout_join.is_none() && child.stderr_join.is_none());
            }
            drop(child);
            assert!(
                paths.cleanup_failed(),
                "{failure}: the attempt lost its cleanup failure"
            );
            drop(state);
            drop(attempt);
            assert!(state_path.exists(), "{failure}: control state was deleted");
            assert!(paths.root().exists());
            std::fs::remove_dir_all(paths.root()).unwrap();
        }
    }
}
