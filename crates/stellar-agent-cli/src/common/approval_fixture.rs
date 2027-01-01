//! Durable approval records for CLI consent fixtures.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test assertions")]

use stellar_agent_core::approval::{ApprovalKind, PendingApproval, presence_consent_subject};
use stellar_agent_network::policy_state::PersistedWindowStore;

/// Opens a required keyed, anchored writer without retaining it in the registry.
/// The caller must drop it before a consent child or another writer starts.
#[allow(dead_code, reason = "shared by acceptance targets")]
pub(crate) fn seed_writer(
    profile: &stellar_agent_core::profile::Profile,
    name: &str,
) -> Result<stellar_agent_core::audit_log::AuditWriter, stellar_agent_core::error::WalletError> {
    use stellar_agent_core::audit_log::{AuditWriter, BindingCheck, audit_writer_refusal};
    let writer = AuditWriter::open(
        profile.audit_log_path.clone(),
        Some(stellar_agent_network::keyring::keyed_audit_access(
            profile,
            name,
            BindingCheck::Enforce,
        )?),
    )
    .map_err(|error| audit_writer_refusal(name, &error))?;
    if !writer.has_tip_anchor() {
        return Err(
            stellar_agent_core::error::ValidationError::AuditTipAnchorMissing {
                profile: name.to_owned(),
                evidence: "consent seeding requires an anchored writer".to_owned(),
            }
            .into(),
        );
    }
    Ok(writer)
}

/// Seeds one unapproved Payment with its envelope or canonical intent binding.
/// Uses authenticated record and evidence owners, then releases every writer
/// before returning. It never creates presence, consent or transaction authority.
#[allow(dead_code, reason = "shared by acceptance targets")]
pub(crate) fn seed_payment(
    name: &str,
    profile: &stellar_agent_core::profile::Profile,
    policy: &stellar_agent_core::protected::verified_policy::VerifiedPolicy,
    entry: &mut PendingApproval,
    intent: Option<&stellar_agent_core::approval::ClassicIntent>,
    pending_path: &std::path::Path,
) -> Result<stellar_agent_network::policy_state::WireApproval, stellar_agent_core::error::WalletError>
{
    use stellar_agent_core::{
        approval::{PendingApprovalStore, attest::record_error, witness::ApprovedKind},
        audit_log::{BindingCheck, PolicyDecision},
        error::{ApprovalFailure, WalletError},
    };
    use stellar_agent_network::{
        operation_entry::{
            ConsentAdmission, OpenedEntry, Preparation, approval_producer_lock, operation_refusal,
            pending_approval_facts, preparation_intent, stage_pending,
        },
        policy_state::{
            ApprovalRecorder, BusinessId, OperationKind, OperationRecorder, OperationTool,
        },
    };
    let invalid = || {
        WalletError::Approval(ApprovalFailure::WrongKind {
            detail: "consent seeding requires an unapproved Payment with matching intent".into(),
        })
    };
    let ApprovalKind::PaymentSimulated {
        envelope_xdr_b64, ..
    } = &entry.kind
    else {
        return Err(invalid());
    };
    let envelope = envelope_xdr_b64.clone();
    if entry.attestation_blob_b64.is_some()
        || intent.is_some_and(|intent| {
            intent.approved_kind() != ApprovedKind::Payment
                || intent.base().chain_id() != profile.chain_id.caip2_str()
                || *intent.base().policy_digest() != policy.digest()
        })
    {
        return Err(invalid());
    }
    let ttl = entry
        .expires_at_unix_ms
        .checked_sub(entry.created_at_unix_ms)
        .ok_or_else(invalid)?;
    stage_pending(entry, intent, ttl)?;
    let preparation = match intent {
        Some(intent) => Preparation::Canonical {
            intent: Box::new(intent.clone()),
            decision: PolicyDecision::RequireApproval,
            rule_ttl_ms: Some(ttl),
        },
        None => Preparation::Envelope(
            stellar_agent_network::operation_entry::unsigned_envelope_sha256(&envelope),
        ),
    };
    drop(
        PendingApprovalStore::open(pending_path.to_path_buf())
            .map_err(|error| record_error(&error))?,
    );
    let _producer = approval_producer_lock(pending_path)?;
    let mut writer = seed_writer(profile, name)?;
    let window = PersistedWindowStore::for_profile(name);
    let OpenedEntry::Resume(handle) = preparation.open(
        &mut OperationRecorder::new(&window, profile, &mut writer, "consent-seed"),
        BusinessId::parse(&entry.approval_nonce)?,
        OperationTool::StellarPay,
        OperationKind::Pay,
        &envelope,
    )?
    else {
        return Err(invalid());
    };
    preparation_intent(&handle, profile, policy)?;
    let subject = match intent {
        Some(intent) => *intent.digest().as_bytes(),
        None => presence_consent_subject(
            entry,
            &stellar_agent_core::approval::AttestationBinding::new(
                name,
                profile.chain_id.caip2_str(),
            ),
        )?,
    };
    let facts = pending_approval_facts(entry, &handle, ApprovedKind::Payment, subject, ttl);
    let outbox = stellar_agent_network::policy_state::approvals::consent_evidence_outbox(
        profile,
        name,
        BindingCheck::Enforce,
    )?;
    let record = ConsentAdmission {
        store: &window,
        profile,
        writer: &mut writer,
        outbox: &outbox,
    }
    .admit(
        handle.id(),
        &facts,
        |writer, facts| {
            ApprovalRecorder::new(&window, profile, writer, "consent-seed")
                .open_pending(handle.id(), facts, PolicyDecision::RequireApproval)
                .map_err(operation_refusal)
        },
        |record, _reservation| Ok(record.clone()),
    )?;
    drop(writer);
    drop(outbox);
    let mut pending = PendingApprovalStore::open(pending_path.to_path_buf())
        .map_err(|error| record_error(&error))?;
    pending
        .insert(entry.clone(), stellar_agent_network::clock::now_ms()?)
        .map_err(|error| record_error(&error))?;
    Ok(record)
}

/// Keep the operation reference distinct from the approval nonce on the consent page.
pub(crate) fn business_id(nonce: &str) -> String {
    format!("invoice-{nonce}")
}

/// Opens the operation and its durable record for a consent fixture.
pub(crate) fn open_record(
    name: &str,
    profile: &stellar_agent_core::profile::Profile,
    entry: &PendingApproval,
) -> stellar_agent_network::policy_state::WireApproval {
    use stellar_agent_core::approval::witness::ApprovedKind;
    use stellar_agent_core::audit_log::PolicyDecision;
    use stellar_agent_network::operation_entry::pending_approval_facts;
    use stellar_agent_network::policy_state::{
        ApprovalRecorder, BusinessId, IntentSlot, OpenOutcome, OpenRequest, OperationAudit,
        OperationKind, OperationRecorder, OperationTool, X402Intent,
    };
    struct Rows;
    impl OperationAudit for Rows {
        fn append(&mut self, _: stellar_agent_core::audit_log::AuditEntry) -> Result<(), String> {
            Ok(())
        }
    }
    let window = PersistedWindowStore::for_profile(name);
    let (kind, tool, approved, intent, envelope) = match &entry.kind {
        ApprovalKind::X402Payment {
            intent_digest,
            asset,
            payee,
            amount,
            ..
        } => (
            OperationKind::X402Payment,
            OperationTool::X402CreatePayment,
            ApprovedKind::X402Payment,
            IntentSlot::X402 {
                intent_digest: *intent_digest,
                intent: X402Intent {
                    network: profile.chain_id.caip2_str().to_owned(),
                    asset: asset.clone(),
                    payer: stellar_strkey::ed25519::PublicKey([1; 32])
                        .to_string()
                        .to_string(),
                    pay_to: payee.clone(),
                    amount: amount.clone(),
                    home_domain: None,
                },
            },
            None,
        ),
        other => {
            let (kind, tool, approved, xdr) = match other {
                ApprovalKind::PaymentSimulated {
                    envelope_xdr_b64, ..
                } => (
                    OperationKind::Pay,
                    OperationTool::StellarPay,
                    ApprovedKind::Payment,
                    envelope_xdr_b64,
                ),
                ApprovalKind::ClaimSimulated {
                    envelope_xdr_b64, ..
                } => (
                    OperationKind::Claim,
                    OperationTool::StellarClaim,
                    ApprovedKind::Claim,
                    envelope_xdr_b64,
                ),
                ApprovalKind::TrustlineSimulated {
                    envelope_xdr_b64, ..
                } => (
                    OperationKind::Trustline,
                    OperationTool::StellarTrustline,
                    ApprovedKind::Trustline,
                    envelope_xdr_b64,
                ),
                _ => unreachable!(),
            };
            (
                kind,
                tool,
                approved,
                stellar_agent_network::operation_entry::envelope_slot(&[7; 32], xdr, 0),
                Some(xdr.clone()),
            )
        }
    };
    let opened = OperationRecorder::new(&window, profile, &mut Rows, "fixture")
        .open(&OpenRequest {
            business_id: Some(BusinessId::parse(&business_id(&entry.approval_nonce)).unwrap()),
            tool,
            kind,
            intent,
            envelope_xdr: envelope,
            prepared_decision: None,
            rule_ttl_ms: None,
        })
        .unwrap();
    let OpenOutcome::New(handle) = opened else {
        unreachable!()
    };
    let facts = pending_approval_facts(
        entry,
        &handle,
        approved,
        presence_consent_subject(
            entry,
            &stellar_agent_core::approval::AttestationBinding::new(
                name,
                profile.chain_id.caip2_str(),
            ),
        )
        .unwrap(),
        entry.expires_at_unix_ms - entry.created_at_unix_ms,
    );
    ApprovalRecorder::new(&window, profile, &mut Rows, "fixture")
        .open_pending(handle.id(), &facts, PolicyDecision::RequireApproval)
        .unwrap()
        .record
}

/// A writer over the audit log of `profile` with the keyed, anchored access
/// of profile `name`.
pub(crate) fn keyed_writer(
    profile: &stellar_agent_core::profile::Profile,
    name: &str,
) -> stellar_agent_core::audit_log::AuditWriter {
    stellar_agent_core::audit_log::AuditWriter::open(
        profile.audit_log_path.clone(),
        Some(
            stellar_agent_network::keyring::keyed_audit_access(
                profile,
                name,
                stellar_agent_core::audit_log::BindingCheck::Enforce,
            )
            .unwrap(),
        ),
    )
    .unwrap()
}

/// Requires that `reference` names the last row of the outbox of `log` by its
/// generation, sequence and digest.
#[allow(dead_code, reason = "only the unit tests of the binary call this")]
pub(crate) fn assert_last_queued_row(
    log: &std::path::Path,
    reference: &stellar_agent_core::audit_log::OutboxRowRef,
) {
    let queue = std::fs::read(stellar_agent_core::audit_log::outbox_path(log)).unwrap();
    let line = queue
        .split(|byte| *byte == b'\n')
        .rfind(|line| !line.is_empty())
        .unwrap();
    let (_, digest) =
        stellar_agent_core::audit_log::outbox::test_seam::delivered_row_digest(line).unwrap();
    let row: serde_json::Value = serde_json::from_slice(line).unwrap();
    assert_eq!(*reference.digest(), digest);
    assert_eq!(reference.generation(), row["g"].as_u64().unwrap());
    assert_eq!(reference.sequence(), row["s"].as_u64().unwrap());
}

/// Gives `profile` the keyed audit log and initialized consent evidence that
/// mainnet enablement and the first integrated request leave behind. The
/// writer is dropped before the call returns, so a child process can open
/// the log.
#[allow(
    dead_code,
    reason = "only the CLI integration target, whose children run the wallet binary, calls this"
)]
pub(crate) fn initialize_consent_scope(profile: &stellar_agent_core::profile::Profile, name: &str) {
    keyed_writer(profile, name)
        .initialize_consent_evidence()
        .unwrap();
}

/// Gives `profile` only the keyed audit log that mainnet enablement leaves
/// behind, without consent evidence. The writer is dropped before the call
/// returns.
#[allow(
    dead_code,
    reason = "only the CLI integration target, whose children run the wallet binary, calls this"
)]
pub(crate) fn open_unevidenced_scope(profile: &stellar_agent_core::profile::Profile, name: &str) {
    drop(keyed_writer(profile, name));
}

/// Gives `profile` a keyed audit log whose consent evidence holds one
/// migration pin: a queued approval row of nonce `foreign`, drained before
/// the evidence initialization. No grant of `profile` names that row, so
/// the pin stays unresolved. The writer is dropped before the call returns.
#[allow(
    dead_code,
    reason = "only the CLI integration target, whose children run the wallet binary, calls this"
)]
pub(crate) fn initialize_pinned_consent_scope(
    profile: &stellar_agent_core::profile::Profile,
    name: &str,
    foreign: &str,
) {
    let mut writer = keyed_writer(profile, name);
    let outbox = stellar_agent_network::policy_state::approvals::consent_evidence_outbox(
        profile,
        name,
        stellar_agent_core::audit_log::BindingCheck::Enforce,
    )
    .unwrap();
    let reference = outbox
        .append_queued(
            &stellar_agent_core::audit_log::AuditEntry::new_approval_attested(
                "PaymentSimulated",
                "stellar_pay_commit",
                None,
                foreign,
                "cli",
                "v1",
            ),
        )
        .unwrap();
    writer.drain_outbox().unwrap();
    writer.initialize_consent_evidence().unwrap();
    assert!(
        outbox
            .evidence()
            .unwrap()
            .unwrap()
            .holds_migration_pin(&reference)
    );
}

/// Seeds `count` reserved evidence slots of foreign identities, each
/// beginning with the byte `tag`, in the keyed audit log of `profile`.
#[allow(
    dead_code,
    reason = "the CLI integration target includes this file and does not seed evidence"
)]
pub(crate) fn seed_foreign_evidence(
    profile: &stellar_agent_core::profile::Profile,
    name: &str,
    tag: u8,
    count: usize,
) {
    let (key, anchor) = stellar_agent_network::keyring::keyed_audit_access(
        profile,
        name,
        stellar_agent_core::audit_log::BindingCheck::Enforce,
    )
    .unwrap()
    .into_parts();
    let identities: Vec<_> = (0..count)
        .map(|i| {
            let mut identity = [tag; 32];
            identity[..8].copy_from_slice(&(i as u64).to_be_bytes());
            identity
        })
        .collect();
    stellar_agent_core::audit_log::test_helpers::seed_reserved_evidence(
        &profile.audit_log_path,
        anchor.as_ref(),
        &key,
        &identities,
        u64::MAX,
    )
    .unwrap();
}

/// Restore a keyed active log between independent mutations without rotating it.
#[allow(
    dead_code,
    reason = "only binary unit tests restore audit snapshots, cli.rs also includes this module"
)]
pub(crate) fn audit_restore<'a>(
    path: &'a std::path::Path,
    anchors: &'a dyn stellar_agent_core::audit_log::TipAnchorStore,
) -> impl Fn() + 'a {
    let root = stellar_agent_core::audit_log::writer::sidecar_path(path, ".root_hmac");
    let log = std::fs::read(path).unwrap();
    let tag = std::fs::read(&root).unwrap();
    let tip = anchors.load_anchor().unwrap().unwrap();
    move || {
        std::fs::write(path, &log).unwrap();
        std::fs::write(&root, &tag).unwrap();
        anchors.store_anchor(&tip).unwrap();
    }
}
