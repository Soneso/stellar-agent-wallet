#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use super::tests::Fx;
use super::*;
use base64::Engine as _;
use serial_test::serial;
use stellar_agent_core::approval::witness::{ApprovalExpectation, verify_durable_approval};
use stellar_agent_core::approval::{
    intent::ClassicIntent, witness::verify_durable_intent_approval,
};
use stellar_agent_core::error::WalletError;
use stellar_agent_core::policy::{Decision, DenyReason};
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::protected::{
    decision::{AuthorityScope, ProtectedDecision},
    verified_policy::VerifiedPolicy,
};

fn facts(fx: &Fx) -> ApprovalFacts {
    ApprovalStatus::new(&fx.store, fx.fixture.profile())
        .facts_by_nonce(&fx.facts.nonce)
        .unwrap()
        .unwrap()
}

fn changed(facts: &ApprovalFacts, edit: impl FnOnce(&mut ApprovalRecordFacts)) -> ApprovalFacts {
    // Core constructors isolate negative inputs that authenticated storage rejects.
    let mut record = facts.record().clone();
    edit(&mut record);
    ApprovalFacts::new(facts.profile().to_owned(), facts.chain(), record)
}

fn verify<'a>(
    fx: &Fx,
    facts: Option<&ApprovalFacts>,
    presented: impl Into<Option<&'a [u8; 32]>>,
    now: u64,
) -> Result<ApprovalWitness, WalletError> {
    verify_durable_approval(
        facts,
        Some(fx.operation.as_bytes()),
        presented.into(),
        fx.fixture.profile(),
        fx.fixture.name(),
        &ApprovalExpectation {
            kind: fx.facts.kind,
            subject: fx.facts.subject,
        },
        &fx.fixture.current_policy(),
        now,
    )
}

fn refusal(result: Result<ApprovalWitness, WalletError>, code: &str, message: &str) {
    assert!(result.is_err(), "expected refusal {code}: {message}");
    let error = result.unwrap_err();
    assert_eq!(error.code(), code);
    assert_eq!(error.to_string(), message);
}

#[test]
#[serial(clock)]
#[serial]
fn durable_witness_requires_the_admitted_operation() {
    for kind in [
        ApprovedKind::Payment,
        ApprovedKind::Claim,
        ApprovedKind::Trustline,
        ApprovedKind::X402Payment,
    ] {
        for consumed in [false, true] {
            let mut fx = if kind == ApprovedKind::X402Payment {
                Fx::x402(300_000)
            } else {
                let fixture =
                    stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture::new(
                        "durable-binding",
                    );
                let entry = fixture.entry(kind, 300_000);
                Fx::with_entry(
                    fixture,
                    entry,
                    300_000,
                    super::super::operations::IntentSlot::Envelope {
                        intent_digest: [1; 32],
                        unsigned_envelope_sha256: [1; 32],
                        max_time: 0,
                    },
                    Some(300_000),
                )
            };
            let _unenforced = ConsentEvidenceDisableGuard::new(fx.fixture.name(), kind);
            fx.open();
            fx.consent();
            if consumed {
                fx.store
                    .mint_authorization(fx.fixture.profile(), &fx.mint_request())
                    .unwrap();
                let path = fx.fixture.home().join("first.toml");
                let old_pending = std::fs::read(&path).unwrap();
                let mut inbox =
                    stellar_agent_core::approval::PendingApprovalStore::open(path.clone()).unwrap();
                inbox
                    .consume(
                        &fx.facts.nonce,
                        &"ab".repeat(32),
                        stellar_agent_core::approval::ConsumedOutcome::Unknown,
                    )
                    .unwrap();
                let tombstone = std::fs::read(&path).unwrap();
                assert!(
                    !inbox
                        .reject(&fx.facts.nonce, fx.facts.waiting_expires_at_ms + 1, 100)
                        .unwrap()
                );
                assert_eq!(std::fs::read(&path).unwrap(), tombstone);
                drop(inbox);
                std::fs::write(path, old_pending).unwrap();
            }
            let facts = facts(&fx);
            let before = fx.bytes();
            let expected = ApprovalExpectation {
                kind: fx.facts.kind,
                subject: fx.facts.subject,
            };
            let at = fx.payload.receipt.verified_at_unix_ms();
            for operation in [Some(fx.operation.as_bytes()), Some(&[0xee; 16]), None] {
                let result = verify_durable_approval(
                    Some(&facts),
                    operation,
                    Some(&fx.payload.attestation),
                    fx.fixture.profile(),
                    fx.fixture.name(),
                    &expected,
                    &fx.fixture.current_policy(),
                    at,
                );
                match operation {
                    Some(id) if id == fx.operation.as_bytes() => assert!(
                        result.is_ok(),
                        "same operation retains valid consent: {result:?}"
                    ),
                    Some(_) => assert_eq!(result.unwrap_err().code(), "approval.consumed"),
                    None => assert_eq!(result.unwrap_err().code(), "approval.binding_mismatch"),
                }
            }
            for operation in [Some(&[0xee; 16]), None] {
                assert_eq!(
                    verify_durable_approval(
                        Some(&facts),
                        operation,
                        Some(&[0; 32]),
                        fx.fixture.profile(),
                        fx.fixture.name(),
                        &expected,
                        &fx.fixture.current_policy(),
                        at
                    )
                    .unwrap_err()
                    .code(),
                    "approval.attestation_invalid",
                    "proof verification precedes operation binding"
                );
            }
            assert_eq!(fx.bytes(), before);
        }
    }
    for kind in [
        ApprovedKind::Payment,
        ApprovedKind::Claim,
        ApprovedKind::Trustline,
    ] {
        let fx = IntentFx::new_kind(300_000, kind);
        let decision = fx.fixture.decision(300_000);
        for disposition in [ApprovalDisposition::Pending, ApprovalDisposition::Consumed] {
            let facts = changed(&fx.facts, |record| {
                record.disposition = disposition;
                record.consumed_at_ms =
                    (disposition == ApprovalDisposition::Consumed).then_some(fx.at());
            });
            for operation in [Some(fx.operation.as_bytes()), Some(&[0xee; 16]), None] {
                let result = verify_durable_intent_approval(
                    Some(&facts),
                    operation,
                    Some(&fx.blob),
                    fx.fixture.profile(),
                    fx.fixture.name(),
                    &fx.intent,
                    &decision,
                    &fx.policy,
                    fx.at(),
                );
                match operation {
                    Some(id) if id == fx.operation.as_bytes() => {
                        assert!(result.is_ok(), "same intent operation: {result:?}")
                    }
                    Some(_) => assert_eq!(result.unwrap_err().code(), "approval.consumed"),
                    None => assert_eq!(result.unwrap_err().code(), "approval.binding_mismatch"),
                }
            }
        }
    }
}

#[test]
#[serial(clock)]
#[serial]
fn durable_operation_binding_preserves_policy_precedence() {
    let mut fx = Fx::new(300_000);
    fx.open();
    fx.consent();
    let facts = facts(&fx);
    let policy = fx.fixture.current_policy();
    let body = std::fs::read_to_string(fx.fixture.policy_path()).unwrap();
    fx.fixture.write_signed(
        &body
            .split("[signature]")
            .next()
            .unwrap()
            .replace("sequence = 1", "sequence = 2"),
    );
    for operation in [None, Some(&[0xee; 16])] {
        let result = verify_durable_approval(
            Some(&facts),
            operation,
            Some(&fx.payload.attestation),
            fx.fixture.profile(),
            fx.fixture.name(),
            &ApprovalExpectation {
                kind: fx.facts.kind,
                subject: fx.facts.subject,
            },
            &policy,
            fx.payload.receipt.verified_at_unix_ms(),
        );
        assert_eq!(
            result.unwrap_err().code(),
            "approval.presence_policy_unavailable"
        );
    }
}

// Re-seal a damaged assertion so the HMAC passes and WebAuthn must refuse it.
fn invalid_presence(facts: &ApprovalFacts) -> ApprovalFacts {
    changed(facts, |record| {
        let consent = record.consent.as_mut().unwrap();
        let payload = consent.payload.as_mut().unwrap();
        let mut json = serde_json::to_value(&payload.receipt).unwrap();
        let byte = json["assertion"]["signature_compact"][63].as_u64().unwrap();
        json["assertion"]["signature_compact"][63] = (byte ^ 1).into();
        payload.receipt = serde_json::from_value(json).unwrap();
        consent.receipt_sha256 = payload.receipt.digest().unwrap();
        let seal = match record.subject_kind {
            SubjectKind::EnvelopeText => stellar_agent_core::approval::compute_attestation_v5,
            SubjectKind::IntentDigest => stellar_agent_core::approval::compute_attestation_v6,
        };
        payload.attestation = seal(
            &stellar_agent_core::approval::protected_fixtures::ATTESTATION_KEY,
            &stellar_agent_core::approval::AttestationBinding::new(
                facts.profile(),
                facts.chain().caip2_str(),
            ),
            &record.nonce,
            &record.subject,
            &payload.process_uid,
            &AttestedLifetime::new(
                record.kind.kind_name(),
                record.created_at_ms,
                record.expires_at_ms,
            ),
            &AttestedApprover::MainnetPasskey {
                credential_id_b64url: payload.receipt.credential_id_b64url(),
            },
            &payload.receipt,
        );
    })
}

fn envelope_proof_precedence(operation: Option<&[u8; 16]>, presence: bool) {
    let mut fx = Fx::new(300_000);
    fx.open();
    fx.consent();
    let original = facts(&fx);
    let (facts, code) = if presence {
        (invalid_presence(&original), "approval.presence_invalid")
    } else {
        (
            changed(&original, |record| record.subject = [0x98; 32]),
            "approval.attestation_invalid",
        )
    };
    let blob = facts
        .record()
        .consent
        .as_ref()
        .unwrap()
        .payload
        .as_ref()
        .unwrap()
        .attestation;
    let result = verify_durable_approval(
        Some(&facts),
        operation,
        Some(&blob),
        fx.fixture.profile(),
        fx.fixture.name(),
        &ApprovalExpectation {
            kind: fx.facts.kind,
            subject: fx.facts.subject,
        },
        &fx.fixture.current_policy(),
        fx.payload.receipt.verified_at_unix_ms(),
    );
    let error = result.unwrap_err();
    assert_eq!(error.code(), code, "operation {operation:?}");
    if code == "approval.attestation_invalid" {
        assert_eq!(
            error.to_string(),
            "the approval approves another transaction"
        );
    }
}

fn intent_proof_precedence(operation: Option<&[u8; 16]>, presence: bool) {
    let fx = IntentFx::new(300_000);
    let (facts, code) = if presence {
        (invalid_presence(&fx.facts), "approval.presence_invalid")
    } else {
        (
            changed(&fx.facts, |record| record.subject = [0x98; 32]),
            "approval.attestation_invalid",
        )
    };
    let blob = facts
        .record()
        .consent
        .as_ref()
        .unwrap()
        .payload
        .as_ref()
        .unwrap()
        .attestation;
    let result = verify_durable_intent_approval(
        Some(&facts),
        operation,
        Some(&blob),
        fx.fixture.profile(),
        fx.fixture.name(),
        &fx.intent,
        &fx.fixture.decision(300_000),
        &fx.policy,
        fx.at(),
    );
    let error = result.unwrap_err();
    assert_eq!(error.code(), code, "operation {operation:?}");
    if code == "approval.attestation_invalid" {
        assert_eq!(
            error.to_string(),
            "the approval approves another transaction"
        );
    }
}

macro_rules! durable_proof_order_test {
    ($name:ident, $verify:ident, $operation:expr, $presence:expr) => {
        #[test]
        #[serial(clock)]
        #[serial]
        fn $name() {
            $verify($operation, $presence);
        }
    };
}

durable_proof_order_test!(
    durable_envelope_other_proof_precedence,
    envelope_proof_precedence,
    Some(&[0xee; 16]),
    true
);
durable_proof_order_test!(
    durable_envelope_none_proof_precedence,
    envelope_proof_precedence,
    None,
    true
);
durable_proof_order_test!(
    durable_intent_other_proof_precedence,
    intent_proof_precedence,
    Some(&[0xee; 16]),
    true
);
durable_proof_order_test!(
    durable_intent_none_proof_precedence,
    intent_proof_precedence,
    None,
    true
);

durable_proof_order_test!(
    durable_envelope_other_subject_precedence,
    envelope_proof_precedence,
    Some(&[0xee; 16]),
    false
);
durable_proof_order_test!(
    durable_envelope_none_subject_precedence,
    envelope_proof_precedence,
    None,
    false
);
durable_proof_order_test!(
    durable_intent_other_subject_precedence,
    intent_proof_precedence,
    Some(&[0xee; 16]),
    false
);
durable_proof_order_test!(
    durable_intent_none_subject_precedence,
    intent_proof_precedence,
    None,
    false
);

#[test]
#[serial(clock)]
#[serial]
fn durable_intent_proof_and_policy_precede_operation_binding() {
    let fx = IntentFx::new(300_000);
    let decision = fx.fixture.decision(300_000);
    for operation in [Some(&[0xee; 16]), None] {
        assert_eq!(
            verify_durable_intent_approval(
                Some(&fx.facts),
                operation,
                Some(&fx.blob),
                fx.fixture.profile(),
                fx.fixture.name(),
                &fx.intent,
                &fx.fixture.decision(1),
                &fx.policy,
                fx.at(),
            )
            .unwrap_err()
            .to_string(),
            "the decision does not govern this approval",
        );
        assert_eq!(
            verify_durable_intent_approval(
                Some(&fx.facts),
                operation,
                Some(&[0; 32]),
                fx.fixture.profile(),
                fx.fixture.name(),
                &fx.intent,
                &decision,
                &fx.policy,
                fx.at(),
            )
            .unwrap_err()
            .code(),
            "approval.attestation_invalid",
        );
    }
    let body = std::fs::read_to_string(fx.fixture.policy_path()).unwrap();
    fx.fixture.write_signed(
        &body
            .split("[signature]")
            .next()
            .unwrap()
            .replace("sequence = 1", "sequence = 2"),
    );
    for operation in [Some(&[0xee; 16]), None] {
        assert_eq!(
            verify_durable_intent_approval(
                Some(&fx.facts),
                operation,
                Some(&fx.blob),
                fx.fixture.profile(),
                fx.fixture.name(),
                &fx.intent,
                &decision,
                &fx.policy,
                fx.at(),
            )
            .unwrap_err()
            .code(),
            "approval.presence_policy_unavailable",
        );
    }
}

#[test]
#[serial(clock)]
#[serial]
fn locked_record_preserves_binding_and_refusal_order() {
    for consumed in [false, true] {
        let mut fx = Fx::new(300_000);
        fx.open();
        fx.consent();
        if consumed {
            fx.store
                .mint_authorization(fx.fixture.profile(), &fx.mint_request())
                .unwrap();
        }
        let before = fx.bytes();
        let generation = fx.wire().generation;
        for operation in [None, Some(OperationId::from_bytes([0xee; 16]))] {
            let mut request = fx.mint_request();
            request.operation =
                operation.map(|operation_id| super::super::operations::OperationLink {
                    operation_id,
                    attempt_index: 1,
                });
            assert!(matches!(
                fx.store.mint_authorization(fx.fixture.profile(), &request),
                Err(WindowStoreError::AuthorizationRefused {
                    precondition: CheckedPrecondition::ApprovalNonceReused
                })
            ));
        }
        assert_eq!(fx.bytes(), before);
        assert_eq!(fx.wire().generation, generation);
    }
}

#[test]
#[serial(clock)]
#[serial]
fn durable_facts_match_the_record_and_read_without_writing() {
    let mut fx = Fx::new(300_000);
    assert!(
        ApprovalStatus::new(&fx.store, fx.fixture.profile())
            .facts_by_nonce(&fx.facts.nonce)
            .unwrap()
            .is_none()
    );
    fx.open();
    assert!(facts(&fx).record().consent.is_none());
    fx.payload.outbox_row = Some(super::tests::queued_reference(7));
    fx.payload.row_provenance = None;
    let record = fx.consent().record;
    let before = fx.bytes();
    let generation = fx.wire().generation;
    let expected = ApprovalFacts::new(
        fx.fixture.name().to_owned(),
        Caip2::Mainnet,
        ApprovalRecordFacts {
            id: record.id,
            operation_id: *record.operation_id.as_bytes(),
            nonce: record.nonce.clone(),
            disposition: ApprovalDisposition::Pending,
            consumed_at_ms: None,
            revoked_at_ms: None,
            kind: record.kind,
            subject_kind: record.subject_kind,
            subject: record.subject,
            intent_digest: record.intent_digest,
            created_at_ms: record.created_at_ms,
            expires_at_ms: record.waiting_expires_at_ms,
            rule_ttl_ms: record.rule_ttl_ms,
            consent: Some(ApprovalConsentFacts {
                consent_at_ms: record.consent.as_ref().unwrap().consent_at_ms,
                execution_expires_at_ms: record.consent.as_ref().unwrap().execution_expires_at_ms,
                receipt_sha256: fx.payload.receipt.digest().unwrap(),
                payload: Some(ApprovalPayloadFacts {
                    attestation: fx.payload.attestation,
                    receipt: fx.payload.receipt.clone(),
                    process_uid: fx.payload.process_uid.clone(),
                    challenge_subject: None,
                    outbox_row: fx.payload.outbox_row,
                }),
            }),
        },
    );
    let inbox_path = fx.fixture.home().join("first.toml");
    let mut inbox =
        stellar_agent_core::approval::store::PendingApprovalStore::open(inbox_path).unwrap();
    let mut entry = inbox.get(&record.nonce).unwrap().clone();
    inbox.remove(&record.nonce).unwrap();
    entry.created_at_unix_ms += 1;
    inbox.insert(entry, record.created_at_ms).unwrap();
    assert_eq!(
        facts(&fx),
        expected,
        "projection uses durable signed fields"
    );
    inbox.remove(&record.nonce).unwrap();
    assert_eq!(facts(&fx), expected, "collected inbox is irrelevant");
    assert!(
        verify(
            &fx,
            Some(&facts(&fx)),
            &fx.payload.attestation,
            record.consent.as_ref().unwrap().consent_at_ms
        )
        .is_ok(),
        "durable proof verifies with a collected and locked inbox"
    );
    assert_eq!(fx.bytes(), before);
    assert_eq!(fx.wire().generation, generation);
    let consent = expected.record().consent.as_ref().unwrap();
    fx.store
        .mint_authorization(fx.fixture.profile(), &fx.mint_request())
        .unwrap();
    let consumed = facts(&fx);
    assert_eq!(consumed.record().disposition, ApprovalDisposition::Consumed);
    assert_eq!(
        consumed.record().consumed_at_ms,
        Some(consent.consent_at_ms)
    );
    fx.clock.set(consent.consent_at_ms + 1);
    let id = fx.id();
    fx.recorder().revoke(id).unwrap();
    let revoked = facts(&fx);
    assert_eq!(revoked.record().disposition, ApprovalDisposition::Revoked);
    assert_eq!(revoked.record().consumed_at_ms, Some(consent.consent_at_ms));
    assert_eq!(
        revoked.record().revoked_at_ms,
        Some(consent.consent_at_ms + 1)
    );
    let before = fx.bytes();
    fx.clock.set(consent.execution_expires_at_ms);
    let released = facts(&fx);
    assert!(
        released
            .record()
            .consent
            .as_ref()
            .unwrap()
            .payload
            .is_none()
    );
    assert_eq!(
        released.record().consent.as_ref().unwrap().receipt_sha256,
        consent.receipt_sha256
    );
    assert_eq!(fx.bytes(), before, "pruning is local to inspection");
    let mut other = fx.fixture.profile().clone();
    other.chain_id = Caip2::Testnet;
    assert!(
        ApprovalStatus::new(&fx.store, &other)
            .facts_by_nonce(&record.nonce)
            .is_err()
    );
    let mut corrupt = before;
    corrupt[0] ^= 1;
    std::fs::write(fx.store.path(), corrupt).unwrap();
    assert!(
        ApprovalStatus::new(&fx.store, fx.fixture.profile())
            .facts_by_nonce(&record.nonce)
            .is_err()
    );
}

#[test]
#[serial(clock)]
#[serial]
fn durable_witness_state_matrix() {
    let mut fx = Fx::new(300_000);
    fx.open();
    let no_consent = facts(&fx);
    fx.consent();
    let original = facts(&fx);
    let at = original.record().consent.as_ref().unwrap().consent_at_ms;
    let blob = fx.payload.attestation;
    // A record refuses alike with a presented proof and with its own.
    let refused = |fx: &Fx, facts: Option<&ApprovalFacts>, now, code, message| {
        for presented in [None, Some(&blob)] {
            refusal(verify(fx, facts, presented, now), code, message);
        }
    };
    let wrong_clock = changed(&original, |r| {
        r.consent.as_mut().unwrap().consent_at_ms -= 1
    });
    refused(
        &fx,
        Some(&wrong_clock),
        at,
        "approval.attestation_invalid",
        "the consent clocks do not match the signed facts",
    );
    refused(
        &fx,
        None,
        at,
        "approval.not_found",
        "no durable approval record for that approval ID",
    );
    refused(
        &fx,
        Some(&no_consent),
        at,
        "approval.presence_required",
        "Protected consent requires a verified assertion from an approval credential in the owner-signed policy; use the local passkey approval page.",
    );
    refused(
        &fx,
        Some(&no_consent),
        no_consent.record().expires_at_ms,
        "approval.expired",
        "the consent is outside the waiting window",
    );
    let released = changed(&original, |r| r.consent.as_mut().unwrap().payload = None);
    refused(
        &fx,
        Some(&released),
        at,
        "approval.expired",
        "the approval is outside its execution window",
    );
    let revoked_message = stellar_agent_core::ApprovalFailure::revoked().to_string();
    for base in [&original, &released, &no_consent] {
        let revoked = changed(base, |r| {
            r.disposition = ApprovalDisposition::Revoked;
            r.revoked_at_ms = Some(at);
        });
        refused(
            &fx,
            Some(&revoked),
            at + 1_000_000,
            "approval.revoked",
            &revoked_message,
        );
    }
    fx.store
        .mint_authorization(fx.fixture.profile(), &fx.mint_request())
        .unwrap();
    let consumed = facts(&fx);
    for presented in [None, Some(&blob)] {
        assert!(
            verify(&fx, Some(&consumed), presented, at).is_ok(),
            "retained consumed consent verifies"
        );
    }
    let revoked_consumed = changed(&consumed, |r| r.disposition = ApprovalDisposition::Revoked);
    refused(
        &fx,
        Some(&revoked_consumed),
        at,
        "approval.revoked",
        &revoked_message,
    );
}

#[test]
#[serial(clock)]
#[serial]
fn durable_scope_and_policy_are_current() {
    let mut fx = Fx::new(300_000);
    fx.open();
    fx.consent();
    let original = facts(&fx);
    let at = fx.payload.receipt.verified_at_unix_ms();
    let policy = fx.fixture.current_policy();
    let (control, control_blob) =
        scope_proof(&original, &policy, fx.fixture.name(), Caip2::Mainnet);
    assert!(
        verify(&fx, Some(&control), &control_blob, at).is_ok(),
        "independent envelope challenge verifies"
    );
    for (name, chain) in [
        ("other", Caip2::Mainnet),
        (fx.fixture.name(), Caip2::Testnet),
    ] {
        let (foreign, blob) = scope_proof(&original, &policy, name, chain);
        refusal(
            verify(&fx, Some(&foreign), &blob, at),
            "approval.binding_mismatch",
            "the durable approval has another profile or chain",
        );
    }
    let mut testnet = fx.fixture.profile().clone();
    testnet.chain_id = Caip2::Testnet;
    let expected = ApprovalExpectation {
        kind: fx.facts.kind,
        subject: fx.facts.subject,
    };
    let (foreign, blob) = scope_proof(&original, &policy, fx.fixture.name(), Caip2::Testnet);
    refusal(
        verify_durable_approval(
            Some(&foreign),
            Some(fx.operation.as_bytes()),
            Some(&blob),
            &testnet,
            fx.fixture.name(),
            &expected,
            &policy,
            at,
        ),
        "approval.binding_mismatch",
        "the durable approval has another profile or chain",
    );
    for (kind, subject, code) in [
        (ApprovedKind::Claim, fx.facts.subject, "approval.wrong_kind"),
        (fx.facts.kind, [0x98; 32], "approval.attestation_invalid"),
    ] {
        let result = verify_durable_approval(
            Some(&original),
            Some(fx.operation.as_bytes()),
            Some(&fx.payload.attestation),
            fx.fixture.profile(),
            fx.fixture.name(),
            &ApprovalExpectation { kind, subject },
            &policy,
            at,
        );
        assert!(result.is_err(), "expected subject refusal {code}");
        assert_eq!(result.unwrap_err().code(), code);
    }
    assert_eq!(
        verify_durable_approval(
            Some(&original),
            Some(fx.operation.as_bytes()),
            Some(&fx.payload.attestation),
            &testnet,
            fx.fixture.name(),
            &expected,
            &policy,
            at
        )
        .unwrap_err()
        .code(),
        "approval.binding_mismatch"
    );
    assert_eq!(
        verify_durable_approval(
            None,
            Some(fx.operation.as_bytes()),
            Some(&fx.payload.attestation),
            &testnet,
            fx.fixture.name(),
            &expected,
            &policy,
            at
        )
        .unwrap_err()
        .code(),
        "approval.not_found"
    );
    let body = std::fs::read_to_string(fx.fixture.policy_path()).unwrap();
    fx.fixture.write_signed(
        &body
            .split("[signature]")
            .next()
            .unwrap()
            .replace("sequence = 1", "sequence = 2"),
    );
    assert_eq!(
        verify_durable_approval(
            Some(&original),
            Some(fx.operation.as_bytes()),
            Some(&fx.payload.attestation),
            fx.fixture.profile(),
            fx.fixture.name(),
            &expected,
            &policy,
            at
        )
        .unwrap_err()
        .code(),
        "approval.presence_policy_unavailable"
    );
    // The reloaded current policy refuses too: it passes the current-policy
    // check, and the receipt, which names the earlier signature, refuses.
    let current = fx.fixture.current_policy();
    assert_eq!(current.sequence(), policy.sequence() + 1);
    let result = verify_durable_approval(
        Some(&original),
        Some(fx.operation.as_bytes()),
        Some(&fx.payload.attestation),
        fx.fixture.profile(),
        fx.fixture.name(),
        &expected,
        &current,
        at,
    );
    assert!(
        result.is_err(),
        "the consent verified under the re-signed policy"
    );
    assert_eq!(
        result.unwrap_err().code(),
        "approval.presence_policy_unavailable"
    );
}

#[test]
#[serial(clock)]
#[serial]
fn presented_attestation_must_match_the_record() {
    let mut fx = Fx::new(300_000);
    fx.open();
    fx.consent();
    let original = facts(&fx);
    let at = fx.payload.receipt.verified_at_unix_ms();
    let mut forged = fx.payload.attestation;
    forged[0] ^= 1;
    refusal(
        verify(&fx, Some(&original), &forged, at),
        "approval.attestation_invalid",
        "the attestation does not verify",
    );
    let mut inbox = stellar_agent_core::approval::store::PendingApprovalStore::open(
        fx.fixture.home().join("first.toml"),
    )
    .unwrap();
    let mut entry = inbox.get(&fx.facts.nonce).unwrap().clone();
    entry.attestation_blob_b64 = None;
    entry.attested_approver = None;
    entry.mainnet_presence = None;
    inbox.remove(&fx.facts.nonce).unwrap();
    drop(inbox);
    let (other_inbox, _) = fx.fixture.consent(&entry);
    let other_receipt = other_inbox
        .get(&entry.approval_nonce)
        .unwrap()
        .mainnet_presence
        .clone()
        .unwrap();
    let foreign = stellar_agent_core::approval::compute_attestation_v5(
        &stellar_agent_core::approval::protected_fixtures::ATTESTATION_KEY,
        &fx.fixture.binding(),
        &fx.facts.nonce,
        &fx.facts.subject,
        &fx.payload.process_uid,
        &AttestedLifetime::new(
            "PaymentSimulated",
            fx.facts.created_at_ms,
            fx.facts.waiting_expires_at_ms,
        ),
        &AttestedApprover::MainnetPasskey {
            credential_id_b64url: other_receipt.credential_id_b64url(),
        },
        &other_receipt,
    );
    refusal(
        verify(&fx, Some(&original), &foreign, at),
        "approval.attestation_invalid",
        "the attestation does not verify",
    );
    let inconsistent = changed(&original, |r| {
        let consent = r.consent.as_mut().unwrap();
        consent.consent_at_ms = other_receipt.verified_at_unix_ms();
        consent.execution_expires_at_ms = consent.consent_at_ms + r.rule_ttl_ms;
        let payload = consent.payload.as_mut().unwrap();
        payload.receipt = other_receipt.clone();
        payload.attestation = foreign;
    });
    refusal(
        verify(
            &fx,
            Some(&inconsistent),
            &foreign,
            other_receipt.verified_at_unix_ms(),
        ),
        "approval.attestation_invalid",
        "the attestation does not verify",
    );
    let valid = changed(&inconsistent, |r| {
        r.consent.as_mut().unwrap().receipt_sha256 = other_receipt.digest().unwrap()
    });
    assert!(
        verify(
            &fx,
            Some(&valid),
            &foreign,
            other_receipt.verified_at_unix_ms()
        )
        .is_ok()
    );
}

#[test]
#[serial(clock)]
#[serial]
fn durable_envelope_bounds_refuse_alone() {
    for ttl in [300_000, 86_400_000] {
        let mut fx = Fx::new(ttl);
        fx.open();
        fx.consent();
        let original = facts(&fx);
        let c = original.record().consent.as_ref().unwrap();
        let end = original
            .record()
            .expires_at_ms
            .min(c.execution_expires_at_ms);
        assert!(verify(&fx, Some(&original), &fx.payload.attestation, end - 1).is_ok());
        for at in [end, end + 1] {
            let text = if ttl == 300_000 {
                "the approval is outside its lifetime"
            } else {
                "the approval is outside its execution window"
            };
            refusal(
                verify(&fx, Some(&original), &fx.payload.attestation, at),
                "approval.expired",
                text,
            );
        }
        refusal(
            verify(
                &fx,
                Some(&original),
                &fx.payload.attestation,
                original.record().created_at_ms - 1,
            ),
            "approval.expired",
            "the approval is outside its lifetime",
        );
        let earlier = changed(&original, |r| {
            r.consent.as_mut().unwrap().execution_expires_at_ms = end - 10
        });
        refusal(
            verify(&fx, Some(&earlier), &fx.payload.attestation, end - 10),
            "approval.expired",
            "the approval is outside its execution window",
        );
        assert_eq!(
            verify(&fx, Some(&original), &fx.payload.attestation, end - 1)
                .unwrap()
                .challenge_subject(),
            None
        );
    }
}

#[test]
#[serial(clock)]
#[serial]
fn missing_intent_challenge_refuses_before_retention() {
    let mut fx = Fx::new(300_000);
    fx.facts.subject_kind = SubjectKind::IntentDigest;
    // This negative combination cannot come from the producer. A valid V6 HMAC
    // isolates the missing witness field from the later payload authentication.
    fx.payload.attestation = stellar_agent_core::approval::compute_attestation_v6(
        &stellar_agent_core::approval::protected_fixtures::ATTESTATION_KEY,
        &fx.fixture.binding(),
        &fx.facts.nonce,
        &fx.facts.subject,
        &fx.payload.process_uid,
        &AttestedLifetime::new(
            "PaymentSimulated",
            fx.facts.created_at_ms,
            fx.facts.waiting_expires_at_ms,
        ),
        &AttestedApprover::MainnetPasskey {
            credential_id_b64url: fx.payload.receipt.credential_id_b64url(),
        },
        &fx.payload.receipt,
    );
    fx.open();
    let id = fx.id();
    let before = fx.bytes();
    let result = ApprovalRecorder::new(&fx.store, fx.fixture.profile(), &mut fx.rows, "request")
        .record_consent(id, &fx.witness, &fx.payload);
    assert!(
        result.is_err(),
        "a missing witness challenge cannot record consent"
    );
    let error = result.unwrap_err();
    assert!(
        matches!(error, WindowStoreError::UnexpectedState { detail } if detail == "the intent witness lacks its challenge subject")
    );
    assert_eq!(fx.bytes(), before);
}

#[test]
#[serial(clock)]
#[serial]
fn durable_x402_envelope_record_verifies() {
    let mut fx = Fx::x402(300_000);
    fx.open();
    let id = fx.id();
    let consent = ApprovalRecorder::new(&fx.store, fx.fixture.profile(), &mut fx.rows, "x402")
        .record_consent(id, &fx.witness, &fx.payload);
    assert!(
        consent.is_ok(),
        "durable x402 consent retains the kind scope"
    );
    let verified = verify(
        &fx,
        Some(&facts(&fx)),
        &fx.payload.attestation,
        fx.payload.receipt.verified_at_unix_ms(),
    );
    assert!(verified.is_ok(), "durable x402 envelope verifies");
    let witness = verified.unwrap();
    assert_eq!(witness.kind(), ApprovedKind::X402Payment);
    assert_eq!(witness.kind().kind_name(), "X402Payment");
}

pub(crate) struct IntentFx {
    operation: OperationId,
    pub(crate) fixture: stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture,
    intent: ClassicIntent,
    pub(crate) facts: ApprovalFacts,
    pub(crate) policy: VerifiedPolicy,
    blob: [u8; 32],
    pub(crate) clock: crate::clock::TestClockGuard,
    /// Keeps the legacy-consented payment unenforced.
    _unpublished: ConsentEvidenceDisableGuard,
}

/// The open, unconsented intent record of an [`IntentFx`] and the consent
/// its inbox entry holds.
struct UnconsentedIntent {
    store: PersistedWindowStore,
    rows: super::tests::Rows,
    id: [u8; 32],
    witness: ApprovalWitness,
    /// Two more witnesses of the same consent, for completions built from it.
    spare: [ApprovalWitness; 2],
    payload: ConsentPayload,
}

impl IntentFx {
    pub(crate) fn new(ttl: u64) -> Self {
        Self::new_kind(ttl, ApprovedKind::Payment)
    }

    fn new_kind(ttl: u64, kind: ApprovedKind) -> Self {
        let (mut fx, mut parts) = Self::unconsented_kind(ttl, kind);
        ApprovalRecorder::new(
            &parts.store,
            fx.fixture.profile(),
            &mut parts.rows,
            "request",
        )
        .record_consent(parts.id, &parts.witness, &parts.payload)
        .unwrap();
        fx.facts = ApprovalStatus::new(&parts.store, fx.fixture.profile())
            .facts_by_nonce(&fx.facts.record().nonce)
            .unwrap()
            .unwrap();
        fx
    }

    /// An intent record opened with `ttl` whose consent receipt, verified
    /// inside the waiting window, is not committed.
    fn unconsented(ttl: u64) -> (Self, UnconsentedIntent) {
        Self::unconsented_kind(ttl, ApprovedKind::Payment)
    }

    fn unconsented_kind(ttl: u64, kind: ApprovedKind) -> (Self, UnconsentedIntent) {
        use super::super::operations::{
            BusinessId, IntentSlot, OpenOutcome, OpenRequest, OperationKind, OperationTool,
        };
        let fixture =
            stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture::new(
                "durable-intent",
            );
        let unpublished = ConsentEvidenceDisableGuard::new(fixture.name(), kind);
        let policy = fixture.current_policy();
        let (mut entry, intent) = if kind == ApprovedKind::Payment {
            fixture.intent_payment(ttl)
        } else {
            use stellar_agent_core::approval::{IntentAsset, IntentBase, IntentPayload, MemoFact};
            let source = ToString::to_string(&stellar_strkey::ed25519::PublicKey([1; 32]));
            let mut entry = fixture.entry(kind, ttl);
            entry.subject_kind = SubjectKind::IntentDigest;
            let payload = match kind {
                ApprovedKind::Claim => IntentPayload::Claim {
                    balance_id: format!("00000000{}", "03".repeat(32)),
                    asset: IntentAsset::Native,
                    amount_stroops: 10,
                    claimant: source.clone(),
                },
                ApprovedKind::Trustline => IntentPayload::Trustline {
                    issuer: stellar_agent_core::approval::protected_fixtures::TRUSTLINE_ISSUER
                        .to_owned(),
                    code: "USD".to_owned(),
                    limit_stroops: 10,
                },
                _ => unreachable!(),
            };
            let intent = ClassicIntent::new(
                IntentBase::new(
                    Caip2::Mainnet.caip2_str().to_owned(),
                    source,
                    policy.digest(),
                    100,
                    MemoFact::None,
                )
                .unwrap(),
                payload,
            )
            .unwrap();
            (entry, intent)
        };
        entry.created_at_unix_ms -= 60_000;
        entry.expires_at_unix_ms -= 60_000;
        let (inbox, surfaced) = fixture.intent_consent(&entry, &intent);
        let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(surfaced.unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let receipt = inbox
            .get(&entry.approval_nonce)
            .unwrap()
            .mainnet_presence
            .clone()
            .unwrap();
        let at = receipt.verified_at_unix_ms();
        let verify = || {
            stellar_agent_core::approval::witness::verify_intent_approval(
                &inbox,
                fixture.profile(),
                fixture.name(),
                &entry.approval_nonce,
                &blob,
                &intent,
                &fixture.decision(ttl),
                &policy,
                at,
            )
            .unwrap()
        };
        let witness = verify();
        let spare = [verify(), verify()];
        let clock = crate::clock::set_now_ms_for_test(at);
        let store = PersistedWindowStore::at_path(
            stellar_agent_core::profile::schema::default_policy_window_state_path_for(
                fixture.name(),
            ),
        );
        let mut rows = super::tests::Rows::default();
        let OpenOutcome::New(handle) =
            OperationRecorder::new(&store, fixture.profile(), &mut rows, "request")
                .open(&OpenRequest {
                    business_id: Some(BusinessId::parse("durable-intent").unwrap()),
                    tool: OperationTool::CliPay,
                    kind: match kind {
                        ApprovedKind::Payment => OperationKind::Pay,
                        ApprovedKind::Claim => OperationKind::Claim,
                        ApprovedKind::Trustline => OperationKind::Trustline,
                        _ => unreachable!(),
                    },
                    intent: IntentSlot::Canonical {
                        intent_digest: *intent.digest().as_bytes(),
                        intent: serde_json::json!(intent),
                    },
                    envelope_xdr: None,
                    prepared_decision: None,
                    rule_ttl_ms: Some(ttl),
                })
                .unwrap()
        else {
            panic!("new operation");
        };
        let pending = PendingApprovalFacts {
            nonce: entry.approval_nonce.clone(),
            kind: witness.kind(),
            subject_kind: SubjectKind::IntentDigest,
            subject: witness.subject(),
            intent_digest: *intent.digest().as_bytes(),
            created_at_ms: entry.created_at_unix_ms,
            waiting_expires_at_ms: entry.expires_at_unix_ms,
            rule_ttl_ms: ttl,
        };
        let record = ApprovalRecorder::new(&store, fixture.profile(), &mut rows, "request")
            .open_pending(handle.id(), &pending, PolicyDecision::RequireApproval)
            .unwrap()
            .record;
        let payload = ConsentPayload::new(
            blob,
            receipt,
            entry.process_uid.clone(),
            ConsentRow::Written,
        );
        let facts = ApprovalStatus::new(&store, fixture.profile())
            .facts_by_nonce(&entry.approval_nonce)
            .unwrap()
            .unwrap();
        drop(inbox);
        (
            Self {
                operation: handle.id(),
                fixture,
                intent,
                facts,
                policy,
                blob,
                clock,
                _unpublished: unpublished,
            },
            UnconsentedIntent {
                store,
                rows,
                id: record.id,
                witness,
                spare,
                payload,
            },
        )
    }

    pub(crate) fn decision(&self, decision: Decision, ttl: u64, at: u64) -> ProtectedDecision {
        ProtectedDecision::for_test(
            decision,
            None,
            self.policy.digest(),
            self.policy.sequence(),
            0,
            self.fixture.name(),
            Caip2::Mainnet.caip2_str(),
            at,
            ttl,
            AuthorityScope::Classic,
        )
    }

    fn at(&self) -> u64 {
        self.facts.record().consent.as_ref().unwrap().consent_at_ms
    }

    pub(crate) fn verify(
        &self,
        facts: &ApprovalFacts,
        decision: &ProtectedDecision,
        at: u64,
    ) -> Result<ApprovalWitness, WalletError> {
        verify_durable_intent_approval(
            Some(facts),
            Some(self.operation.as_bytes()),
            Some(&self.blob),
            self.fixture.profile(),
            self.fixture.name(),
            &self.intent,
            decision,
            &self.policy,
            at,
        )
    }
}

#[test]
#[serial(clock)]
#[serial]
fn durable_intent_clocks_and_signed_digest_survive_retry() {
    use sha2::Digest as _;
    for (ttl, window) in [
        (300_000, 300_000),
        (APPROVAL_RULE_TTL_MAX_MS, APPROVAL_EXECUTION_MAX_MS),
    ] {
        let fx = IntentFx::new(ttl);
        let decision = fx.fixture.decision(ttl);
        let r = fx.facts.record();
        let at = fx.at();
        let end = at + window;
        assert!(at > r.created_at_ms);
        for retry in [at, end - 1] {
            let witness = fx.verify(&fx.facts, &decision, retry).unwrap();
            assert_eq!(witness.consent_at_ms(), at, "retry preserves consent");
            assert_eq!(
                witness.execution_expires_at_ms(),
                end,
                "signed TTL caps execution"
            );
            assert_eq!(witness.created_at_ms(), r.created_at_ms);
            assert_eq!(witness.expires_at_ms(), r.expires_at_ms);
            let mut bytes = b"stellar-agent-authz-fact:approval:v1".to_vec();
            for value in [
                fx.fixture.name().as_bytes(),
                Caip2::Mainnet.caip2_str().as_bytes(),
                r.nonce.as_bytes(),
            ] {
                bytes.extend(u32::try_from(value.len()).unwrap().to_be_bytes());
                bytes.extend(value);
            }
            bytes.push(1);
            bytes.extend(r.subject);
            bytes.extend(r.created_at_ms.to_be_bytes());
            bytes.extend(r.expires_at_ms.to_be_bytes());
            bytes.extend(r.consent.as_ref().unwrap().receipt_sha256);
            bytes.extend(fx.policy.digest());
            let independent: [u8; 32] = sha2::Sha256::digest(&bytes).into();
            assert_eq!(
                witness.fact_digest(),
                independent,
                "digest uses signed times"
            );
        }
        for retry in [at - 1, end, end + 1] {
            refusal(
                fx.verify(&fx.facts, &decision, retry),
                "approval.expired",
                "the approval is outside its execution window",
            );
        }
        if ttl == 300_000 {
            for retry in [r.expires_at_ms - 1, r.expires_at_ms, r.expires_at_ms + 1] {
                assert!(
                    fx.verify(&fx.facts, &decision, retry).is_ok(),
                    "timely consent survives waiting expiry"
                );
            }
        }
    }
}

#[test]
#[serial(clock)]
#[serial]
fn durable_intent_allow_preserves_approval_and_producer_contract() {
    use crate::checked::authority::ProtectedAuthority;
    let fx = IntentFx::new(300_000);
    let allow = fx.decision(Decision::Allow, 1_000, fx.at() + 2_000);
    let result = fx.verify(&fx.facts, &allow, fx.at() + 2_000);
    assert!(result.is_ok(), "Allow uses the signed execution lifetime");
    let witness = result.unwrap();
    assert_eq!(witness.execution_expires_at_ms(), fx.at() + 300_000);
    assert!(
        matches!(
            ProtectedAuthority::from_decision(&allow, Some(&witness)).unwrap(),
            ProtectedAuthority::Approval(_)
        ),
        "supplied proof keeps Approval authority"
    );
    for decision in [
        fx.fixture.decision(301_000),
        fx.decision(Decision::Deny(DenyReason::NoMatchingRule), 300_000, fx.at()),
        ProtectedDecision::for_test(
            Decision::Allow,
            None,
            fx.policy.digest(),
            fx.policy.sequence(),
            0,
            "another-profile",
            Caip2::Mainnet.caip2_str(),
            fx.at(),
            300_000,
            AuthorityScope::Classic,
        ),
    ] {
        refusal(
            fx.verify(&fx.facts, &decision, fx.at()),
            "approval.attestation_invalid",
            "the decision does not govern this approval",
        );
    }
    let inbox =
        stellar_agent_core::approval::store::PendingApprovalStore::open(fx.fixture.store_path())
            .unwrap();
    let producer_allow = fx.decision(Decision::Allow, 300_000, fx.at());
    refusal(
        stellar_agent_core::approval::witness::verify_intent_approval(
            &inbox,
            fx.fixture.profile(),
            fx.fixture.name(),
            &fx.facts.record().nonce,
            &fx.blob,
            &fx.intent,
            &producer_allow,
            &fx.policy,
            fx.at(),
        ),
        "approval.attestation_invalid",
        "the decision does not govern this approval",
    );
}

#[test]
#[serial(clock)]
#[serial]
fn durable_subject_dispatch_and_receipt_challenge() {
    let fx = IntentFx::new(300_000);
    let decision = fx.fixture.decision(300_000);
    assert!(
        fx.verify(&fx.facts, &decision, fx.at()).is_ok(),
        "original challenge subject verifies"
    );
    let payload = fx
        .facts
        .record()
        .consent
        .as_ref()
        .unwrap()
        .payload
        .as_ref()
        .unwrap();
    assert_ne!(payload.challenge_subject, Some(fx.facts.record().subject));
    assert_independent_challenge(&fx);
    let wrong_challenge = changed(&fx.facts, |r| {
        r.consent
            .as_mut()
            .unwrap()
            .payload
            .as_mut()
            .unwrap()
            .challenge_subject = Some(r.subject)
    });
    assert_eq!(
        fx.verify(&wrong_challenge, &decision, fx.at())
            .unwrap_err()
            .code(),
        "approval.presence_invalid"
    );
    let expected = ApprovalExpectation {
        kind: ApprovedKind::Payment,
        subject: fx.facts.record().subject,
    };
    assert_eq!(
        verify_durable_approval(
            Some(&fx.facts),
            Some(fx.operation.as_bytes()),
            Some(&fx.blob),
            fx.fixture.profile(),
            fx.fixture.name(),
            &expected,
            &fx.policy,
            fx.at()
        )
        .unwrap_err()
        .code(),
        "approval.wrong_kind"
    );
    for (subject_kind, kind) in [
        (SubjectKind::EnvelopeText, ApprovedKind::Payment),
        (SubjectKind::IntentDigest, ApprovedKind::X402Payment),
    ] {
        let crossed = changed(&fx.facts, |r| {
            r.subject_kind = subject_kind;
            r.kind = kind;
        });
        assert_eq!(
            fx.verify(&crossed, &decision, fx.at()).unwrap_err().code(),
            "approval.wrong_kind"
        );
    }
    for field in ["version", "assertion"] {
        let mut record = fx.facts.record().clone();
        let consent = record.consent.as_mut().unwrap();
        let payload = consent.payload.as_mut().unwrap();
        let mut json = serde_json::to_value(&payload.receipt).unwrap();
        if field == "version" {
            json["version"] = 1.into();
        } else {
            let byte = json["assertion"]["signature_compact"][63].as_u64().unwrap();
            json["assertion"]["signature_compact"][63] = (byte ^ 1).into();
        }
        payload.receipt = serde_json::from_value(json).unwrap();
        consent.receipt_sha256 = payload.receipt.digest().unwrap();
        payload.attestation = stellar_agent_core::approval::compute_attestation_v6(
            &stellar_agent_core::approval::protected_fixtures::ATTESTATION_KEY,
            &fx.fixture.binding(),
            &record.nonce,
            &record.subject,
            &payload.process_uid,
            &AttestedLifetime::new(
                "PaymentSimulated",
                record.created_at_ms,
                record.expires_at_ms,
            ),
            &AttestedApprover::MainnetPasskey {
                credential_id_b64url: payload.receipt.credential_id_b64url(),
            },
            &payload.receipt,
        );
        let blob = payload.attestation;
        let forged = ApprovalFacts::new(fx.facts.profile().to_owned(), fx.facts.chain(), record);
        assert_eq!(
            verify_durable_intent_approval(
                Some(&forged),
                Some(fx.operation.as_bytes()),
                Some(&blob),
                fx.fixture.profile(),
                fx.fixture.name(),
                &fx.intent,
                &decision,
                &fx.policy,
                fx.at()
            )
            .unwrap_err()
            .code(),
            "approval.presence_invalid",
            "receipt {field}"
        );
    }
}

fn assert_independent_challenge(fx: &IntentFx) {
    let receipt = &fx
        .facts
        .record()
        .consent
        .as_ref()
        .unwrap()
        .payload
        .as_ref()
        .unwrap()
        .receipt;
    let json = serde_json::to_value(receipt).unwrap();
    let client_bytes: Vec<u8> =
        serde_json::from_value(json["assertion"]["client_data_json"].clone()).unwrap();
    let client: serde_json::Value = serde_json::from_slice(&client_bytes).unwrap();
    assert_eq!(
        client["challenge"],
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(independent_challenge(&fx.facts, &fx.policy)),
        "independent challenge preimage"
    );
}

// Independent fixture preimages for receipts without a certificate pin.
fn independent_challenge(facts: &ApprovalFacts, policy: &VerifiedPolicy) -> [u8; 32] {
    use sha2::Digest as _;
    use stellar_agent_core::approval::presence::PRESENCE_RP_ID;
    let record = facts.record();
    let payload = record.consent.as_ref().unwrap().payload.as_ref().unwrap();
    let receipt = &payload.receipt;
    let json = serde_json::to_value(receipt).unwrap();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let intent = record.subject_kind == SubjectKind::IntentDigest;
    let mut preimage = if intent {
        b"stellar-agent-wallet/intent-challenge/v1".to_vec()
    } else {
        b"stellar-agent-mainnet-presence:v1".to_vec()
    };
    preimage.extend(b64.decode(json["random_b64url"].as_str().unwrap()).unwrap());
    let lp = |bytes: &mut Vec<u8>, value: &[u8]| {
        bytes.extend(u32::try_from(value.len()).unwrap().to_be_bytes());
        bytes.extend(value);
    };
    for value in [
        receipt.request_id(),
        record.nonce.as_str(),
        facts.profile(),
        facts.chain().caip2_str(),
        "PaymentSimulated",
    ] {
        lp(&mut preimage, value.as_bytes());
    }
    preimage.extend(if intent {
        payload.challenge_subject.unwrap()
    } else {
        record.subject
    });
    lp(&mut preimage, payload.process_uid.as_bytes());
    preimage.extend(record.created_at_ms.to_be_bytes());
    preimage.extend(record.expires_at_ms.to_be_bytes());
    preimage.extend(policy.sequence().to_be_bytes());
    preimage.extend(policy.digest());
    preimage.extend(policy.owner());
    if intent {
        preimage.push(1);
        preimage.extend(record.subject);
    }
    lp(&mut preimage, PRESENCE_RP_ID.as_bytes());
    lp(&mut preimage, receipt.expected_origin().as_bytes());
    if intent {
        preimage.push(0);
    }
    preimage.extend(receipt.issued_at_unix_ms().to_be_bytes());
    preimage.extend(receipt.expires_at_unix_ms().to_be_bytes());
    sha2::Sha256::digest(preimage).into()
}

fn scope_proof(
    original: &ApprovalFacts,
    policy: &VerifiedPolicy,
    name: &str,
    chain: Caip2,
) -> (ApprovalFacts, [u8; 32]) {
    use stellar_agent_core::approval::{
        presence::PRESENCE_RP_ID, protected_fixtures::ATTESTATION_KEY,
    };
    use stellar_agent_test_support::webauthn::{FLAG_UP, FLAG_UV, fixture_authenticator};
    // The producer refuses foreign scope. Sign both proofs independently so
    // removing the scope check admits them instead of reaching another refusal.
    let facts = ApprovalFacts::new(name.to_owned(), chain, original.record().clone());
    let challenge = independent_challenge(&facts, policy);
    let mut record = facts.record().clone();
    let consent = record.consent.as_mut().unwrap();
    let payload = consent.payload.as_mut().unwrap();
    let assertion = fixture_authenticator().assert(
        challenge,
        payload.receipt.expected_origin(),
        PRESENCE_RP_ID,
        FLAG_UP | FLAG_UV,
        1,
    );
    let mut json = serde_json::to_value(&payload.receipt).unwrap();
    json["assertion"] = serde_json::json!({
        "credential_id": assertion.credential_id, "authenticator_data": assertion.authenticator_data,
        "client_data_json": assertion.client_data_json, "signature_compact": assertion.signature_compact,
    });
    payload.receipt = serde_json::from_value(json).unwrap();
    consent.receipt_sha256 = payload.receipt.digest().unwrap();
    let blob = stellar_agent_core::approval::compute_attestation_v5(
        &ATTESTATION_KEY,
        &AttestationBinding::new(name, chain.caip2_str()),
        &record.nonce,
        &record.subject,
        &payload.process_uid,
        &AttestedLifetime::new(
            "PaymentSimulated",
            record.created_at_ms,
            record.expires_at_ms,
        ),
        &AttestedApprover::MainnetPasskey {
            credential_id_b64url: payload.receipt.credential_id_b64url(),
        },
        &payload.receipt,
    );
    payload.attestation = blob;
    (ApprovalFacts::new(name.to_owned(), chain, record), blob)
}

/// A revocation after the waiting expiry of an unconsented intent record
/// writes `Revoked`. The receipt verified before that expiry then commits no
/// consent, the durable verifier and the mint check refuse the record as
/// revoked, and a lookup does not keep its operation waiting.
#[test]
#[serial(clock)]
#[serial]
fn a_revocation_after_the_waiting_expiry_stops_a_late_consent() {
    use super::super::operations::{BusinessId, LookupOutcome, OperationRecorder, OperationState};
    let (fx, mut parts) = IntentFx::unconsented(300_000);
    let profile = fx.fixture.profile();
    let record = fx.facts.record().clone();
    assert!(record.consent.is_none());
    assert!(parts.payload.receipt.verified_at_unix_ms() < record.expires_at_ms);
    let at = record.expires_at_ms + 1;
    fx.clock.set(at);
    let [unrevoked_witness, revoked_witness] = parts.spare;
    // A refused commit of an unrevoked record keeps the store's own refusal.
    let mut tampered = parts.payload.clone();
    tampered.process_uid.push('9');
    let other = crate::operation_entry::witnessed_completion(
        &parts.store,
        profile,
        unrevoked_witness,
        tampered,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        crate::operation_entry::commit_consent(&parts.store, profile, &other)
            .unwrap_err()
            .code(),
        "internal.unexpected_state"
    );
    let view = ApprovalRecorder::new(&parts.store, profile, &mut parts.rows, "revoke")
        .revoke(parts.id)
        .unwrap();
    assert_eq!(view.record.state, ApprovalState::Revoked);
    assert_eq!(view.record.revoked_at_ms, Some(at));
    assert_eq!(view.record.closed_at_ms, Some(at));
    let before = std::fs::read(parts.store.path()).unwrap();
    let consent = ApprovalRecorder::new(&parts.store, profile, &mut parts.rows, "consent")
        .record_consent(parts.id, &parts.witness, &parts.payload);
    assert!(
        matches!(&consent, Err(WindowStoreError::UnexpectedState { detail })
            if detail == "the approval record is revoked"),
        "direct consent preserves the revocation refusal: {consent:?}"
    );
    // The consent commit of every surface refuses `approval.revoked`.
    let completion = crate::operation_entry::witnessed_completion(
        &parts.store,
        profile,
        revoked_witness,
        parts.payload.clone(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        crate::operation_entry::commit_consent(&parts.store, profile, &completion)
            .unwrap_err()
            .code(),
        "approval.revoked"
    );
    assert_eq!(std::fs::read(parts.store.path()).unwrap(), before);
    let facts = ApprovalStatus::new(&parts.store, profile)
        .facts_by_nonce(&record.nonce)
        .unwrap()
        .unwrap();
    assert!(facts.record().consent.is_none());
    assert_eq!(facts.record().disposition, ApprovalDisposition::Revoked);
    refusal(
        fx.verify(&facts, &fx.fixture.decision(300_000), at),
        "approval.revoked",
        &stellar_agent_core::ApprovalFailure::revoked().to_string(),
    );
    let wire = parts.store.read_for_inspection(profile).unwrap().unwrap();
    let checked = check_record(
        &wire,
        profile,
        &record.nonce,
        Some(view.record.operation_id),
        at,
    );
    assert!(
        matches!(
            checked,
            Err(WindowStoreError::AuthorizationRefused {
                precondition: CheckedPrecondition::ApprovalRevoked
            })
        ),
        "{checked:?}"
    );
    let found = OperationRecorder::new(&parts.store, profile, &mut parts.rows, "lookup")
        .lookup(&BusinessId::parse("durable-intent").unwrap())
        .unwrap();
    assert!(
        matches!(&found, Some(LookupOutcome::Replay(view)) if view.state == OperationState::Expired),
        "{found:?}"
    );
}

/// A record that holds consent and is revoked inside its window refuses a
/// repeated commit of the same receipt with `approval.revoked` and keeps its
/// file unchanged.
#[test]
#[serial(clock)]
#[serial]
fn a_revoked_record_refuses_a_repeat_of_its_consent() {
    let (fx, mut parts) = IntentFx::unconsented(300_000);
    let profile = fx.fixture.profile();
    let [first, repeat] = parts.spare;
    let completion = |witness| {
        crate::operation_entry::witnessed_completion(
            &parts.store,
            profile,
            witness,
            parts.payload.clone(),
        )
        .unwrap()
        .unwrap()
    };
    let first = completion(first);
    let repeat = completion(repeat);
    let committed = crate::operation_entry::commit_consent(&parts.store, profile, &first).unwrap();
    assert!(committed.record.consent.is_some());
    let view = ApprovalRecorder::new(&parts.store, profile, &mut parts.rows, "revoke")
        .revoke(parts.id)
        .unwrap();
    assert_eq!(view.record.state, ApprovalState::Revoked);
    assert!(!view.expired, "inside the window");
    assert_eq!(view.record.consent, committed.record.consent);
    let before = std::fs::read(parts.store.path()).unwrap();
    let refused = crate::operation_entry::commit_consent(&parts.store, profile, &repeat);
    assert_eq!(
        refused.as_ref().map(|_| ()).map_err(|error| error.code()),
        Err("approval.revoked"),
        "{refused:?}"
    );
    let direct = ApprovalRecorder::new(&parts.store, profile, &mut parts.rows, "consent")
        .record_consent(parts.id, &parts.witness, &parts.payload);
    assert!(direct.is_err(), "{direct:?}");
    assert_eq!(std::fs::read(parts.store.path()).unwrap(), before);
}

/// A re-sign at a higher sequence with an unchanged body invalidates an
/// intent consent under the earlier and under the reloaded current policy.
/// Under the current policy the intent, bound to the earlier digest, no
/// longer matches the policy the decision names.
#[test]
#[serial(clock)]
#[serial]
fn durable_intent_consent_refuses_after_a_resign() {
    let fx = IntentFx::new(300_000);
    let decision = fx.fixture.decision(300_000);
    assert!(fx.verify(&fx.facts, &decision, fx.at()).is_ok());
    let store = PersistedWindowStore::for_profile(fx.fixture.name());
    let status = ApprovalStatus::new(&store, fx.fixture.profile());
    let mut inbox =
        stellar_agent_core::approval::PendingApprovalStore::open(fx.fixture.store_path())
            .unwrap()
            .snapshot(fx.at());
    status.inbox_states(&mut inbox).unwrap();
    let consent = fx.facts.record().consent.as_ref().unwrap();
    assert!(consent.execution_expires_at_ms > inbox[0].expires_at_unix_ms);
    assert_eq!(
        inbox[0].execution_expires_at_ms,
        Some(consent.execution_expires_at_ms)
    );
    let body = std::fs::read_to_string(fx.fixture.policy_path()).unwrap();
    fx.fixture.write_signed(
        &body
            .split("[signature]")
            .next()
            .unwrap()
            .replace("sequence = 1", "sequence = 2"),
    );
    status.inbox_states(&mut inbox).unwrap();
    assert_eq!(
        inbox[0].invalidated_reason,
        Some(stellar_agent_core::approval::inspection::InspectionReason::PolicyResigned)
    );
    assert_eq!(inbox[0].execution_expires_at_ms, None);
    assert_eq!(
        fx.verify(&fx.facts, &decision, fx.at()).unwrap_err().code(),
        "approval.presence_policy_unavailable"
    );
    let current = fx.fixture.current_policy();
    assert_eq!(current.sequence(), fx.policy.sequence() + 1);
    let decision = fx.fixture.decision(300_000);
    refusal(
        verify_durable_intent_approval(
            Some(&fx.facts),
            Some(fx.operation.as_bytes()),
            Some(&fx.blob),
            fx.fixture.profile(),
            fx.fixture.name(),
            &fx.intent,
            &decision,
            &current,
            fx.at(),
        ),
        "approval.attestation_invalid",
        "the decision does not govern this approval",
    );
}
