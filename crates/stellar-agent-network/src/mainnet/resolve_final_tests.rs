//! Final agreement through checked profiles and genuine consent producers.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use super::{checks::*, *};
use crate::keyring::{EnrolledRole, enrolled_signer};
use crate::mainnet::MainnetPrecondition as P;
use crate::{MainnetEndpointFlags, NetworkContext, Testnet};
use base64::Engine as _;
use stellar_agent_core::{
    approval::{
        mainnet_fixtures::{ENABLEMENT_NONCE, MainnetConsentFixture},
        subject::approval_subject_classic,
        witness::{ApprovalExpectation, ApprovalFacts, ApprovalWitness, verify_approval},
    },
    mainnet::enablement::verify_enablement,
    profile::{
        caip2::Caip2,
        name::{ProfileNameSource, ResolvedProfileName},
    },
};
use stellar_agent_test_support::webauthn::fixture_authenticator;

include!("resolve_canonical_fold_tests.rs");

pub(crate) fn checked(f: &MainnetConsentFixture) -> CheckedWriteContext<Testnet> {
    NetworkContext::testnet_write(
        f.profile(),
        &ResolvedProfileName::from_flag(f.name()),
        &f.home().join("profiles"),
        MainnetEndpointFlags::default(),
    )
    .unwrap()
}

pub(super) fn enabled(
    f: &MainnetConsentFixture,
    policy: &VerifiedPolicy,
    nonce: &str,
) -> EnablementRecord {
    verify_enablement(
        policy,
        f.name(),
        ProfileNameSource::Flag,
        f.profile(),
        &f.home().join("profiles"),
        &|_| Ok(nonce.into()),
    )
    .unwrap()
}

fn refused<T>(result: Result<T, MainnetAuthorizationError>, expected: P) {
    match result {
        Err(MainnetAuthorizationError::Refused(actual)) => assert_eq!(actual, expected),
        Err(other) => panic!("expected {expected:?}, got {other:?}"),
        Ok(_) => panic!("expected {expected:?}, succeeded"),
    }
}

fn protect(name: &str, p: &mut stellar_agent_core::profile::schema::Profile) {
    let audit_path = p.audit_log_path.clone();
    *p = stellar_agent_core::profile::schema::Profile::builder_testnet_named(
        name,
        &format!("stellar-agent-signer-{name}"),
        &stellar_strkey::ed25519::PublicKey([62; 32]).to_string(),
        "nonce",
        "default",
    )
    .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
    .rpc_url("https://rpc.example.invalid")
    .build();
    p.audit_log_path = audit_path;
    stellar_agent_core::approval::mainnet_fixtures::set_fixture_oracle(p);
}

fn fixture(name: &str) -> MainnetConsentFixture {
    MainnetConsentFixture::with_profile(name, |p| protect(name, p))
}

fn signer(f: &MainnetConsentFixture, role: EnrolledRole) -> EnrolledSigner {
    use stellar_agent_core::profile::{
        schema::signer_identity_entry_ref, signer_identity::SignerIdentityRecord,
    };
    let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
    let entry = signer_identity_entry_ref(&f.profile().mcp_signer_default);
    let record = SignerIdentityRecord::signed_for_test([62; 32], f.name(), f.profile(), &owner);
    crate::keyring::write_keyring_string(&entry, &record.render().unwrap()).unwrap();
    enrolled_signer(
        f.name(),
        &f.home().join("profiles"),
        f.profile(),
        role,
        &[62; 32],
        &owner.verifying_key().to_bytes(),
    )
    .unwrap()
}

pub(crate) fn audit(f: &MainnetConsentFixture) -> AuditReadiness {
    let key = &f.profile().audit_log_hash_chain_key_id;
    crate::keyring::load_or_mint_secret_32(key).unwrap();
    crate::mainnet::audit_readiness::audit_readiness(f.profile(), f.name()).unwrap()
}

#[test]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
fn resolver_final_agreement_refuses_mixed_enablement_and_future_audit() {
    let f = fixture("final-audit");
    let context = checked(&f);
    let policy = f.current_policy();
    let agent = signer(&f, EnrolledRole::Agent);
    let fee = signer(&f, EnrolledRole::FeePayer);
    let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
    let clock = crate::clock::set_now_ms_for_test(now);
    let store = PersistedWindowStore::at_path(f.home().join("final-window"));
    let decision = stellar_agent_core::mainnet::decision::MainnetDecision::for_test(
        stellar_agent_core::policy::Decision::Allow,
        None,
        policy.digest(),
        policy.sequence(),
        0,
        f.name(),
        "stellar:testnet",
        now,
        600_000,
        stellar_agent_core::mainnet::decision::AuthorityScope::Classic,
    );
    let authority = MainnetAuthority::from_decision(&decision, None).unwrap();
    for (offset, expected) in [
        (0, None),
        (-119_999, None),
        (-120_000, None),
        (-120_001, Some(P::AuditStale)),
        (1, Some(P::AuditStale)),
        (3_600_000, Some(P::AuditStale)),
    ] {
        clock.set(now.checked_add_signed(offset).unwrap());
        let readiness = audit(&f);
        clock.set(now);
        let result = final_checks(
            &context,
            &policy,
            &authority,
            [0; 32],
            ApprovedKind::Payment,
            600_000,
            &readiness,
            &agent,
            now,
            &store,
            None,
        );
        if let Some(expected) = expected {
            refused(result, expected);
        } else {
            result.unwrap();
        }
        let result = check_audit(&context, &readiness, now);
        if let Some(expected) = expected {
            refused(result, expected);
        } else {
            result.unwrap();
        }
    }
    let readiness = audit(&f);
    refused(
        final_checks(
            &context,
            &policy,
            &authority,
            [0; 32],
            ApprovedKind::Payment,
            600_000,
            &readiness,
            &fee,
            now,
            &store,
            None,
        ),
        P::SignerRoleMismatch,
    );
    let other = fixture("foreign-audit");
    let other_agent = signer(&other, EnrolledRole::Agent);
    let other_fee = signer(&other, EnrolledRole::FeePayer);
    for offset in [-120_001, 3_600_000] {
        clock.set(now.checked_add_signed(offset).unwrap());
        let wrong = audit(&other);
        refused(
            final_checks(
                &context,
                &policy,
                &authority,
                [0; 32],
                ApprovedKind::Payment,
                600_000,
                &wrong,
                &other_fee,
                now,
                &store,
                None,
            ),
            P::AuditProfileMismatch,
        );
    }
    for (signer, expected) in [
        (&other_fee, P::SignerRoleMismatch),
        (&other_agent, P::SignerCoordinateMismatch),
    ] {
        refused(
            final_checks(
                &context,
                &policy,
                &authority,
                [0; 32],
                ApprovedKind::Payment,
                600_000,
                &readiness,
                signer,
                now,
                &store,
                None,
            ),
            expected,
        );
    }
}

#[test]
#[serial_test::serial]
fn resolver_enablement_agreement_binds_every_signed_field() {
    use sha2::Digest as _;
    let f = fixture("agreement");
    f.write_signed(&f.policy_body(2, &[&fixture_authenticator()]));
    let context = checked(&f);
    let policy = f.current_policy();
    let enablement = enabled(&f, &policy, ENABLEMENT_NONCE);
    let body = policy.mainnet().unwrap();
    enablement_agreement(&context, body, &enablement).unwrap();
    for case in [
        "nonce",
        "oracle",
        "cap",
        "ttl-none",
        "ttl-value",
        "threshold-none",
        "threshold-value",
        "host",
        "host-and-cap",
    ] {
        let changed = MainnetConsentFixture::with_profile("agreement", |p| {
            protect("agreement", p);
            if case.starts_with("host") {
                p.rpc_url = "https://different.example.invalid/path".into();
                p.providers.as_mut().unwrap().primary = Some(
                    stellar_agent_core::profile::schema::PrimaryProviderRecord::new(
                        "different",
                        "different.example.invalid",
                    ),
                );
            }
            if case == "oracle" {
                p.oracle_provider_url =
                    Some(url::Url::parse("https://other-oracle.example.invalid").unwrap());
                p.providers.as_mut().unwrap().oracle =
                    Some(stellar_agent_core::profile::schema::ProviderRecord::new(
                        "other",
                        "other-oracle.example.invalid",
                        true,
                    ));
            }
        });
        let mut raw = changed.policy_body(2, &[&fixture_authenticator()]);
        let nonce = if case == "nonce" {
            "different-nonce"
        } else {
            ENABLEMENT_NONCE
        };
        raw = match case {
            "nonce" => raw.replace(
                &stellar_agent_core::hex::encode(&sha2::Sha256::digest(
                    ENABLEMENT_NONCE.as_bytes(),
                )),
                &stellar_agent_core::hex::encode(&sha2::Sha256::digest(nonce.as_bytes())),
            ),
            "oracle" => raw.replace("oracle.example.invalid", "other-oracle.example.invalid"),
            "cap" => raw.replace("stroops = 500", "stroops = 501"),
            "ttl-none" => raw.replace("authorization_ttl_seconds = 60\n", ""),
            "ttl-value" => raw.replace(
                "authorization_ttl_seconds = 60",
                "authorization_ttl_seconds = 61",
            ),
            "threshold-none" => raw.replace(
                "[mainnet.cross_check_thresholds]\nnative = \"10000000000\"\n",
                "",
            ),
            "threshold-value" => raw.replace("10000000000", "10000000001"),
            "host" => raw.replace("rpc.example.invalid", "different.example.invalid"),
            "host-and-cap" => raw
                .replace("rpc.example.invalid", "different.example.invalid")
                .replace("stroops = 500", "stroops = 501"),
            _ => unreachable!(),
        };
        changed.write_signed(&raw);
        crate::keyring::write_keyring_string(
            &stellar_agent_core::profile::schema::mainnet_enablement_entry_ref(
                &changed.profile().policy_window_state_key_id,
            ),
            nonce,
        )
        .unwrap();
        let changed_policy = changed.current_policy();
        let changed_enablement = enabled(&changed, &changed_policy, nonce);
        let expected = if case.starts_with("host") {
            P::EnablementHostMismatch
        } else {
            P::EnablementMismatch
        };
        refused(
            enablement_agreement(&context, body, &changed_enablement),
            expected,
        );
        refused(
            enablement_agreement(&context, changed_policy.mainnet().unwrap(), &enablement),
            expected,
        );
        if case.starts_with("host") {
            refused(
                enablement_agreement(
                    &context,
                    changed_policy.mainnet().unwrap(),
                    &changed_enablement,
                ),
                P::EnablementHostMismatch,
            );
        }
    }
}

pub(super) struct Rows;
impl crate::policy_state::OperationAudit for Rows {
    fn append(&mut self, _: stellar_agent_core::audit_log::AuditEntry) -> Result<(), String> {
        Ok(())
    }
}

pub(super) fn consent(
    f: &MainnetConsentFixture,
) -> (
    ApprovalWitness,
    stellar_agent_core::approval::PendingApproval,
) {
    let entry = f.payment(600_000);
    let stellar_agent_core::approval::ApprovalKind::PaymentSimulated {
        envelope_xdr_b64, ..
    } = &entry.kind
    else {
        unreachable!()
    };
    let (inbox, blob) = f.consent(&entry);
    let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(blob.unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let proof = verify_approval(
        &inbox,
        f.profile(),
        f.name(),
        &entry.approval_nonce,
        &blob,
        &ApprovalExpectation {
            kind: ApprovedKind::Payment,
            subject: approval_subject_classic(envelope_xdr_b64),
        },
        &f.current_policy(),
        stellar_agent_core::timefmt::now_unix_ms().unwrap(),
    )
    .unwrap();
    (proof, inbox.get(&entry.approval_nonce).unwrap().clone())
}

pub(super) fn retain(
    f: &MainnetConsentFixture,
    store: &PersistedWindowStore,
    proof: &ApprovalWitness,
    entry: &stellar_agent_core::approval::PendingApproval,
    intent: Option<&stellar_agent_core::approval::ClassicIntent>,
) -> OperationLink {
    retain_with_consent(f, store, proof, entry, intent, true)
}

pub(super) fn retain_with_consent(
    f: &MainnetConsentFixture,
    store: &PersistedWindowStore,
    proof: &ApprovalWitness,
    entry: &stellar_agent_core::approval::PendingApproval,
    intent: Option<&stellar_agent_core::approval::ClassicIntent>,
    consent: bool,
) -> OperationLink {
    use crate::policy_state::*;
    let ttl = proof.expires_at_ms() - proof.created_at_ms();
    let intent_digest = intent.map_or([1; 32], |intent| *intent.digest().as_bytes());
    let OpenOutcome::New(handle) = OperationRecorder::new(store, f.profile(), &mut Rows, "open")
        .open(&OpenRequest {
            business_id: Some(BusinessId::parse(proof.nonce()).unwrap()),
            tool: match proof.kind() {
                ApprovedKind::Payment | ApprovedKind::X402Payment => OperationTool::CliPay,
                ApprovedKind::Claim => OperationTool::CliClaim,
                ApprovedKind::Trustline => OperationTool::CliTrustline,
                _ => unreachable!(),
            },
            kind: match proof.kind() {
                ApprovedKind::Payment | ApprovedKind::X402Payment => OperationKind::Pay,
                ApprovedKind::Claim => OperationKind::Claim,
                ApprovedKind::Trustline => OperationKind::Trustline,
                _ => unreachable!(),
            },
            intent: if let Some(intent) = intent {
                IntentSlot::Canonical {
                    intent_digest,
                    intent: serde_json::to_value(intent).unwrap(),
                }
            } else {
                IntentSlot::Envelope {
                    intent_digest,
                    unsigned_envelope_sha256: proof.subject(),
                    max_time: 0,
                }
            },
            envelope_xdr: None,
            prepared_decision: None,
            rule_ttl_ms: Some(ttl),
        })
        .unwrap()
    else {
        unreachable!()
    };
    let mut rows = Rows;
    let mut recorder = ApprovalRecorder::new(store, f.profile(), &mut rows, "approval");
    let view = recorder
        .open_pending(
            handle.id(),
            &PendingApprovalFacts {
                nonce: proof.nonce().into(),
                kind: proof.kind(),
                subject_kind: proof.subject_kind(),
                subject: proof.subject(),
                intent_digest,
                created_at_ms: proof.created_at_ms(),
                waiting_expires_at_ms: proof.expires_at_ms(),
                rule_ttl_ms: ttl,
            },
            stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
        )
        .unwrap();
    let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(entry.attestation_blob_b64.as_ref().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    if consent {
        recorder
            .record_consent(
                view.record.id,
                proof,
                &ConsentPayload::new(
                    blob,
                    entry.mainnet_presence.clone().unwrap(),
                    entry.process_uid.clone(),
                    ConsentRow::Written,
                ),
            )
            .unwrap();
    }
    OperationLink {
        operation_id: handle.id(),
        attempt_index: 1,
    }
}

fn assert_record_case(
    facts: &ApprovalFacts,
    proof: &ApprovalWitness,
    operation: crate::policy_state::OperationId,
    now: u64,
    case: &str,
) {
    use stellar_agent_core::approval::witness::ApprovalDisposition;
    let mut record = facts.record().clone();
    let mut time = now;
    let expected = match case {
        "missing" => {
            return refused(
                check_approval_facts(None, proof, Some(operation), now),
                P::ApprovalNotFound,
            );
        }
        "operation" => {
            return refused(
                check_approval_facts(Some(facts), proof, None, now),
                P::ApprovalNonceReused,
            );
        }
        "foreign-operation" => {
            return refused(
                check_approval_facts(
                    Some(facts),
                    proof,
                    Some(crate::policy_state::OperationId::from_bytes([99; 16])),
                    now,
                ),
                P::ApprovalNonceReused,
            );
        }
        "record-end" => {
            time = record.expires_at_ms;
            record.consent.as_mut().unwrap().execution_expires_at_ms = time + 1;
            P::ApprovalExpired
        }
        "execution-end" => {
            time = now + 1;
            record.consent.as_mut().unwrap().execution_expires_at_ms = time;
            P::ApprovalExpired
        }
        "revoked" => {
            record.disposition = ApprovalDisposition::Revoked;
            record.consent = None;
            P::ApprovalRevoked
        }
        "consumed" => {
            record.disposition = ApprovalDisposition::Consumed;
            record.operation_id = [99; 16];
            record.consent = None;
            P::ApprovalNonceReused
        }
        "no-consent" => {
            record.consent = None;
            P::ApprovalConsentMissing
        }
        "no-consent-end" => {
            record.consent = None;
            time = record.expires_at_ms;
            P::ApprovalExpired
        }
        "no-consent-after" => {
            record.consent = None;
            time = record.expires_at_ms + 1;
            P::ApprovalExpired
        }
        "released" => {
            record.consent.as_mut().unwrap().payload = None;
            P::ApprovalExpired
        }
        "early" => {
            time = record.consent.as_ref().unwrap().consent_at_ms - 1;
            P::ApprovalExpired
        }
        "end" => {
            time = record.expires_at_ms;
            P::ApprovalExpired
        }
        "nonce" => {
            record.nonce = "another-nonce".into();
            P::ApprovalNonce
        }
        "kind" => {
            record.kind = ApprovedKind::Claim;
            P::ApprovalKindMismatch
        }
        "subject" => {
            record.subject[0] ^= 1;
            P::ApprovalSubjectMismatch
        }
        "created" => {
            record.created_at_ms -= 1;
            P::ApprovalExpiry
        }
        "expiry" => {
            record.expires_at_ms += 1;
            P::ApprovalExpiry
        }
        "policy" => {
            let payload = record.consent.as_mut().unwrap().payload.as_mut().unwrap();
            let mut value = serde_json::to_value(&payload.receipt).unwrap();
            value["policy_digest_hex"] = serde_json::json!("ab".repeat(32));
            payload.receipt = serde_json::from_value(value).unwrap();
            P::ApprovalPolicyMismatch
        }
        "receipt" => {
            record.consent.as_mut().unwrap().receipt_sha256[0] ^= 1;
            P::ApprovalReceiptMismatch
        }
        "intent-expiry" => {
            record.subject_kind = stellar_agent_core::approval::subject::SubjectKind::IntentDigest;
            record.consent.as_mut().unwrap().execution_expires_at_ms = now;
            P::ApprovalExpired
        }
        _ => unreachable!(),
    };
    let changed = ApprovalFacts::new(facts.profile().into(), facts.chain(), record);
    refused(
        check_approval_facts(Some(&changed), proof, Some(operation), time),
        expected,
    );
}
fn record_case(case: &str) {
    let f = fixture("record-case");
    let (proof, entry) = consent(&f);
    let key = &f.profile().policy_window_state_key_id;
    crate::keyring::rotate_keyring_secret_32(&key.service, &key.account).unwrap();
    let store = PersistedWindowStore::at_path(f.home().join("record-window"));
    let link = retain(&f, &store, &proof, &entry, None);
    let facts = crate::policy_state::ApprovalStatus::new(&store, f.profile())
        .facts_by_nonce(proof.nonce())
        .unwrap()
        .unwrap();
    assert_record_case(
        &facts,
        &proof,
        link.operation_id,
        stellar_agent_core::timefmt::now_unix_ms().unwrap(),
        case,
    );
}

macro_rules! record_cases {
    ($($name:ident => $case:literal),+ $(,)?) => {$(
        #[test]
        #[serial_test::serial]
        fn $name() { record_case($case); }
    )+};
}
record_cases! {
    resolver_record_rejects_foreign_operation => "foreign-operation",
    resolver_record_requires_retained_facts => "missing",
    resolver_record_requires_admitted_operation => "operation",
    resolver_record_keeps_signed_end => "record-end",
    resolver_record_keeps_earlier_execution_end => "execution-end",
    resolver_record_refuses_revocation => "revoked",
    resolver_record_refuses_foreign_consumed_operation => "consumed",
    resolver_record_requires_live_consent => "no-consent",
    resolver_record_expires_without_consent => "no-consent-end",
    resolver_record_expires_after_waiting_end => "no-consent-after",
    resolver_record_refuses_released_payload => "released",
    resolver_record_refuses_future_consent => "early",
    resolver_record_refuses_expired_consent => "end",
    resolver_record_binds_nonce => "nonce",
    resolver_record_binds_kind => "kind",
    resolver_record_binds_subject => "subject",
    resolver_record_binds_created_time => "created",
    resolver_record_binds_signed_expiry => "expiry",
    resolver_record_binds_policy => "policy",
    resolver_record_binds_receipt => "receipt",
    resolver_record_keeps_execution_end => "intent-expiry",
}

#[test]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
fn resolver_authority_binds_current_scope_receipt_and_operation() {
    use crate::policy_state::ApprovalStatus;
    use stellar_agent_core::approval::witness::ApprovalDisposition;
    let f = fixture("final-proof");
    let context = checked(&f);
    let policy = f.current_policy();
    let (proof, entry) = consent(&f);
    let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
    let _clock = crate::clock::set_now_ms_for_test(now);
    let agent = signer(&f, EnrolledRole::Agent);
    let readiness = audit(&f);
    let key = &f.profile().policy_window_state_key_id;
    crate::keyring::rotate_keyring_secret_32(&key.service, &key.account).unwrap();
    let store = PersistedWindowStore::at_path(f.home().join("retained-window"));
    let link = retain(&f, &store, &proof, &entry, None);
    let authority = MainnetAuthority::from_decision(&f.decision(600_000), Some(&proof)).unwrap();
    let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
    final_checks(
        &context,
        &policy,
        &authority,
        proof.subject(),
        proof.kind(),
        600_000,
        &readiness,
        &agent,
        now,
        &store,
        Some(link),
    )
    .unwrap();
    refused(
        final_checks(
            &context,
            &policy,
            &authority,
            [0; 32],
            ApprovedKind::Claim,
            0,
            &readiness,
            &agent,
            now,
            &store,
            None,
        ),
        P::ApprovalNonceReused,
    );
    for (subject, kind, ttl, expected) in [
        ([0; 32], proof.kind(), 600_000, P::ApprovalSubjectMismatch),
        (
            proof.subject(),
            ApprovedKind::Claim,
            600_000,
            P::ApprovalKindMismatch,
        ),
        (
            proof.subject(),
            proof.kind(),
            599_999,
            P::ApprovalTtlExceedsRule,
        ),
    ] {
        refused(
            final_checks(
                &context,
                &policy,
                &authority,
                subject,
                kind,
                ttl,
                &readiness,
                &agent,
                now,
                &store,
                Some(link),
            ),
            expected,
        );
    }
    let facts = ApprovalStatus::new(&store, f.profile())
        .facts_by_nonce(proof.nonce())
        .unwrap()
        .unwrap();
    for (case, expected) in [
        ("profile", Some(P::ProfileMismatch)),
        ("chain", Some(P::ChainMismatch)),
        ("digest", Some(P::PolicyDigest)),
        ("sequence", Some(P::PolicySequence)),
        ("before-start", Some(P::NotYetValid)),
        ("at-start", None),
        ("after-start", None),
        ("before-end", None),
        ("at-end", Some(P::Expired)),
        ("after-end", Some(P::Expired)),
    ] {
        let (evaluated, ttl) = match case {
            "before-start" => (now + 1, 60_000),
            "after-start" => (now - 1, 60_000),
            "before-end" => (now, 1),
            "at-end" => (now - 1, 1),
            "after-end" => (now - 2, 1),
            _ => (now, 60_000),
        };
        let decision = stellar_agent_core::mainnet::decision::MainnetDecision::for_test(
            stellar_agent_core::policy::Decision::Allow,
            None,
            if case == "digest" {
                [99; 32]
            } else {
                policy.digest()
            },
            policy.sequence() + i64::from(case == "sequence"),
            0,
            if case == "profile" {
                "foreign"
            } else {
                f.name()
            },
            if case == "chain" {
                "stellar:mainnet"
            } else {
                "stellar:testnet"
            },
            evaluated,
            ttl,
            stellar_agent_core::mainnet::decision::AuthorityScope::Classic,
        );
        for witness in [None, Some(&proof)] {
            let authority = MainnetAuthority::from_decision(&decision, witness).unwrap();
            let result = final_checks(
                &context,
                &policy,
                &authority,
                proof.subject(),
                proof.kind(),
                600_000,
                &readiness,
                &agent,
                now,
                &store,
                Some(link),
            );
            if let Some(expected) = expected {
                refused(result, expected);
            } else {
                result.unwrap();
            }
        }
    }
    let valid = |facts: &ApprovalFacts, time| {
        check_approval_facts(Some(facts), &proof, Some(link.operation_id), time)
    };
    valid(&facts, now).unwrap();
    valid(
        &facts,
        facts.record().consent.as_ref().unwrap().consent_at_ms,
    )
    .unwrap();
    for execution_first in [true, false] {
        let mut record = facts.record().clone();
        let end = if execution_first {
            now + 1
        } else {
            record.expires_at_ms
        };
        record.consent.as_mut().unwrap().execution_expires_at_ms =
            if execution_first { end } else { end + 1 };
        let changed = ApprovalFacts::new(facts.profile().into(), facts.chain(), record);
        refused(valid(&changed, end), P::ApprovalExpired);
    }
    refused(
        check_approval_facts(None, &proof, None, now),
        P::ApprovalNotFound,
    );
    for case in [
        "revoked",
        "consumed",
        "no-consent",
        "no-consent-end",
        "no-consent-after",
        "released",
        "early",
        "end",
        "nonce",
        "kind",
        "subject",
        "created",
        "expiry",
        "policy",
        "receipt",
        "intent-expiry",
    ] {
        assert_record_case(&facts, &proof, link.operation_id, now, case);
    }
    let mut record = facts.record().clone();
    record.disposition = ApprovalDisposition::Consumed;
    valid(
        &ApprovalFacts::new(facts.profile().into(), facts.chain(), record),
        now,
    )
    .unwrap();
    for (subject, kind, ttl, time, expected) in [
        (
            [0; 32],
            ApprovedKind::Claim,
            0,
            now,
            P::ApprovalSubjectMismatch,
        ),
        (
            proof.subject(),
            ApprovedKind::Claim,
            0,
            now,
            P::ApprovalKindMismatch,
        ),
        (
            proof.subject(),
            proof.kind(),
            600_000,
            proof.created_at_ms() - 1,
            P::NotYetValid,
        ),
        (
            proof.subject(),
            proof.kind(),
            600_000,
            proof.expires_at_ms(),
            P::ApprovalExpired,
        ),
        (
            proof.subject(),
            proof.kind(),
            599_999,
            now,
            P::ApprovalTtlExceedsRule,
        ),
    ] {
        refused(
            approval_checks(&context, &policy, &proof, subject, kind, ttl, time),
            expected,
        );
    }
    for time in [proof.created_at_ms(), proof.created_at_ms() + 1, now] {
        approval_checks(
            &context,
            &policy,
            &proof,
            proof.subject(),
            proof.kind(),
            600_000,
            time,
        )
        .unwrap();
    }
    let foreign = MainnetConsentFixture::on_chain("final-proof", Caip2::Mainnet);
    let (foreign_proof, _) = consent(&foreign);
    refused(
        approval_scope(&context, &policy, &foreign_proof),
        P::ApprovalChainMismatch,
    );
    refused(
        approval_scope(&context, &foreign.current_policy(), &proof),
        P::ApprovalPolicyMismatch,
    );
    let other = fixture("other-proof");
    let (other_proof, _) = consent(&other);
    refused(
        approval_scope(&context, &policy, &other_proof),
        P::ApprovalProfileMismatch,
    );
}

#[test]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
fn resolver_intent_approval_keeps_execution_expiry() {
    use stellar_agent_core::approval::witness::verify_intent_approval;
    for kind in [
        ApprovedKind::Payment,
        ApprovedKind::Claim,
        ApprovedKind::Trustline,
    ] {
        let f = fixture(match kind {
            ApprovedKind::Payment => "intent-payment-final",
            ApprovedKind::Claim => "intent-claim-final",
            ApprovedKind::Trustline => "intent-trustline-final",
            _ => unreachable!(),
        });
        let context = checked(&f);
        let policy = f.current_policy();
        let (entry, intent) = f.intent_entry(kind, 60_000);
        let (inbox, blob) = f.intent_consent(&entry, &intent);
        let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(blob.unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let proof = verify_intent_approval(
            &inbox,
            f.profile(),
            f.name(),
            &entry.approval_nonce,
            &blob,
            &intent,
            &f.decision(60_000),
            &policy,
            stellar_agent_core::timefmt::now_unix_ms().unwrap(),
        )
        .unwrap();
        assert!(proof.execution_expires_at_ms() > proof.expires_at_ms());
        let clock = crate::clock::set_now_ms_for_test(proof.consent_at_ms());
        let key = &f.profile().policy_window_state_key_id;
        crate::keyring::rotate_keyring_secret_32(&key.service, &key.account).unwrap();
        let store = PersistedWindowStore::at_path(f.home().join("intent-window"));
        let link = retain(
            &f,
            &store,
            &proof,
            inbox.get(&entry.approval_nonce).unwrap(),
            Some(&intent),
        );
        let agent = signer(&f, EnrolledRole::Agent);
        let authority = MainnetAuthority::from_decision(&f.decision(60_000), Some(&proof)).unwrap();
        clock.set(proof.expires_at_ms());
        let readiness = audit(&f);
        for now in [
            proof.expires_at_ms(),
            proof.expires_at_ms() + 1,
            proof.execution_expires_at_ms() - 1,
        ] {
            approval_checks(&context, &policy, &proof, proof.subject(), kind, 0, now).unwrap();
            clock.set(now);
            final_checks(
                &context,
                &policy,
                &authority,
                proof.subject(),
                kind,
                0,
                &readiness,
                &agent,
                now,
                &store,
                Some(link),
            )
            .unwrap();
        }
        clock.set(proof.execution_expires_at_ms());
        refused(
            final_checks(
                &context,
                &policy,
                &authority,
                proof.subject(),
                kind,
                0,
                &readiness,
                &agent,
                proof.execution_expires_at_ms(),
                &store,
                Some(link),
            ),
            P::ApprovalExpired,
        );
        refused(
            approval_checks(
                &context,
                &policy,
                &proof,
                proof.subject(),
                kind,
                600_000,
                proof.execution_expires_at_ms(),
            ),
            P::ApprovalExpired,
        );
    }
}

fn approval_case(case: &str) {
    let f = fixture("witness-scope");
    let context = checked(&f);
    let policy = f.current_policy();
    let (proof, _) = consent(&f);
    let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
    match case {
        "profile" => {
            let other = fixture("other-witness");
            let (other_proof, _) = consent(&other);
            refused(
                approval_scope(&context, &policy, &other_proof),
                P::ApprovalProfileMismatch,
            );
        }
        "chain" => {
            let other = MainnetConsentFixture::on_chain(f.name(), Caip2::Mainnet);
            let (other_proof, _) = consent(&other);
            refused(
                approval_scope(&context, &policy, &other_proof),
                P::ApprovalChainMismatch,
            );
            refused(
                approval_checks(
                    &context,
                    &policy,
                    &other_proof,
                    other_proof.subject(),
                    other_proof.kind(),
                    600_000,
                    other_proof.created_at_ms(),
                ),
                P::ApprovalChainMismatch,
            );
        }
        "policy" => {
            let other = MainnetConsentFixture::on_chain(f.name(), Caip2::Mainnet);
            refused(
                approval_scope(&context, &other.current_policy(), &proof),
                P::ApprovalPolicyMismatch,
            );
        }
        _ => {
            let (subject, kind, ttl, time, expected) = match case {
                "subject" => (
                    [0; 32],
                    proof.kind(),
                    600_000,
                    now,
                    P::ApprovalSubjectMismatch,
                ),
                "kind" => (
                    proof.subject(),
                    ApprovedKind::Claim,
                    600_000,
                    now,
                    P::ApprovalKindMismatch,
                ),
                "start" => (
                    proof.subject(),
                    proof.kind(),
                    600_000,
                    proof.created_at_ms() - 1,
                    P::NotYetValid,
                ),
                "end" => (
                    proof.subject(),
                    proof.kind(),
                    600_000,
                    proof.expires_at_ms(),
                    P::ApprovalExpired,
                ),
                "ttl" => (
                    proof.subject(),
                    proof.kind(),
                    599_999,
                    now,
                    P::ApprovalTtlExceedsRule,
                ),
                _ => unreachable!(),
            };
            refused(
                approval_checks(&context, &policy, &proof, subject, kind, ttl, time),
                expected,
            );
        }
    }
}
macro_rules! approval_cases {
    ($($name:ident => $case:literal),+ $(,)?) => {$(
        #[test]
        #[serial_test::serial]
        fn $name() { approval_case($case); }
    )+};
}
approval_cases! {
    resolver_approval_scope_binds_profile => "profile",
    resolver_approval_scope_binds_chain => "chain",
    resolver_approval_scope_binds_policy => "policy",
    resolver_approval_binds_subject => "subject",
    resolver_approval_binds_kind => "kind",
    resolver_approval_binds_start => "start",
    resolver_approval_binds_signed_end => "end",
    resolver_approval_binds_governing_ttl => "ttl",
}

fn final_case(case: &str) {
    let f = fixture(&format!("final-delegate-{case}"));
    let context = checked(&f);
    let policy = f.current_policy();
    let (proof, entry) = consent(&f);
    let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
    let clock = crate::clock::set_now_ms_for_test(now);
    let key = &f.profile().policy_window_state_key_id;
    crate::keyring::rotate_keyring_secret_32(&key.service, &key.account).unwrap();
    let store = PersistedWindowStore::at_path(f.home().join("final-window"));
    let link = retain(&f, &store, &proof, &entry, None);
    let decision = stellar_agent_core::mainnet::decision::MainnetDecision::for_test(
        stellar_agent_core::policy::Decision::Allow,
        None,
        if case.ends_with("bound") {
            [99; 32]
        } else {
            policy.digest()
        },
        policy.sequence(),
        0,
        f.name(),
        "stellar:testnet",
        now,
        600_000,
        stellar_agent_core::mainnet::decision::AuthorityScope::Classic,
    );
    let authority = MainnetAuthority::from_decision(
        &decision,
        if matches!(case, "policy-bound" | "audit" | "policy-read") {
            None
        } else {
            Some(&proof)
        },
    )
    .unwrap();
    let agent = signer(&f, EnrolledRole::Agent);
    if case == "audit" {
        clock.set(now + 1);
    }
    let readiness = audit(&f);
    clock.set(now);
    if matches!(case, "store-error" | "policy-read") {
        std::fs::write(f.home().join("final-window"), b"invalid retained state").unwrap();
    }
    let expected = match case {
        "approval-bound" | "policy-bound" => Some(P::PolicyDigest),
        "facts" => Some(P::ApprovalNonceReused),
        "witness" => Some(P::ApprovalSubjectMismatch),
        "audit" => Some(P::AuditStale),
        "store-error" => Some(P::StoreUnavailable),
        "policy-read" => None,
        _ => unreachable!(),
    };
    let result = final_checks(
        &context,
        &policy,
        &authority,
        if case == "witness" {
            [0; 32]
        } else {
            proof.subject()
        },
        proof.kind(),
        600_000,
        &readiness,
        &agent,
        now,
        &store,
        if case == "facts" { None } else { Some(link) },
    );
    if let Some(expected) = expected {
        refused(result, expected);
    } else {
        result.unwrap();
    }
}
macro_rules! final_cases {
    ($($name:ident => $case:literal),+ $(,)?) => {$(
        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn $name() { final_case($case); }
    )+};
}
final_cases! {
    resolver_final_checks_preserve_store_error => "store-error",
    resolver_policy_authority_needs_no_approval_record => "policy-read",
    resolver_final_checks_approval_bound => "approval-bound",
    resolver_final_checks_policy_bound => "policy-bound",
    resolver_final_checks_retained_facts => "facts",
    resolver_final_checks_witness => "witness",
    resolver_final_checks_audit => "audit",
}

#[test]
#[serial_test::serial]
fn resolver_approval_kinds_follow_protected_testnet() {
    for (name, kind) in [
        ("proof-payment", ApprovedKind::Payment),
        ("proof-create", ApprovedKind::Payment),
        ("proof-claim", ApprovedKind::Claim),
        ("proof-trustline", ApprovedKind::Trustline),
        ("proof-x402", ApprovedKind::X402Payment),
    ] {
        let f = fixture(name);
        let context = checked(&f);
        let policy = f.current_policy();
        let entry = if name == "proof-create" {
            let source = stellar_strkey::ed25519::PublicKey([1; 32]).to_string();
            let destination = stellar_agent_core::approval::mainnet_fixtures::ALLOWED_DESTINATION;
            let mut builder =
                crate::ClassicOpBuilder::new(source.as_str(), 7, context.network_passphrase(), 100);
            builder
                .create_account(
                    destination,
                    stellar_agent_core::StellarAmount::from_stroops(10),
                )
                .unwrap();
            let envelope = builder.build().unwrap();
            stellar_agent_core::approval::PendingApproval::new_payment_pending(
                envelope.clone(),
                envelope.as_bytes(),
                destination.into(),
                10,
                "XLM".into(),
                None,
                100,
                7,
                stellar_agent_core::approval::process_uid_for_attestation().unwrap(),
                600_000,
            )
            .unwrap()
        } else {
            f.entry(kind, 600_000)
        };
        let subject =
            stellar_agent_core::approval::presence::mainnet_consent_subject(&entry, &f.binding())
                .unwrap();
        let (inbox, blob) = f.consent(&entry);
        let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(blob.unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let proof = verify_approval(
            &inbox,
            f.profile(),
            f.name(),
            &entry.approval_nonce,
            &blob,
            &ApprovalExpectation { kind, subject },
            &policy,
            now,
        )
        .unwrap();
        approval_checks(&context, &policy, &proof, subject, kind, 600_000, now).unwrap();
    }
}

pub(crate) const CONSUMER_SIGNER_SEED: [u8; 32] = [0x2a; 32];
pub(super) const CONSUMER_HOME_DOMAIN: &str = "anchor.example.com";
pub(super) const CONSUMER_EPHEMERAL: [u8; 32] = [0xe1; 32];

pub(super) fn consumer_protect(name: &str, p: &mut stellar_agent_core::profile::schema::Profile) {
    let audit_path = p.audit_log_path.clone();
    let account =
        stellar_agent_test_support::signed_envelope::account_id_for_seed(CONSUMER_SIGNER_SEED);
    *p = stellar_agent_core::profile::schema::Profile::builder_testnet_named(
        name,
        &format!("stellar-agent-signer-{name}"),
        &account,
        "nonce",
        "default",
    )
    .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
    .rpc_url("https://rpc.example.invalid")
    .build();
    p.audit_log_path = audit_path;
    stellar_agent_core::approval::mainnet_fixtures::set_fixture_oracle(p);
}

pub(super) fn consumer_signer(f: &MainnetConsentFixture, role: EnrolledRole) -> EnrolledSigner {
    use stellar_agent_core::profile::{
        schema::signer_identity_entry_ref, signer_identity::SignerIdentityRecord,
    };
    let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
    let public_key =
        stellar_agent_test_support::signed_envelope::public_key_for_seed(CONSUMER_SIGNER_SEED);
    let entry = signer_identity_entry_ref(&f.profile().mcp_signer_default);
    let record = SignerIdentityRecord::signed_for_test(public_key, f.name(), f.profile(), &owner);
    crate::keyring::write_keyring_string(&entry, &record.render().unwrap()).unwrap();
    enrolled_signer(
        f.name(),
        &f.home().join("profiles"),
        f.profile(),
        role,
        &public_key,
        &owner.verifying_key().to_bytes(),
    )
    .unwrap()
}

fn changed_fee_enablement(f: &MainnetConsentFixture, raw: &str) -> EnablementRecord {
    use stellar_agent_core::policy::v1::{
        PolicyStateStore,
        verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
    };
    let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
    let changed_raw = raw.replace(
        "classic_max_fee_per_op_stroops = 500",
        "classic_max_fee_per_op_stroops = 501",
    );
    assert_ne!(changed_raw, raw, "policy body sets a classic fee cap");
    let path = f.home().join("changed-fee-policy.toml");
    std::fs::write(
        &path,
        stellar_agent_core::approval::mainnet_fixtures::signed_policy_text(&changed_raw, &owner),
    )
    .unwrap();
    let mut alt_profile = f.profile().clone();
    alt_profile
        .policy_window_state_key_id
        .account
        .push_str("-changed-fee");
    let changed_policy = load_verified_policy(
        &PolicyLoad {
            path: &path,
            profile: &alt_profile,
            profile_name: f.name(),
            owner_pubkey: &owner.verifying_key().to_bytes(),
            owner_source: OwnerKeySource::Keyring,
            window_path: &f.home().join("changed-fee.window"),
        },
        PolicyStateStore::new(),
        PinMode::Advance,
    )
    .unwrap();
    enabled(f, &changed_policy, ENABLEMENT_NONCE)
}

pub(super) async fn testnet_server(
    source: &stellar_agent_test_support::signed_envelope::SignedTestEnvelope,
) -> wiremock::MockServer {
    use stellar_agent_test_support::{EchoIdResponder, signed_envelope::get_network_result};
    use wiremock::{
        Mock, MockServer,
        matchers::{body_partial_json, method},
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_partial_json(
            serde_json::json!({"method": "getNetwork"}),
        ))
        .respond_with(EchoIdResponder::new(get_network_result(
            Caip2::Testnet.network_passphrase(),
        )))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_partial_json(
            serde_json::json!({"method": "getLedgerEntries"}),
        ))
        .respond_with(EchoIdResponder::new(source.ledger_entries_result()))
        .mount(&server)
        .await;
    server
}

async fn run_classic_shared_checks(
    req: TxSignRequest<'_, Testnet>,
) -> Result<(), MainnetAuthorizationError> {
    resolve_tx_sign(req).await.map(|_| ())
}

/// Genuine signed-policy resolution, witness production and atomic canonical
/// mint on protected Testnet, including every classic consumer.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn classic_resolution_mints_for_checked_chain() {
    classic_checked_chains(false).await;
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn classic_credit_and_muxed_resolution_mints_for_checked_chain() {
    let testnet = classic_checked_cases(ClassicCaseMatrix::Assets, Caip2::Testnet, |f| {
        Ok(checked(f))
    })
    .await;
    assert_eq!(
        testnet, 16,
        "pay credit G/M, native M and credit claim, both consumers and routes"
    );
    let mainnet = classic_checked_cases(ClassicCaseMatrix::Assets, Caip2::Mainnet, |f| {
        NetworkContext::mainnet_write(
            f.profile(),
            &ResolvedProfileName::from_flag(f.name()),
            &f.home().join("profiles"),
            MainnetEndpointFlags::default(),
        )
    })
    .await;
    assert_eq!(
        mainnet,
        if stellar_agent_core::build_info::MAINNET_WRITE {
            16
        } else {
            0
        }
    );
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn canonical_begin_mints_one_attempt_atomically_on_both_chains() {
    classic_checked_chains(true).await;
}

/// The header, witness anchor and lineage of a genuinely minted classic
/// authorization bind the rebuilt bytes, on protected Testnet in both builds
/// and on Mainnet with `mainnet-write`.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn classic_mint_header_anchor_and_lineage_bind_rebuilt_bytes() {
    assert!(header_anchor_cases(Caip2::Testnet, |f| Ok(checked(f))).await);
    let mainnet = header_anchor_cases(Caip2::Mainnet, |f| {
        NetworkContext::mainnet_write(
            f.profile(),
            &ResolvedProfileName::from_flag(f.name()),
            &f.home().join("profiles"),
            MainnetEndpointFlags::default(),
        )
    })
    .await;
    assert_eq!(mainnet, stellar_agent_core::build_info::MAINNET_WRITE);
}

/// Runs every header, anchor, lineage and inspection case on `chain`, and
/// returns whether the chain's context could be built.
async fn header_anchor_cases<C: CheckedChain + Send + Sync>(
    chain: Caip2,
    context_for: impl Fn(
        &MainnetConsentFixture,
    ) -> Result<CheckedWriteContext<C>, stellar_agent_core::error::WalletError>,
) -> bool {
    use crate::operation_entry::{begin_canonical_attempt, intent_envelope, next_attempt_link};
    let tag = if chain == Caip2::Testnet { "t" } else { "m" };
    let case = match ClassicCase::new(
        &format!("header-{tag}"),
        chain,
        MainnetConsumer::CliPay,
        &context_for,
    )
    .await
    {
        Ok(case) => case,
        Err(error) => {
            assert_eq!(chain, Caip2::Mainnet);
            assert_eq!(error.code(), "network.mainnet_write_forbidden");
            return false;
        }
    };
    let passphrase = case.context.network_passphrase().to_owned();
    let sequence = case.account.sequence_number;
    let max_time = case.rebuilt.max_time_s;
    let bytes = |intent: &stellar_agent_core::approval::ClassicIntent, sequence, fee| {
        intent_envelope(intent, &passphrase, sequence, fee, max_time).unwrap()
    };
    let stored = || std::fs::read(case.store.path()).ok();
    let before = stored();
    // Independent changes to one bound input each refuse before any mint.
    let other_fee = bytes(&case.intent, sequence, 101);
    let other_fee_witness = case.witness(&other_fee).await;
    let foreign_intent = stellar_agent_core::approval::ClassicIntent::new(
        stellar_agent_core::approval::IntentBase::new(
            chain.caip2_str().into(),
            case.source.destination().into(),
            case.policy.digest(),
            500,
            stellar_agent_core::approval::MemoFact::None,
        )
        .unwrap(),
        stellar_agent_core::approval::IntentPayload::Pay {
            destination: case.source.source().into(),
            asset: stellar_agent_core::approval::IntentAsset::Native,
            amount_stroops: 10,
        },
    )
    .unwrap();
    let foreign_source = bytes(&foreign_intent, sequence, 100);
    // The witness producer refuses a stale sequence itself, so this case
    // keeps the rebuilt bytes' witness; the resolver checks the source's
    // sequence before the witness.
    let stale = bytes(&case.intent, sequence - 1, 100);
    let fee_payer = consumer_signer(&case.f, EnrolledRole::FeePayer);
    let other_network = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(stellar_agent_test_support::EchoIdResponder::new(
            stellar_agent_test_support::signed_envelope::get_network_result(
                if chain == Caip2::Testnet {
                    Caip2::Mainnet
                } else {
                    Caip2::Testnet
                }
                .network_passphrase(),
            ),
        ))
        .mount(&other_network)
        .await;
    let other_client = crate::StellarRpcClient::new(&other_network.uri()).unwrap();
    // The witness producer itself refuses bytes whose sequence is not the
    // source's successor, so stale bytes never carry a witness of their own.
    assert!(matches!(
        crate::cross_check::obtain_classic_witness_bound(
            case.context.profile(),
            &case.context.network_context(),
            stellar_agent_core::cross_check::CrossCheckValue::Amount {
                asset: &stellar_agent_core::asset_id::CanonicalAsset::Native,
                base_units: 10,
            },
            case.inputs.clone(),
            &stale,
            &stellar_agent_core::cross_check::ThresholdSet::from_profile(case.f.profile()),
            case.tools.policy_tool,
        )
        .await,
        Err(stellar_agent_core::error::WalletError::Network(
            stellar_agent_core::error::NetworkError::WitnessUnavailable { .. }
        ))
    ));
    for (label, expected) in [
        ("hash", P::WitnessSubject),
        ("source", P::SourceAccount),
        ("sequence", P::WitnessSubject),
        ("endpoint", P::EndpointNotMainnet),
        ("signer", P::SignerRoleMismatch),
        ("witness_absent", P::WitnessRequired),
        ("witness_other_bytes", P::WitnessSubject),
    ] {
        let mut request = case.request(None);
        match label {
            "hash" => request.unsigned_envelope_xdr = &other_fee,
            "source" => request.unsigned_envelope_xdr = &foreign_source,
            "sequence" => request.unsigned_envelope_xdr = &stale,
            "endpoint" => request.client = &other_client,
            "signer" => request.signer = &fee_payer,
            "witness_absent" => request.witness = None,
            "witness_other_bytes" => request.witness = other_fee_witness.witness(),
            _ => unreachable!(),
        }
        refused(resolve_tx_sign(request).await, expected);
        assert_eq!(stored(), before, "{label}: no write");
    }
    // Lineage: the ordinary route refuses a canonical record, and the
    // canonical route refuses a request without its operation, both before
    // any write.
    let handle = case.open("header-lineage");
    let opened = stored();
    refused(
        resolve_tx_sign(case.request(Some(next_attempt_link(&handle)))).await,
        P::IntentMismatch,
    );
    assert_eq!(stored(), opened, "ordinary_on_canonical: no write");
    refused(
        resolve_canonical_tx_sign(case.request(None)).await,
        P::IntentMismatch,
    );
    assert_eq!(stored(), opened, "canonical_without_operation: no write");
    // A canonical link naming a later attempt than the record's next one
    // resolves without writing, then refuses at the public begin with the
    // lineage refusal and leaves the store byte for byte unchanged. The link
    // naming the next attempt then begins attempt 1 and its header names it.
    let mut skipped = next_attempt_link(&handle);
    skipped.attempt_index += 1;
    let pending = resolve_canonical_tx_sign(case.request(Some(skipped)))
        .await
        .unwrap();
    assert_eq!(stored(), opened, "skipped index: resolution writes nothing");
    let writer = audit(&case.f).writer().clone();
    let error = begin_canonical_attempt(
        &writer,
        "skipped",
        &handle,
        &case.rebuilt.unsigned_envelope_b64,
        pending,
    )
    .unwrap_err();
    assert_eq!(
        error.code(),
        "network.mainnet_authorization_refused",
        "{error:?}"
    );
    assert_eq!(stored(), opened, "skipped index: no write");
    let pending = resolve_canonical_tx_sign(case.request(Some(next_attempt_link(&handle))))
        .await
        .unwrap();
    let (attempt, auth) = begin_canonical_attempt(
        &writer,
        "next",
        &handle,
        &case.rebuilt.unsigned_envelope_b64,
        pending,
    )
    .unwrap();
    assert_eq!(attempt.attempt_index, 1);
    assert_eq!(auth.header.operation, Some(next_attempt_link(&handle)));
    let crate::policy_state::DomainBinding::Transaction {
        tx_hash: held_tx_hash,
        ..
    } = &auth.payload.binding
    else {
        panic!("transaction")
    };
    let held_tx_hash = *held_tx_hash;
    // Muxed operation source of the same key: the ordinary route compares
    // the key; the canonical matcher requires the exact stored G source.
    let muxed_bytes = |case: &ClassicCase<C>| {
        use stellar_xdr::{ReadXdr as _, WriteXdr as _};
        let mut envelope = stellar_xdr::TransactionEnvelope::from_xdr_base64(
            &case.rebuilt.unsigned_envelope_b64,
            stellar_xdr::Limits::none(),
        )
        .unwrap();
        let stellar_xdr::TransactionEnvelope::Tx(tx) = &mut envelope else {
            panic!("v1 envelope")
        };
        let mut operations = tx.tx.operations.to_vec();
        operations[0].source_account = Some(stellar_xdr::MuxedAccount::MuxedEd25519(
            stellar_xdr::MuxedAccountMed25519 {
                id: 7,
                ed25519: stellar_xdr::Uint256(case.agent.public_key()),
            },
        ));
        tx.tx.operations = operations.try_into().unwrap();
        envelope.to_xdr_base64(stellar_xdr::Limits::none()).unwrap()
    };
    let muxed = muxed_bytes(&case);
    let muxed_witness = case.witness(&muxed).await;
    // Attempt 1 holds this source and sequence, so checked pair admission
    // refuses another mint on it, naming the holder, before any write. The
    // ordinary route mints these bytes in a fresh case below.
    let before_held = stored();
    let mut request = case.request(None);
    request.unsigned_envelope_xdr = &muxed;
    request.witness = muxed_witness.witness();
    let held = resolve_tx_sign(request).await;
    assert!(
        matches!(
            held,
            Err(MainnetAuthorizationError::DuplicateSequence { tx_hash }) if tx_hash == held_tx_hash
        ),
        "{held:?}"
    );
    assert_eq!(stored(), before_held, "held pair: no write");
    let muxed_handle = case.open("header-muxed");
    let before_muxed = stored();
    let mut request = case.request(Some(next_attempt_link(&muxed_handle)));
    request.unsigned_envelope_xdr = &muxed;
    request.witness = muxed_witness.witness();
    refused(
        resolve_canonical_tx_sign(request).await,
        P::IntentDivergence,
    );
    assert_eq!(stored(), before_muxed, "muxed canonical: no write");
    // Inspection is authenticated data and read-only, even when its read
    // prunes lifecycle state in memory a day later.
    let status = crate::policy_state::OperationStatus::new(&case.store, case.f.profile());
    let image = stored();
    case._clock.set(case.now + 86_400_000);
    let (slot, predecessor, execution_end) =
        status.intent_for_resolution(muxed_handle.id()).unwrap();
    assert_eq!(slot, case.slot);
    assert_eq!(predecessor, None);
    assert_eq!(execution_end, None);
    assert_eq!(stored(), image, "inspection writes nothing");
    case._clock.set(case.now);
    let inspect_refused = |store: &PersistedWindowStore,
                           profile: &stellar_agent_core::profile::schema::Profile,
                           expected: &str| {
        let error = crate::policy_state::OperationStatus::new(store, profile)
            .intent_for_resolution(muxed_handle.id())
            .unwrap_err();
        assert!(format!("{error:?}").contains(expected), "{error:?}");
    };
    let absent = PersistedWindowStore::at_path(case.f.home().join("absent-window"));
    inspect_refused(&absent, case.f.profile(), "MissingFileWithGeneration");
    let mut corrupt_bytes = image.clone().unwrap();
    let last = corrupt_bytes.len() - 2;
    corrupt_bytes[last] ^= 1;
    let corrupt_path = case.f.home().join("corrupt-window");
    std::fs::write(&corrupt_path, &corrupt_bytes).unwrap();
    let corrupt = PersistedWindowStore::at_path(corrupt_path);
    inspect_refused(&corrupt, case.f.profile(), "HmacInvalid");
    let mut other_profile = case.f.profile().clone();
    other_profile.policy_owner_key_id =
        stellar_agent_core::profile::schema::KeyringEntryRef::default_owner_key("other-profile");
    inspect_refused(&case.store, &other_profile, "Malformed");
    let other_chain = if chain == Caip2::Testnet {
        Caip2::Mainnet
    } else {
        Caip2::Testnet
    };
    let foreign_profile = |profile: &stellar_agent_core::profile::schema::Profile| {
        let mut foreign = profile.clone();
        foreign.chain_id = other_chain;
        foreign.network_passphrase = other_chain.network_passphrase().to_owned();
        foreign
    };
    inspect_refused(
        &case.store,
        &foreign_profile(case.f.profile()),
        "ChainMismatch",
    );
    assert_eq!(stored(), image, "refused inspections write nothing");
    // Witness anchors: only a witness bound to the transaction hash with a
    // positive ledger anchors, under the checked chain scope and the minted
    // issue time.
    {
        use crate::cross_check::CrossCheckWitness;
        use crate::policy_state::{ChainScope, SubmissionAnchor};
        let witness = case.rebuilt.cross_check.witness().unwrap();
        let subject = witness.subject().unwrap();
        let scope = ChainScope::for_chain(chain);
        let anchor = SubmissionAnchor::from_witness(scope, witness, subject, case.now).unwrap();
        let anchor = serde_json::to_value(anchor).unwrap();
        assert_eq!(anchor["chain_scope"], serde_json::to_value(scope).unwrap());
        assert_eq!(anchor["subject"], serde_json::to_value(subject).unwrap());
        assert_eq!(anchor["ledger"], witness.oracle_ledger());
        assert_eq!(anchor["observed_at_ms"], case.now);
        assert_eq!(anchor["witness_authority"], witness.authority());
        assert_eq!(
            anchor["witness_binding"],
            serde_json::to_value(witness.fact_digest()).unwrap()
        );
        let mut other = subject;
        other[0] ^= 1;
        assert!(SubmissionAnchor::from_witness(scope, witness, other, case.now).is_none());
        let unbound = CrossCheckWitness::for_crate_tests(witness.authority(), 100, [1; 32], vec![]);
        assert!(SubmissionAnchor::from_witness(scope, &unbound, subject, case.now).is_none());
        let zero = CrossCheckWitness::for_crate_tests(witness.authority(), 0, [1; 32], vec![])
            .bound_for_crate_tests(subject);
        assert!(SubmissionAnchor::from_witness(scope, &zero, subject, case.now).is_none());
        let positive = CrossCheckWitness::for_crate_tests(witness.authority(), 1, [1; 32], vec![])
            .bound_for_crate_tests(subject);
        assert!(SubmissionAnchor::from_witness(scope, &positive, subject, case.now).is_some());
    }
    drop(case);
    // The ordinary route mints a same-key muxed operation source and binds
    // the enrolled G source, in a fresh case whose pair no attempt holds.
    let muxed_case = ClassicCase::new(
        &format!("header-muxed-{tag}"),
        chain,
        MainnetConsumer::CliPay,
        &context_for,
    )
    .await
    .unwrap();
    let muxed = muxed_bytes(&muxed_case);
    let muxed_witness = muxed_case.witness(&muxed).await;
    let mut request = muxed_case.request(None);
    request.unsigned_envelope_xdr = &muxed;
    request.witness = muxed_witness.witness();
    let auth = resolve_tx_sign(request).await.unwrap();
    let crate::policy_state::DomainBinding::Transaction { source, .. } = &auth.payload.binding
    else {
        panic!("transaction")
    };
    assert_eq!(
        source,
        muxed_case.source.source(),
        "the enrolled G source binds"
    );
    drop(auth);
    drop(muxed_case);
    // Wrong-chain store: a fresh case's window, stamped first by a consistent
    // profile of the other network under the same keyring entry, refuses
    // resolution and stays byte for byte unchanged.
    let chain_case = ClassicCase::new(
        &format!("header-chain-{tag}"),
        chain,
        MainnetConsumer::CliPay,
        &context_for,
    )
    .await
    .unwrap();
    let foreign = foreign_profile(chain_case.f.profile());
    let foreign_open =
        crate::policy_state::OperationRecorder::new(&chain_case.store, &foreign, &mut Rows, "open")
            .open(&crate::policy_state::OpenRequest {
                business_id: Some(crate::policy_state::BusinessId::parse("foreign").unwrap()),
                tool: chain_case.operation_tool,
                kind: chain_case.kind,
                intent: crate::operation_entry::envelope_slot(
                    &[9; 32],
                    &chain_case.rebuilt.unsigned_envelope_b64,
                    chain_case.rebuilt.max_time_s,
                ),
                envelope_xdr: Some(chain_case.rebuilt.unsigned_envelope_b64.clone()),
                prepared_decision: None,
                rule_ttl_ms: None,
            });
    let foreign_handle = foreign_open.unwrap();
    let crate::policy_state::OpenOutcome::New(foreign_handle) = foreign_handle else {
        panic!("new foreign operation")
    };
    let foreign_before = std::fs::read(chain_case.store.path()).ok();
    assert!(foreign_before.is_some(), "the foreign window exists");
    // The window is stamped with the other network: the foreign profile
    // reads it, the case's own profile refuses it.
    assert!(
        crate::policy_state::OperationStatus::new(&chain_case.store, &foreign)
            .intent_for_resolution(foreign_handle.id())
            .is_ok()
    );
    let error =
        crate::policy_state::OperationStatus::new(&chain_case.store, chain_case.f.profile())
            .intent_for_resolution(foreign_handle.id())
            .unwrap_err();
    assert!(format!("{error:?}").contains("ChainMismatch"), "{error:?}");
    // The resolver's store mapper renders the store's chain refusal as
    // `StoreUnavailable` (the brief leaves that residual, A08).
    refused(
        resolve_tx_sign(chain_case.request(None)).await,
        P::StoreUnavailable,
    );
    assert_eq!(
        std::fs::read(chain_case.store.path()).ok(),
        foreign_before,
        "wrong-chain store: no write"
    );
    true
}

/// A canonical claim's checked rebuild compares the stored intent with the
/// claimable balance its one final witness observed (the claim fix's
/// comparison), on protected Testnet in both builds and on Mainnet with
/// `mainnet-write`. With the oracle and the witness inputs agreeing on another
/// amount while the primary still serves the stored one, the rebuild refuses
/// `simulation.divergence`, so nothing resolves, mints, signs or sends. The
/// complete-evidence control resolves and begins.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn canonical_claim_rebuild_matches_witnessed_balance() {
    assert!(claim_witness_cases(Caip2::Testnet, |f| Ok(checked(f))).await);
    let mainnet = claim_witness_cases(Caip2::Mainnet, |f| {
        NetworkContext::mainnet_write(
            f.profile(),
            &ResolvedProfileName::from_flag(f.name()),
            &f.home().join("profiles"),
            MainnetEndpointFlags::default(),
        )
    })
    .await;
    assert_eq!(mainnet, stellar_agent_core::build_info::MAINNET_WRITE);
}

async fn claim_witness_cases<C: CheckedChain + Send + Sync>(
    chain: Caip2,
    context_for: impl Fn(
        &MainnetConsentFixture,
    ) -> Result<CheckedWriteContext<C>, stellar_agent_core::error::WalletError>,
) -> bool {
    use crate::operation_entry::{begin_canonical_attempt, next_attempt_link};
    let tag = if chain == Caip2::Testnet { "t" } else { "m" };
    let case = match ClassicCase::new_with(
        &format!("claim-ok-{tag}"),
        chain,
        MainnetConsumer::McpClaim,
        &context_for,
        None,
    )
    .await
    {
        Ok(case) => case,
        Err(error) => {
            assert_eq!(chain, Caip2::Mainnet);
            assert_eq!(error.code(), "network.mainnet_write_forbidden");
            return false;
        }
    };
    let witness = case.rebuilt.cross_check.witness().unwrap();
    assert!(
        witness.subject().is_some(),
        "the claim witness binds the bytes"
    );
    let handle = case.open("claim-control");
    let pending = resolve_canonical_tx_sign(case.request(Some(next_attempt_link(&handle))))
        .await
        .unwrap();
    let writer = audit(&case.f).writer().clone();
    let (attempt, _auth) = begin_canonical_attempt(
        &writer,
        "claim",
        &handle,
        &case.rebuilt.unsigned_envelope_b64,
        pending,
    )
    .unwrap();
    assert_eq!(attempt.attempt_index, 1);
    drop(case);
    let result = ClassicCase::new_with(
        &format!("claim-div-{tag}"),
        chain,
        MainnetConsumer::McpClaim,
        &context_for,
        Some(11),
    )
    .await;
    assert!(
        result.is_err(),
        "the witnessed balance differs from the stored intent: the rebuild refuses"
    );
    let error = result.err().unwrap();
    assert_eq!(error.code(), "simulation.divergence", "{error:?}");
    true
}

async fn classic_checked_chains(contend: bool) {
    // Eight consumers; the ordinary pass runs each ordinary and canonical case,
    // the contended pass each canonical case.
    let per_chain = if contend { 8 } else { 16 };
    let testnet = classic_checked_cases(contend, Caip2::Testnet, |f| Ok(checked(f))).await;
    assert_eq!(testnet, per_chain, "every Testnet case ran");
    let mainnet = classic_checked_cases(contend, Caip2::Mainnet, |f| {
        NetworkContext::mainnet_write(
            f.profile(),
            &ResolvedProfileName::from_flag(f.name()),
            &f.home().join("profiles"),
            MainnetEndpointFlags::default(),
        )
    })
    .await;
    // Network's mainnet-write enables core's, so core's build marker names
    // the feature state without a new cfg in this crate.
    let expected = if stellar_agent_core::build_info::MAINNET_WRITE {
        per_chain
    } else {
        0
    };
    assert_eq!(mainnet, expected, "every Mainnet case ran");
}

/// A genuine operator consent retained in the case's window store and
/// pending approval store, for resolving a payment under approval authority.
pub(crate) struct ClassicApproval {
    pub(crate) witness: ApprovalWitness,
    pub(crate) nonce: String,
    pub(crate) operation: crate::policy_state::OperationLink,
}

/// One genuine classic case on `chain` for `consumer`: a protected profile
/// under its own name, a signed policy allowing or requiring approval for the
/// consumer's tool, its enablement and enrolled agent signer, mock primary and
/// oracle endpoints that serve the source account and a claimable balance, and
/// the checked rebuild of the consumer's stored intent with its witness and its
/// authority. The wall clock is fixed while the case lives.
pub(crate) struct ClassicCase<C: CheckedChain> {
    pub(crate) f: MainnetConsentFixture,
    pub(crate) consumer: MainnetConsumer,
    tools: ClassicConsumerTools,
    pub(crate) context: CheckedWriteContext<C>,
    policy: VerifiedPolicy,
    enablement: EnablementRecord,
    agent: EnrolledSigner,
    pub(crate) now: u64,
    _clock: crate::clock::TestClockGuard,
    source: stellar_agent_test_support::signed_envelope::SignedTestEnvelope,
    /// The endpoints serve the case while it lives.
    pub(crate) _primary: wiremock::MockServer,
    pub(crate) _oracle: wiremock::MockServer,
    pub(crate) client: crate::StellarRpcClient,
    account: crate::account::AccountView,
    intent: stellar_agent_core::approval::ClassicIntent,
    slot: crate::policy_state::IntentSlot,
    kind: crate::policy_state::OperationKind,
    operation_tool: crate::policy_state::OperationTool,
    pub(crate) rebuilt: crate::operation_entry::CanonicalRebuild,
    inputs: crate::cross_check::ClassicInputs,
    decision: stellar_agent_core::mainnet::decision::MainnetDecision,
    authority: Option<MainnetAuthority<'static>>,
    pub(crate) approval: Option<ClassicApproval>,
    pub(crate) store: PersistedWindowStore,
    pub(crate) anchor_failure: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

#[derive(Clone, Copy, Default)]
struct ClassicCaseOptions {
    oracle_claim_amount: Option<i64>,
    credit: bool,
    muxed: bool,
    /// The muxed destination's ID; 42 when `None`.
    mux_id: Option<u64>,
    restricted: bool,
    require_approval: bool,
    witness_optional: bool,
    zero_ledger: bool,
    failing_anchor: bool,
}

impl From<Option<i64>> for ClassicCaseOptions {
    fn from(oracle_claim_amount: Option<i64>) -> Self {
        Self {
            oracle_claim_amount,
            ..Self::default()
        }
    }
}

enum ClassicCaseMatrix {
    Standard(bool),
    Assets,
}

impl From<bool> for ClassicCaseMatrix {
    fn from(contend: bool) -> Self {
        Self::Standard(contend)
    }
}

impl<C: CheckedChain> ClassicCase<C> {
    /// Mints matching ordinary or canonical authority, optionally backed by delivered consent.
    pub(crate) async fn signing_authorization(
        &self,
        canonical: bool,
        approved: bool,
    ) -> Authorization<C, Transaction> {
        use crate::operation_entry::{begin_canonical_attempt, next_attempt_link};
        use crate::policy_state::*;
        use stellar_agent_core::approval::{
            PendingApproval, process_uid_for_attestation, subject::SubjectKind,
            witness::verify_intent_approval,
        };

        let envelope = &self.rebuilt.unsigned_envelope_b64;
        let _wall = stellar_agent_core::timefmt::test_clock::install(std::sync::Arc::new(
            stellar_agent_core::timefmt::MockClock::new({
                let now = self.now;
                move || Ok(now)
            }),
        ));
        let decision = self.f.decision(600_000);
        let handle = (canonical || approved).then(|| {
            let OpenOutcome::New(handle) =
                OperationRecorder::new(&self.store, self.f.profile(), &mut Rows, "signing")
                    .open(&OpenRequest {
                        business_id: Some(BusinessId::parse("signing").unwrap()),
                        tool: self.operation_tool,
                        kind: self.kind,
                        intent: if canonical {
                            self.slot.clone()
                        } else {
                            crate::operation_entry::envelope_slot(
                                &approval_subject_classic(envelope),
                                envelope,
                                self.rebuilt.max_time_s,
                            )
                        },
                        envelope_xdr: Some(envelope.clone()),
                        prepared_decision: None,
                        rule_ttl_ms: Some(600_000),
                    })
                    .unwrap()
            else {
                panic!("new signing operation")
            };
            handle
        });
        let proof = approved.then(|| {
            let uid = process_uid_for_attestation().unwrap();
            let mut entry = match self.tools.approved_kind {
                ApprovedKind::Payment => PendingApproval::new_payment_pending(
                    envelope.clone(),
                    envelope.as_bytes(),
                    self.source.destination().into(),
                    10,
                    "XLM".into(),
                    None,
                    100,
                    2,
                    uid,
                    600_000,
                ),
                ApprovedKind::Trustline => PendingApproval::new_trustline_pending(
                    envelope.clone(),
                    envelope.as_bytes(),
                    self.source.source().into(),
                    "USD".into(),
                    self.source.destination().into(),
                    Some(100),
                    100,
                    2,
                    uid,
                    600_000,
                ),
                ApprovedKind::Claim => {
                    let (hex, strkey) =
                        stellar_agent_core::approval::fixtures::balance_ids([7; 32]);
                    PendingApproval::new_claim_pending(
                        envelope.clone(),
                        envelope.as_bytes(),
                        hex,
                        strkey,
                        "XLM".into(),
                        10,
                        self.source.source().into(),
                        100,
                        2,
                        uid,
                        600_000,
                    )
                }
                _ => unreachable!(),
            }
            .unwrap();
            let (inbox, blob) = if canonical {
                entry.subject_kind = SubjectKind::IntentDigest;
                self.f.intent_consent(&entry, &self.intent)
            } else {
                self.f.consent(&entry)
            };
            let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(blob.unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let proof = if canonical {
                verify_intent_approval(
                    &inbox,
                    self.f.profile(),
                    self.f.name(),
                    &entry.approval_nonce,
                    &blob,
                    &self.intent,
                    &decision,
                    &self.policy,
                    self.now,
                )
            } else {
                verify_approval(
                    &inbox,
                    self.f.profile(),
                    self.f.name(),
                    &entry.approval_nonce,
                    &blob,
                    &ApprovalExpectation {
                        kind: self.tools.approved_kind,
                        subject: approval_subject_classic(envelope),
                    },
                    &self.policy,
                    self.now,
                )
            }
            .unwrap();
            let consented = inbox.get(&entry.approval_nonce).unwrap();
            let payload = ConsentPayload::new(
                blob,
                consented.mainnet_presence.clone().unwrap(),
                consented.process_uid.clone(),
                ConsentRow::Written,
            );
            let facts = PendingApprovalFacts {
                nonce: proof.nonce().into(),
                kind: proof.kind(),
                subject_kind: proof.subject_kind(),
                subject: proof.subject(),
                intent_digest: if canonical {
                    *self.intent.digest().as_bytes()
                } else {
                    approval_subject_classic(envelope)
                },
                created_at_ms: proof.created_at_ms(),
                waiting_expires_at_ms: proof.expires_at_ms(),
                rule_ttl_ms: 600_000,
            };
            let handle = handle.as_ref().unwrap();
            let mut rows = Rows;
            let mut recorder =
                ApprovalRecorder::new(&self.store, self.f.profile(), &mut rows, "delivered");
            let id = recorder
                .open_pending(
                    handle.id(),
                    &facts,
                    stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
                )
                .unwrap()
                .record
                .id;
            crate::policy_state::approvals::record_consent_with_row_for_test(
                &mut recorder,
                handle.id(),
                &facts,
                &proof,
                &payload,
                None,
                crate::policy_state::approvals::ConsentDeliveryV1::direct_anchored(id),
            )
            .unwrap();
            proof
        });
        let _enforced = crate::policy_state::approvals::ConsentEvidenceEnforcementGuard::new(
            self.f.name(),
            self.tools.approved_kind,
        );
        let authority = proof
            .as_ref()
            .map(|proof| MainnetAuthority::from_decision(&decision, Some(proof)).unwrap());
        let mut request = self.request(handle.as_ref().map(next_attempt_link));
        if let Some(authority) = &authority {
            request.authority = authority;
        }
        if canonical {
            let pending = resolve_canonical_tx_sign(request).await.unwrap();
            begin_canonical_attempt(
                audit(&self.f).writer(),
                "signing",
                handle.as_ref().unwrap(),
                envelope,
                pending,
            )
            .unwrap()
            .1
        } else {
            resolve_tx_sign(request).await.unwrap()
        }
    }

    /// The checked oracle client of the case, as the surfaces build it: the
    /// enablement's signed oracle host, routed to the case's oracle mock.
    pub(crate) fn checked_oracle(&self) -> crate::StellarRpcClient {
        self.context
            .oracle_client(&self.enablement)
            .unwrap()
            .expect("the case profile names an oracle")
    }

    pub(crate) async fn muxed_payment(
        name: &str,
        credit: bool,
        context_for: impl Fn(
            &MainnetConsentFixture,
        )
            -> Result<CheckedWriteContext<C>, stellar_agent_core::error::WalletError>,
    ) -> Result<Self, stellar_agent_core::error::WalletError> {
        Self::new_with(
            name,
            C::CHAIN,
            MainnetConsumer::CliPay,
            context_for,
            ClassicCaseOptions {
                credit,
                muxed: true,
                ..Default::default()
            },
        )
        .await
    }

    pub(crate) async fn restricted_with_anchor_failure(
        name: &str,
        context_for: impl Fn(
            &MainnetConsentFixture,
        )
            -> Result<CheckedWriteContext<C>, stellar_agent_core::error::WalletError>,
    ) -> Result<Self, stellar_agent_core::error::WalletError> {
        Self::new_with(
            name,
            C::CHAIN,
            MainnetConsumer::McpPay,
            context_for,
            ClassicCaseOptions {
                restricted: true,
                failing_anchor: true,
                ..Default::default()
            },
        )
        .await
    }
    pub(crate) async fn anchor_control(
        name: &str,
        witness_optional: bool,
        zero_ledger: bool,
        context_for: impl Fn(
            &MainnetConsentFixture,
        )
            -> Result<CheckedWriteContext<C>, stellar_agent_core::error::WalletError>,
    ) -> Result<Self, stellar_agent_core::error::WalletError> {
        Self::new_with(
            name,
            C::CHAIN,
            if witness_optional {
                MainnetConsumer::CliCreateAccount
            } else {
                MainnetConsumer::CliPay
            },
            context_for,
            ClassicCaseOptions {
                witness_optional,
                zero_ledger,
                ..Default::default()
            },
        )
        .await
    }
    pub(crate) async fn restricted(
        name: &str,
        context_for: impl Fn(
            &MainnetConsentFixture,
        )
            -> Result<CheckedWriteContext<C>, stellar_agent_core::error::WalletError>,
    ) -> Result<Self, stellar_agent_core::error::WalletError> {
        Self::new_with(
            name,
            C::CHAIN,
            MainnetConsumer::McpPay,
            context_for,
            ClassicCaseOptions {
                restricted: true,
                ..Default::default()
            },
        )
        .await
    }
    /// A restricted MCP payment case: the issued `USD` asset when `credit`,
    /// and the destination's muxed form with ID `mux_id` when it is `Some`.
    pub(crate) async fn restricted_payment(
        name: &str,
        credit: bool,
        mux_id: Option<u64>,
        context_for: impl Fn(
            &MainnetConsentFixture,
        )
            -> Result<CheckedWriteContext<C>, stellar_agent_core::error::WalletError>,
    ) -> Result<Self, stellar_agent_core::error::WalletError> {
        Self::new_with(
            name,
            C::CHAIN,
            MainnetConsumer::McpPay,
            context_for,
            ClassicCaseOptions {
                restricted: true,
                credit,
                muxed: mux_id.is_some(),
                mux_id,
                ..Default::default()
            },
        )
        .await
    }
    /// A restricted MCP payment case whose routed and outer signed policy rules
    /// both require approval, with genuine WebAuthn consent persisted in the
    /// case's approval and window stores.
    pub(crate) async fn restricted_approved_payment(
        name: &str,
        credit: bool,
        mux_id: Option<u64>,
        context_for: impl Fn(
            &MainnetConsentFixture,
        )
            -> Result<CheckedWriteContext<C>, stellar_agent_core::error::WalletError>,
    ) -> Result<Self, stellar_agent_core::error::WalletError> {
        Self::new_with(
            name,
            C::CHAIN,
            MainnetConsumer::McpPay,
            context_for,
            ClassicCaseOptions {
                restricted: true,
                require_approval: true,
                credit,
                muxed: mux_id.is_some(),
                mux_id,
                ..Default::default()
            },
        )
        .await
    }
    /// Builds the case, or returns the context refusal of `context_for`.
    pub(crate) async fn new(
        name: &str,
        chain: Caip2,
        consumer: MainnetConsumer,
        context_for: impl Fn(
            &MainnetConsentFixture,
        )
            -> Result<CheckedWriteContext<C>, stellar_agent_core::error::WalletError>,
    ) -> Result<Self, stellar_agent_core::error::WalletError> {
        Self::new_with(name, chain, consumer, context_for, None).await
    }

    /// [`Self::new`], where `oracle_claim_amount`, when `Some`, is the amount
    /// of the claimable balance the oracle serves and the witness inputs
    /// observe, while the primary keeps the stored intent's amount. Returns
    /// the context refusal or the checked rebuild's refusal.
    /// Options also select an issued asset and a muxed payment destination,
    /// with ID 42 unless the options name another.
    async fn new_with(
        name: &str,
        chain: Caip2,
        consumer: MainnetConsumer,
        context_for: impl Fn(
            &MainnetConsentFixture,
        )
            -> Result<CheckedWriteContext<C>, stellar_agent_core::error::WalletError>,
        options: impl Into<ClassicCaseOptions>,
    ) -> Result<Self, stellar_agent_core::error::WalletError> {
        let ClassicCaseOptions {
            oracle_claim_amount,
            credit,
            muxed,
            mux_id,
            restricted,
            require_approval,
            witness_optional,
            zero_ledger,
            failing_anchor,
        } = options.into();
        use crate::cross_check::*;
        use crate::operation_entry::*;
        use crate::policy_state::*;
        use MainnetConsumer::*;
        use stellar_agent_core::approval::{
            ClassicIntent, IntentAsset, IntentBase, IntentPayload, MemoFact,
        };
        use stellar_agent_core::mainnet::decision::{
            EvaluationScope, MainnetEvaluationRequest, evaluate_mainnet,
        };
        use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;
        use stellar_xdr::{Limits, WriteXdr as _};
        let destination = SignedTestEnvelope::builder(CONSUMER_SIGNER_SEED)
            .unsigned()
            .build();
        let mut anchor_failure = None;
        let f = MainnetConsentFixture::with_profile(name, |p| {
            if failing_anchor {
                let anchors = crate::keyring::KeyringTipAnchorStore::new(
                    &p.audit_log_hash_chain_key_id,
                    &p.audit_log_path,
                );
                let entry = anchors.anchor_entry_ref();
                anchor_failure = Some(
                    stellar_agent_test_support::keyring_mock::install_with_write_failure_switch(
                        &entry.service,
                        &entry.account,
                    )
                    .unwrap(),
                );
            }
            if chain == Caip2::Testnet {
                consumer_protect(name, p);
            } else {
                p.mcp_signer_default.account =
                    stellar_agent_test_support::signed_envelope::account_id_for_seed(
                        CONSUMER_SIGNER_SEED,
                    );
            }
            p.cross_check_threshold_stroops = if witness_optional {
                1_000_000_000_000
            } else {
                0
            };
            if credit {
                p.cross_check_thresholds =
                    stellar_agent_core::cross_check::CrossCheckThresholds::new(
                        std::collections::BTreeMap::from([(
                            stellar_agent_core::asset_id::CanonicalAsset::classic(
                                "USD",
                                destination.destination(),
                            )
                            .unwrap(),
                            1,
                        )]),
                    )
                    .unwrap();
            }
        });
        let context = context_for(&f)?;
        let tools = classic_consumer_tools(consumer).unwrap();
        let mut document = f
            .policy_body(2, &[&fixture_authenticator()])
            .parse::<toml_edit::DocumentMut>()
            .unwrap();
        let mut rules = toml_edit::ArrayOfTables::new();
        let template = match consumer {
            CliClaim | McpClaim => 1,
            CliTrustline | McpTrustline => 2,
            _ => 0,
        };
        let mut rule = document["rules"]
            .as_array_of_tables()
            .unwrap()
            .get(template)
            .unwrap()
            .clone();
        rule["match"]["tool"] = toml_edit::value(tools.policy_tool);
        if require_approval {
            rule["decision"] = toml_edit::value("require_approval");
            rule["ttl_secs"] = toml_edit::value(3600);
        } else {
            rule["decision"] = toml_edit::value("allow");
            rule.remove("ttl_secs");
        }
        if restricted {
            let mut outer = rule.clone();
            outer["match"]["tool"] = toml_edit::value("stellar_toolset_invoke");
            rules.push(outer);
        }
        rules.push(rule);
        document["rules"] = toml_edit::Item::ArrayOfTables(rules);
        if credit {
            document["mainnet"]["cross_check_thresholds"]
                [&format!("USD:{}", destination.destination())] = toml_edit::value("1");
        }
        let mut body = document
            .to_string()
            .replace(
                stellar_agent_core::approval::mainnet_fixtures::ALLOWED_DESTINATION,
                destination.destination(),
            )
            .replace(
                stellar_agent_core::approval::mainnet_fixtures::TRUSTLINE_ISSUER,
                destination.destination(),
            );
        if credit && matches!(consumer, CliPay | McpPay) {
            body = body.replace(
                "\"native\"",
                &format!("\"USD:{}\"", destination.destination()),
            );
        }
        let pay_destination = if muxed {
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: stellar_strkey::ed25519::PublicKey::from_string(destination.destination())
                    .unwrap()
                    .0,
                id: mux_id.unwrap_or(42),
            }
            .to_string()
            .as_str()
            .to_owned()
        } else {
            destination.destination().to_owned()
        };
        f.write_signed(&body);
        let failures = stellar_agent_core::policy::v1::mainnet_minimum::failures(
            &body.parse().unwrap(),
            f.profile(),
            f.name(),
        );
        assert!(failures.is_empty(), "{failures:?}");
        let policy = f.current_policy();
        let enablement = enabled(&f, &policy, ENABLEMENT_NONCE);
        let agent = consumer_signer(&f, EnrolledRole::Agent);
        let now = crate::clock::now_ms().unwrap();
        let clock = crate::clock::set_now_ms_for_test(now);
        let source = SignedTestEnvelope::builder(CONSUMER_SIGNER_SEED)
            .network_passphrase(chain.network_passphrase())
            .amount_stroops(10)
            .sequence(2)
            .unsigned()
            .build();
        let claim = stellar_xdr::ClaimableBalanceEntry {
            balance_id: stellar_xdr::ClaimableBalanceId::ClaimableBalanceIdTypeV0(
                stellar_xdr::Hash([7; 32]),
            ),
            claimants: vec![stellar_xdr::Claimant::ClaimantTypeV0(
                stellar_xdr::ClaimantV0 {
                    destination: stellar_xdr::AccountId(
                        stellar_xdr::PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256(
                            agent.public_key(),
                        )),
                    ),
                    predicate: stellar_xdr::ClaimPredicate::Unconditional,
                },
            )]
            .try_into()
            .unwrap(),
            asset: if credit {
                stellar_xdr::Asset::CreditAlphanum4(stellar_xdr::AlphaNum4 {
                    asset_code: stellar_xdr::AssetCode4(*b"USD\0"),
                    issuer: stellar_xdr::AccountId(stellar_xdr::PublicKey::PublicKeyTypeEd25519(
                        stellar_xdr::Uint256(
                            stellar_strkey::ed25519::PublicKey::from_string(source.destination())
                                .unwrap()
                                .0,
                        ),
                    )),
                })
            } else {
                stellar_xdr::Asset::Native
            },
            amount: 10,
            ext: stellar_xdr::ClaimableBalanceEntryExt::V0,
        };
        let primary = wiremock::MockServer::start().await;
        let oracle = wiremock::MockServer::start().await;
        let observed_claim = stellar_xdr::ClaimableBalanceEntry {
            amount: oracle_claim_amount.unwrap_or(claim.amount),
            ..claim.clone()
        };
        let ledger_with = |entry: &stellar_xdr::ClaimableBalanceEntry| {
            let mut ledger = source.ledger_entries_result();
            ledger["entries"].as_array_mut().unwrap().push(serde_json::json!({
                "key": stellar_xdr::LedgerKey::ClaimableBalance(stellar_xdr::LedgerKeyClaimableBalance { balance_id: entry.balance_id.clone() }).to_xdr_base64(Limits::none()).unwrap(),
                "xdr": stellar_xdr::LedgerEntryData::ClaimableBalance(entry.clone()).to_xdr_base64(Limits::none()).unwrap(),
                "lastModifiedLedgerSeq": 100,
            }));
            ledger
        };
        for (server, ledger) in [
            (&primary, ledger_with(&claim)),
            (&oracle, ledger_with(&observed_claim)),
        ] {
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(move |request: &wiremock::Request| {
                    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                    let result = match body["method"].as_str().unwrap() {
                        "getNetwork" => stellar_agent_test_support::signed_envelope::get_network_result(chain.network_passphrase()),
                        "getHealth" => serde_json::json!({"status":"healthy", "latestLedger":100, "oldestLedger":1, "ledgerRetentionWindow":99}),
                        "getLedgers" => serde_json::json!({"latestLedger":100, "latestLedgerCloseTime":(now/1000).to_string(), "oldestLedger":1, "oldestLedgerCloseTime":1, "cursor":"100", "ledgers":[]}),
                        "getLedgerEntries" => {
                            let mut result = ledger.clone();
                            if zero_ledger {
                                result["latestLedger"] = serde_json::json!(0);
                            }
                            result["entries"].as_array_mut().unwrap().retain(|entry| body["params"]["keys"].as_array().unwrap().contains(&entry["key"]));
                            result
                        },
                        other => panic!("unexpected RPC {other}"),
                    };
                    wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({"jsonrpc":"2.0", "id":body["id"], "result":result}))
                }).mount(server).await;
        }
        let context = context.with_test_transport_routes(&[
            ("rpc.example.invalid", &primary.uri()),
            ("oracle.example.invalid", &oracle.uri()),
        ]);
        let client = context.primary_client().unwrap();
        let account = crate::account::fetch_account(&client, source.source(), &[])
            .await
            .unwrap();
        let observation = AccountObservation::from_view(&account).unwrap();
        let trustline = credit.then(|| {
            TrustlineObservation::from_entry(
                source.source(),
                stellar_agent_core::asset_id::CanonicalAsset::classic("USD", source.destination())
                    .unwrap(),
                None,
            )
            .unwrap()
        });
        let (payload, inputs, kind, operation_tool): (_, ClassicInputs, _, _) = match consumer {
            CliPay | McpPay => (
                IntentPayload::Pay {
                    destination: pay_destination,
                    asset: if credit {
                        IntentAsset::Issued {
                            code: "USD".into(),
                            issuer: source.destination().into(),
                        }
                    } else {
                        IntentAsset::Native
                    },
                    amount_stroops: 10,
                },
                PayWitnessInputs {
                    source: observation,
                    destination: DestinationObservation::from_view(source.destination(), None),
                    memo: if muxed {
                        MemoObservation::NotRead
                    } else {
                        MemoObservation::Read(false)
                    },
                    trustline,
                }
                .into(),
                OperationKind::Pay,
                OperationTool::CliPay,
            ),
            CliCreateAccount | McpCreateAccount => (
                IntentPayload::CreateAccount {
                    destination: source.destination().into(),
                    starting_balance_stroops: 10,
                },
                CreateAccountWitnessInputs {
                    source: observation,
                }
                .into(),
                OperationKind::CreateAccount,
                OperationTool::CliAccountsCreate,
            ),
            CliClaim | McpClaim => (
                crate::mainnet::canonical::claim_payload(
                    &claim.balance_id,
                    source.source(),
                    &claim,
                )
                .unwrap(),
                ClaimWitnessInputs {
                    source: observation,
                    trustline,
                    balance: Some(ClaimableBalanceObservation {
                        balance_id: [7; 32],
                        entry: Some(observed_claim.clone()),
                    }),
                }
                .into(),
                OperationKind::Claim,
                OperationTool::CliClaim,
            ),
            CliTrustline | McpTrustline => (
                IntentPayload::Trustline {
                    issuer: source.destination().into(),
                    code: "USD".into(),
                    limit_stroops: 100,
                },
                TrustlineWitnessInputs {
                    source: observation,
                    issuer: IssuerObservation::from_view(source.destination(), None),
                }
                .into(),
                OperationKind::Trustline,
                OperationTool::CliTrustline,
            ),
            _ => unreachable!(),
        };
        let intent = ClassicIntent::new(
            IntentBase::new(
                chain.caip2_str().into(),
                source.source().into(),
                policy.digest(),
                500,
                MemoFact::None,
            )
            .unwrap(),
            payload,
        )
        .unwrap();
        let slot = IntentSlot::Canonical {
            intent_digest: *intent.digest().as_bytes(),
            intent: serde_json::to_value(&intent).unwrap(),
        };
        let thresholds = if credit {
            stellar_agent_core::cross_check::ThresholdSet::from_profile_and_signed(
                f.profile(),
                policy.mainnet().unwrap().cross_check_thresholds.as_ref(),
            )
        } else {
            stellar_agent_core::cross_check::ThresholdSet::from_profile(f.profile())
        };
        let rebuilt = rebuild_canonical(
            &context,
            &CanonicalRebuildRequest {
                policy: &policy,
                client: &client,
                deadline: crate::operational::readiness_deadline(),
                intent: &slot,
                fee_choice: crate::fees::ClassicFeeChoice::Explicit(100),
                default_fee_per_op_stroops: 100,
                default_fee_source: stellar_agent_core::error::FeeSource::Explicit,
                fee_cap_stroops: 500,
                witness_inputs: inputs.clone(),
                thresholds: &thresholds,
                tool: tools.policy_tool,
                authority_end_ms: now + 90_000,
            },
        )
        .await?;
        let args = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &rebuilt.unsigned_envelope_b64,
            tools.decoder_tool,
        )
        .unwrap();
        let store = PersistedWindowStore::at_path(f.home().join("classic-window"));
        crate::keyring::load_or_mint_secret_32(&f.profile().policy_window_state_key_id).unwrap();
        let (now, approval) = if require_approval {
            let consent_now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let entry = stellar_agent_core::approval::PendingApproval::new_payment_pending_until(
                rebuilt.unsigned_envelope_b64.clone(),
                stellar_agent_core::approval::process_uid_for_attestation().unwrap(),
                consent_now,
                consent_now + 600_000,
                consent_now,
                None,
            )
            .unwrap();
            let (inbox, blob) = f.consent(&entry);
            let blob: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(blob.unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let after_consent = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let witness = verify_approval(
                &inbox,
                f.profile(),
                f.name(),
                &entry.approval_nonce,
                &blob,
                &ApprovalExpectation {
                    kind: ApprovedKind::Payment,
                    subject: approval_subject_classic(&rebuilt.unsigned_envelope_b64),
                },
                &policy,
                after_consent,
            )
            .unwrap();
            let now = now.max(after_consent).max(witness.consent_at_ms());
            clock.set(now);
            let stored_entry = inbox.get(&entry.approval_nonce).unwrap().clone();
            let operation = retain(&f, &store, &witness, &stored_entry, None);
            (
                now,
                Some(ClassicApproval {
                    witness,
                    nonce: entry.approval_nonce,
                    operation,
                }),
            )
        } else {
            (now, None)
        };
        let decision = evaluate_mainnet(
            &policy,
            EvaluationScope::Classic,
            now,
            MainnetEvaluationRequest {
                chain_id: context.chain().caip2_str(),
                tool: &descriptor(&context, tools.policy_tool),
                args: &args,
                profile: context.profile(),
                value: None,
                account_view: None,
                identity_view: None,
                counterparty_cache: None,
                sep10_sessions: None,
                sep45_sessions: None,
            },
        )
        .unwrap();
        let authority =
            (!require_approval).then(|| MainnetAuthority::from_decision(&decision, None).unwrap());
        Ok(Self {
            f,
            anchor_failure,
            consumer,
            tools,
            context,
            policy,
            enablement,
            agent,
            now,
            _clock: clock,
            source,
            _primary: primary,
            _oracle: oracle,
            client,
            account,
            intent,
            slot,
            kind,
            operation_tool,
            rebuilt,
            inputs,
            decision,
            authority,
            approval,
            store,
        })
    }

    /// A genuine oracle witness bound to `envelope`, over the case's witness
    /// inputs and the value of its stored intent.
    pub(crate) async fn witness(&self, envelope: &str) -> crate::cross_check::CrossCheckOutcome {
        use stellar_agent_core::approval::{IntentAsset, IntentPayload};
        use stellar_agent_core::cross_check::CrossCheckValue;
        let native = stellar_agent_core::asset_id::CanonicalAsset::Native;
        let value = match self.intent.payload() {
            IntentPayload::Pay {
                asset: IntentAsset::Native,
                amount_stroops,
                ..
            } => CrossCheckValue::Amount {
                asset: &native,
                base_units: i128::from(*amount_stroops),
            },
            IntentPayload::CreateAccount {
                starting_balance_stroops,
                ..
            } => CrossCheckValue::Amount {
                asset: &native,
                base_units: i128::from(*starting_balance_stroops),
            },
            IntentPayload::Trustline { .. } | IntentPayload::Claim { .. } => {
                CrossCheckValue::Unvalued
            }
            other => panic!("no witness value for {other:?}"),
        };
        crate::cross_check::obtain_classic_witness_bound(
            self.context.profile(),
            &self.context.network_context(),
            value,
            self.inputs.clone(),
            envelope,
            &stellar_agent_core::cross_check::ThresholdSet::from_profile(self.f.profile()),
            self.tools.policy_tool,
        )
        .await
        .unwrap()
    }

    /// Opens the canonical operation record of the case's stored intent and
    /// prepared bytes under `business_id`.
    pub(crate) fn open(&self, business_id: &str) -> crate::policy_state::OperationHandle {
        use crate::policy_state::{BusinessId, OpenOutcome, OpenRequest, OperationRecorder};
        let OpenOutcome::New(handle) =
            OperationRecorder::new(&self.store, self.f.profile(), &mut Rows, "open")
                .open(&OpenRequest {
                    business_id: Some(BusinessId::parse(business_id).unwrap()),
                    tool: self.operation_tool,
                    kind: self.kind,
                    intent: self.slot.clone(),
                    envelope_xdr: Some(self.rebuilt.unsigned_envelope_b64.clone()),
                    prepared_decision: None,
                    rule_ttl_ms: None,
                })
                .unwrap()
        else {
            panic!("new operation")
        };
        handle
    }

    /// The checked authority of the case: policy authority for an allow policy,
    /// or approval authority bound to the genuine operator consent for a
    /// require-approval policy.
    pub(crate) fn checked_authority(&self) -> MainnetAuthority<'_> {
        MainnetAuthority::from_decision(
            &self.decision,
            self.approval.as_ref().map(|approval| &approval.witness),
        )
        .unwrap()
    }

    /// The resolution request of the rebuilt bytes and their witness under
    /// `authority`, for `operation` when it is `Some`.
    pub(crate) fn request_with<'a>(
        &'a self,
        authority: &'a MainnetAuthority<'a>,
        operation: Option<crate::policy_state::OperationLink>,
    ) -> TxSignRequest<'a, C> {
        TxSignRequest {
            context: &self.context,
            consumer: self.consumer,
            unsigned_envelope_xdr: &self.rebuilt.unsigned_envelope_b64,
            client: &self.client,
            probe_deadline: Duration::from_secs(10),
            witness: self.rebuilt.cross_check.witness(),
            signer: &self.agent,
            policy: &self.policy,
            enablement: &self.enablement,
            authority,
            audit: audit(&self.f),
            store: &self.store,
            operation,
            restriction: None,
            sac_payment_context: None,
        }
    }

    /// The resolution request of the rebuilt bytes and their witness under
    /// the case's policy authority, for `operation` when it is `Some`.
    pub(crate) fn request(
        &self,
        operation: Option<crate::policy_state::OperationLink>,
    ) -> TxSignRequest<'_, C> {
        self.request_with(
            self.authority.as_ref().expect("policy authority"),
            operation,
        )
    }
}

async fn classic_checked_cases<C: CheckedChain + Send + Sync>(
    matrix: impl Into<ClassicCaseMatrix>,
    chain: Caip2,
    context_for: impl Fn(
        &MainnetConsentFixture,
    ) -> Result<CheckedWriteContext<C>, stellar_agent_core::error::WalletError>,
) -> usize {
    use crate::operation_entry::*;
    use crate::policy_state::*;
    use MainnetConsumer::*;

    let matrix = matrix.into();
    let contend = matches!(matrix, ClassicCaseMatrix::Standard(true));
    let consumers = [
        CliPay,
        McpPay,
        CliCreateAccount,
        McpCreateAccount,
        CliClaim,
        McpClaim,
        CliTrustline,
        McpTrustline,
    ];
    let cases: Vec<_> = match matrix {
        ClassicCaseMatrix::Standard(_) => consumers
            .into_iter()
            .map(|consumer| (consumer, ClassicCaseOptions::default()))
            .collect(),
        ClassicCaseMatrix::Assets => [CliPay, McpPay]
            .into_iter()
            .flat_map(|consumer| {
                [(true, false), (true, true), (false, true)].map(|(credit, muxed)| {
                    (
                        consumer,
                        ClassicCaseOptions {
                            credit,
                            muxed,
                            ..ClassicCaseOptions::default()
                        },
                    )
                })
            })
            .chain([CliClaim, McpClaim].into_iter().map(|consumer| {
                (
                    consumer,
                    ClassicCaseOptions {
                        credit: true,
                        ..ClassicCaseOptions::default()
                    },
                )
            }))
            .collect(),
    };
    let mut cases_run = 0;
    for (consumer_index, (consumer, options)) in cases.into_iter().enumerate() {
        for canonical in [false, true] {
            if contend && !canonical {
                continue;
            }
            // The audit writer registry is process-global and keyed by profile
            // name, and it refuses a second log path for a cached name. Each
            // case has its own home, so each case needs its own profile name.
            let name = format!(
                "classic-{}-{}-{}{}-{}{}",
                if chain == Caip2::Testnet { "t" } else { "m" },
                consumer_index,
                if canonical { "c" } else { "o" },
                if contend { "x" } else { "s" },
                options.credit,
                options.muxed,
            );
            let case =
                match ClassicCase::new_with(&name, chain, consumer, &context_for, options).await {
                    Ok(case) => case,
                    Err(error) => {
                        assert_eq!(chain, Caip2::Mainnet, "{name}: {error:?}");
                        assert_eq!(error.code(), "network.mainnet_write_forbidden");
                        assert_eq!(cases_run, 0, "Mainnet refuses before its first case");
                        return 0;
                    }
                };
            let ClassicCase {
                f,
                context,
                policy,
                enablement,
                agent,
                source,
                client,
                account,
                intent,
                rebuilt,
                store,
                ..
            } = &case;
            let now = case.now;
            let handle = canonical.then(|| case.open("canonical"));
            let writer = audit(f).writer().clone();
            let request = || case.request(handle.as_ref().map(next_attempt_link));
            let auth = if let Some(handle) = &handle {
                let before = std::fs::read(store.path()).unwrap();
                let pending = resolve_canonical_tx_sign(request()).await.unwrap();
                assert_eq!(
                    std::fs::read(store.path()).unwrap(),
                    before,
                    "resolution does not write"
                );
                if contend {
                    let error = begin_canonical_attempt(
                        &writer,
                        "mismatch",
                        handle,
                        "different bytes",
                        pending,
                    )
                    .unwrap_err();
                    assert_eq!(error.code(), "simulation.divergence");
                    assert_eq!(
                        std::fs::read(store.path()).unwrap(),
                        before,
                        "digest refusal precedes writes"
                    );
                    let first = resolve_canonical_tx_sign(request()).await.unwrap();
                    let second = resolve_canonical_tx_sign(request()).await.unwrap();
                    let barrier = std::sync::Barrier::new(2);
                    let outcomes = std::thread::scope(|scope| {
                        let begin = |pending| {
                            barrier.wait();
                            begin_canonical_attempt(
                                &writer,
                                "contender",
                                handle,
                                &rebuilt.unsigned_envelope_b64,
                                pending,
                            )
                        };
                        let first = scope.spawn(move || begin(first));
                        let second = scope.spawn(move || begin(second));
                        [first.join().unwrap(), second.join().unwrap()]
                    });
                    assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
                    outcomes.into_iter().find_map(Result::ok).unwrap().1
                } else {
                    begin_canonical_attempt(
                        &writer,
                        "attempt",
                        handle,
                        &rebuilt.unsigned_envelope_b64,
                        pending,
                    )
                    .unwrap()
                    .1
                }
            } else {
                resolve_tx_sign(request()).await.unwrap()
            };
            assert_eq!(auth.header.chain, chain);
            assert_eq!(auth.header.profile, context.profile_name());
            assert_eq!(
                auth.header.domain,
                crate::mainnet::AuthorizationDomain::Transaction
            );
            assert_eq!(auth.header.consumer, consumer);
            assert_eq!(auth.header.policy.sequence, policy.sequence());
            assert_eq!(auth.header.policy.digest, policy.digest());
            assert_eq!(auth.header.signer.public_key, agent.public_key());
            assert_eq!(
                auth.header.signer.role,
                crate::mainnet::SignerRole::AgentSigner
            );
            let endpoint = auth.header.endpoint.as_ref().unwrap();
            assert_eq!(endpoint.authority, context.authority());
            assert_eq!(endpoint.client_id, client.id());
            assert_eq!(auth.header.audit.profile(), context.profile_name());
            assert_eq!(auth.header.issued_at_ms, now);
            assert_eq!(
                auth.header.operation,
                handle.as_ref().map(next_attempt_link)
            );
            assert_eq!(auth.header.predecessor, None);
            assert_eq!(
                auth.header.enablement_nonce_digest,
                *enablement.nonce_digest()
            );
            assert_eq!(
                auth.header.intent_digest,
                canonical.then(|| *intent.digest().as_bytes())
            );
            let DomainBinding::Transaction {
                tx_hash,
                source: bound_source,
                sequence,
                unsigned_envelope_sha256,
                max_time,
            } = &auth.payload.binding
            else {
                panic!("transaction")
            };
            assert_eq!(*sequence, account.sequence_number + 1);
            assert_eq!(*max_time, Some(rebuilt.max_time_s));
            assert_eq!(bound_source, source.source());
            let hash_hex = tx_hash
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            assert_eq!(
                hash_hex,
                stellar_agent_test_support::signed_envelope::transaction_hash_hex(
                    &rebuilt.unsigned_envelope_b64,
                    chain.network_passphrase()
                )
            );
            let other_chain = if chain == Caip2::Testnet {
                Caip2::Mainnet
            } else {
                Caip2::Testnet
            };
            assert_ne!(
                hash_hex,
                stellar_agent_test_support::signed_envelope::transaction_hash_hex(
                    &rebuilt.unsigned_envelope_b64,
                    other_chain.network_passphrase()
                )
            );
            assert_eq!(
                *unsigned_envelope_sha256,
                approval_subject_classic(&rebuilt.unsigned_envelope_b64)
            );
            assert_eq!(
                auth.header.witness_subject,
                rebuilt.cross_check.witness().map(|_| *tx_hash)
            );
            assert_eq!(
                auth.header.submission_anchor.is_some(),
                rebuilt.cross_check.witness().is_some()
            );
            if let (Some(anchor), Some(witness)) = (
                &auth.header.submission_anchor,
                rebuilt.cross_check.witness(),
            ) {
                let anchor = serde_json::to_value(anchor).unwrap();
                assert_eq!(
                    anchor["chain_scope"],
                    serde_json::to_value(ChainScope::for_chain(chain)).unwrap()
                );
                assert_eq!(anchor["subject"], serde_json::to_value(tx_hash).unwrap());
                assert_eq!(anchor["ledger"], witness.oracle_ledger());
                assert_eq!(anchor["observed_at_ms"], auth.header.issued_at_ms);
                assert_eq!(anchor["witness_authority"], witness.authority());
                assert_eq!(
                    anchor["witness_binding"],
                    serde_json::to_value(witness.fact_digest()).unwrap()
                );
            }
            let stellar_xdr::TransactionEnvelope::Tx(envelope) =
                <stellar_xdr::TransactionEnvelope as stellar_xdr::ReadXdr>::from_xdr_base64(
                    &rebuilt.unsigned_envelope_b64,
                    stellar_xdr::Limits::none(),
                )
                .unwrap()
            else {
                panic!("{name}: v1 envelope")
            };
            if options.credit {
                // The signed credit threshold of 1 requires a witness, and a
                // credit action reserves only the native fee.
                assert!(rebuilt.cross_check.witness().is_some(), "{name}: witness");
                assert_eq!(auth.header.witness_subject, Some(*tx_hash), "{name}");
                let stored: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(store.path()).unwrap()[32..]).unwrap();
                let authorizations = stored["authorizations"].as_array().unwrap();
                assert_eq!(authorizations.len(), 1, "{name}");
                let reservation = &authorizations[0]["native_reservation"];
                assert_eq!(reservation["debit_stroops"], 0, "{name}: {reservation}");
                assert_eq!(
                    reservation["fee_stroops"],
                    i64::from(envelope.tx.fee),
                    "{name}: {reservation}"
                );
            }
            if options.muxed {
                let stellar_xdr::OperationBody::Payment(payment) = &envelope.tx.operations[0].body
                else {
                    panic!("{name}: payment")
                };
                let stellar_xdr::MuxedAccount::MuxedEd25519(destination) = &payment.destination
                else {
                    panic!("{name}: muxed destination {:?}", payment.destination)
                };
                assert_eq!(destination.id, 42, "{name}");
            }
            assert!(auth.header.expires_at_ms <= now + 90_000);
            cases_run += 1;
        }
    }
    cases_run
}

fn run_message_shared_checks(
    req: &MessageSignRequest<'_, Testnet>,
) -> Result<(), MainnetAuthorizationError> {
    use stellar_agent_core::{
        approval::{
            subject::{approval_subject_x402_authenticated, soroban_intent_digest},
            witness::ApprovedKind,
        },
        mainnet::decision::AuthorityScope,
    };
    let now = crate::clock::now_ms()
        .map_err(|_| MainnetAuthorizationError::Refused(P::ClockUnavailable))?;
    let identity = OperationContext::message(req.context, req.consumer, req.intent.consumer)?;
    let body = policy_body(req.context, req.policy, req.enablement)?;
    identity.network(req.intent.network_id)?;
    let digest = soroban_intent_digest(&req.intent.network_id, req.intent.root_invocation)
        .map_err(|_| MainnetAuthorizationError::Refused(P::IntentShape))?;
    let MainnetAuthority::Approval(approval) = req.authority else {
        unreachable!("consumer message fixture uses approval authority")
    };
    let bound = approval.bound();
    let witness = approval.witness();
    approval_scope(req.context, req.policy, witness)?;
    assert_eq!(witness.kind(), ApprovedKind::X402Payment);
    assert_eq!(
        witness.subject(),
        approval_subject_x402_authenticated(&digest, &req.message.domain.home_domain)
    );
    assert!(witness.created_at_ms() <= now && now < witness.expires_at_ms());
    check_policy_authority(req.context, req.policy, bound, now)?;
    assert!(matches!(
        bound.scope(),
        AuthorityScope::X402Authenticated { home_domain, .. }
            if *home_domain == req.message.domain.home_domain
    ));
    let facts = crate::policy_state::ApprovalStatus::new(req.store, req.context.profile())
        .facts_by_nonce(witness.nonce())
        .map_err(crate::mainnet::refusal::store_error)?;
    check_approval_facts(facts.as_ref(), witness, req.approval_operation, now)?;
    check_audit(req.context, &req.audit, now)?;
    enablement_agreement(req.context, body, req.enablement)
}

async fn run_intent_shared_checks(
    req: SorobanIntentRequest<'_, Testnet>,
) -> Result<(), MainnetAuthorizationError> {
    use stellar_agent_core::{
        approval::{
            store::governing_ttl_ms,
            subject::{
                approval_subject_x402, approval_subject_x402_authenticated, soroban_intent_digest,
            },
        },
        asset_id::CanonicalAsset,
        cross_check::CrossCheckValue,
        policy::{
            PolicyEngine as _,
            v1::{ActionKind, ValueClass, ValueLeg},
        },
    };
    use stellar_xdr::{ScAddress, ScVal, SorobanAuthorizedFunction};
    let now = crate::clock::now_ms()
        .map_err(|_| MainnetAuthorizationError::Refused(P::ClockUnavailable))?;
    let deadline = tokio::time::Instant::now() + req.probe_deadline;
    let body = policy_body(req.context, req.policy, req.enablement)?;
    let identity = OperationContext::intent(req.context, req.intent.consumer, req.authenticated)?;
    let _endpoint = endpoint(req.context, req.client, deadline, req.enablement).await?;
    identity.network(req.intent.network_id)?;
    let root = req.intent.root_invocation;
    assert!(root.sub_invocations.is_empty());
    let SorobanAuthorizedFunction::ContractFn(function) = &root.function else {
        return Err(MainnetAuthorizationError::Refused(P::IntentShape));
    };
    assert_eq!(function.function_name.0.as_slice(), b"transfer");
    let [
        ScVal::Address(from),
        ScVal::Address(to),
        ScVal::I128(amount),
    ] = function.args.as_slice()
    else {
        return Err(MainnetAuthorizationError::Refused(P::IntentShape));
    };
    let payer = identity.payer(from, req.signer.public_key())?;
    let amount = (i128::from(amount.hi) << 64) | i128::from(amount.lo);
    let ScAddress::Contract(_) = function.contract_address else {
        return Err(MainnetAuthorizationError::Refused(P::IntentShape));
    };
    let asset =
        stellar_agent_core::sc_address::scaddress_destination_strkey(&function.contract_address)
            .map_err(|_| MainnetAuthorizationError::Refused(P::IntentShape))?;
    let destination = stellar_agent_core::sc_address::scaddress_destination_strkey(to)
        .map_err(|_| MainnetAuthorizationError::Refused(P::IntentShape))?;
    let canonical = CanonicalAsset::contract(&asset)
        .map_err(|_| MainnetAuthorizationError::Refused(P::IntentShape))?;
    let digest = soroban_intent_digest(&req.intent.network_id, root)
        .map_err(|_| MainnetAuthorizationError::Refused(P::IntentShape))?;
    let view = crate::account::fetch_account(req.client, &payer, &[])
        .await
        .map_err(|_| MainnetAuthorizationError::Refused(P::AccountUnavailable))?;
    let value = ValueClass::single(ValueLeg {
        kind: ActionKind::X402Payment,
        amount: Some(amount),
        asset: Some(asset),
        destination: Some(destination),
    });
    let policy_tool = if req.authenticated.is_some() {
        "stellar_x402_authenticated_payment"
    } else {
        "stellar_x402_create_payment"
    };
    let tool = descriptor(req.context, policy_tool);
    assert_eq!(tool.name, policy_tool);
    assert_eq!(tool.chain_id, "stellar:testnet");
    let engine = req.policy.engine();
    let adapter = crate::policy_view::AccountViewAdapter::new(&view);
    let evaluation = engine
        .evaluate_with_value_full(
            &tool,
            &serde_json::json!({"chain_id": req.context.chain().caip2_str()}),
            req.context.profile(),
            value,
            Some(&adapter),
            None,
            None,
            None,
            None,
            now,
        )
        .map_err(|error| engine_refusal(&error))?;
    assert_eq!(evaluation.rule_ordinal, Some(0));
    check_evaluation(&engine, &evaluation, req.authority, &adapter)?;
    witness(
        req.context,
        body,
        CrossCheckValue::Amount {
            asset: &canonical,
            base_units: amount,
        },
        false,
        digest,
        req.witness,
    )?;
    let subject = req.authenticated.map_or_else(
        || approval_subject_x402(&digest),
        |receipt| approval_subject_x402_authenticated(&digest, receipt.home_domain()),
    );
    final_checks(
        req.context,
        req.policy,
        req.authority,
        subject,
        ApprovedKind::X402Payment,
        governing_ttl_ms(&evaluation),
        &req.audit,
        req.signer,
        now,
        req.store,
        req.operation,
    )?;
    enablement_agreement(req.context, body, req.enablement)
}

pub(super) fn testnet_x402_root(
    signer: [u8; 32],
    destination: &str,
) -> stellar_xdr::SorobanAuthorizedInvocation {
    use stellar_xdr::{
        AccountId, ContractId, Hash, Int128Parts, InvokeContractArgs, PublicKey, ScAddress, ScVal,
        SorobanAuthorizedFunction, SorobanAuthorizedInvocation, Uint256,
    };
    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([3; 32]))),
            function_name: "transfer".try_into().unwrap(),
            args: vec![
                ScVal::Address(ScAddress::Account(AccountId(
                    PublicKey::PublicKeyTypeEd25519(Uint256(signer)),
                ))),
                ScVal::Address(ScAddress::Account(AccountId(
                    PublicKey::PublicKeyTypeEd25519(Uint256(
                        stellar_strkey::ed25519::PublicKey::from_string(destination)
                            .unwrap()
                            .0,
                    )),
                ))),
                ScVal::I128(Int128Parts { hi: 0, lo: 10 }),
            ]
            .try_into()
            .unwrap(),
        }),
        sub_invocations: vec![].try_into().unwrap(),
    }
}

async fn consumer_final_case(consumer: MainnetConsumer, future: bool) {
    use stellar_agent_core::{
        approval::{
            PendingApproval,
            mainnet_fixtures::ALLOWED_DESTINATION,
            process_uid_for_attestation,
            subject::{
                approval_subject_x402, approval_subject_x402_authenticated, soroban_intent_digest,
            },
        },
        envelope_decode::decode_authoritative_args,
        mainnet::decision::{EvaluationScope, MainnetEvaluationRequest, evaluate_mainnet},
        policy::v1::{ActionKind, ValueClass, ValueLeg},
    };
    use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;
    use stellar_xdr::{Limits, Memo, ReadXdr as _, TransactionEnvelope, WriteXdr as _};

    let expected = if future {
        P::AuditStale
    } else {
        P::EnablementMismatch
    };
    let label = format!(
        "consumer-{}-{}",
        match consumer {
            MainnetConsumer::CliPay => "cli-pay",
            MainnetConsumer::McpPay => "mcp-pay",
            MainnetConsumer::X402Create => "x402-create",
            MainnetConsumer::X402Authenticated => "x402-auth",
            _ => unreachable!(),
        },
        if future { "audit" } else { "enablement" }
    );
    let f = MainnetConsentFixture::with_profile(&label, |p| consumer_protect(&label, p));
    let start_now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
    let source = SignedTestEnvelope::builder(CONSUMER_SIGNER_SEED)
        .network_passphrase(Caip2::Testnet.network_passphrase())
        .time_bounds(0, start_now / 1000 + 100)
        .amount_stroops(10)
        .sequence(2)
        .unsigned()
        .build();
    let token = stellar_strkey::Contract([3; 32]).to_string().to_string();
    let raw = if let Some(tools) = classic_consumer_tools(consumer) {
        f.policy_body(2, &[&fixture_authenticator()])
            .replace(ALLOWED_DESTINATION, source.destination())
            .replace("stellar_pay", tools.policy_tool)
    } else {
        let policy_tool = if consumer == MainnetConsumer::X402Authenticated {
            "stellar_x402_authenticated_payment"
        } else {
            "stellar_x402_create_payment"
        };
        f.policy_body(2, &[&fixture_authenticator()])
            .replace("\"native\"", &format!("\"{token}\""))
            .replace(
                "native = \"10000000000\"",
                &format!("\"{token}\" = \"10000000000\""),
            )
            .replace(ALLOWED_DESTINATION, source.destination())
            .replace("stellar_pay", policy_tool)
    };
    f.write_signed(&raw);
    let policy = f.current_policy();
    let matching_enablement = enabled(&f, &policy, ENABLEMENT_NONCE);
    let changed_enablement = changed_fee_enablement(&f, &raw);
    let server = testnet_server(&source).await;
    let context = checked(&f).with_test_transport_routes(&[("rpc.example.invalid", &server.uri())]);
    let client = context.primary_client().unwrap();
    let agent = consumer_signer(&f, EnrolledRole::Agent);
    let key = &f.profile().policy_window_state_key_id;
    crate::keyring::rotate_keyring_secret_32(&key.service, &key.account).unwrap();
    let store = PersistedWindowStore::at_path(f.home().join("consumer-window"));

    if let Some(tools) = classic_consumer_tools(consumer) {
        let (expected_tool, other_tool) = match consumer {
            MainnetConsumer::CliPay => ("stellar_pay", "stellar_pay_commit"),
            MainnetConsumer::McpPay => ("stellar_pay_commit", "stellar_pay"),
            _ => unreachable!(),
        };
        assert_eq!(tools.policy_tool, expected_tool);
        assert!(policy.engine().has_rule_for_tool(tools.policy_tool));
        assert!(!policy.engine().has_rule_for_tool(other_tool));
        let mut decoded =
            TransactionEnvelope::from_xdr_base64(source.envelope_xdr(), Limits::none()).unwrap();
        let TransactionEnvelope::Tx(tx) = &mut decoded else {
            unreachable!()
        };
        tx.tx.memo = Memo::Text(b"approved".to_vec().try_into().unwrap());
        let envelope = decoded.to_xdr_base64(Limits::none()).unwrap();
        let entry = PendingApproval::new_payment_pending(
            envelope.clone(),
            envelope.as_bytes(),
            source.destination().to_owned(),
            10,
            "XLM".to_owned(),
            Some("approved".to_owned()),
            100,
            2,
            process_uid_for_attestation().unwrap(),
            600_000,
        )
        .unwrap();
        let (inbox, blob) = f.consent(&entry);
        let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(blob.unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let proof = verify_approval(
            &inbox,
            f.profile(),
            f.name(),
            &entry.approval_nonce,
            &blob,
            &ApprovalExpectation {
                kind: tools.approved_kind,
                subject: approval_subject_classic(&envelope),
            },
            &policy,
            now,
        )
        .unwrap();
        let clock = crate::clock::set_now_ms_for_test(now);
        let link = retain(
            &f,
            &store,
            &proof,
            inbox.get(&entry.approval_nonce).unwrap(),
            None,
        );
        let args = decode_authoritative_args(&envelope, tools.decoder_tool).unwrap();
        let tool = descriptor(&context, tools.policy_tool);
        let decision = evaluate_mainnet(
            &policy,
            EvaluationScope::Classic,
            now,
            MainnetEvaluationRequest {
                chain_id: context.chain().caip2_str(),
                tool: &tool,
                args: &args,
                profile: context.profile(),
                value: None,
                account_view: None,
                identity_view: None,
                counterparty_cache: None,
                sep10_sessions: None,
                sep45_sessions: None,
            },
        )
        .unwrap();
        let authority = MainnetAuthority::from_decision(&decision, Some(&proof)).unwrap();
        let audit_proof = if future {
            clock.set(now + 3_600_000);
            let future_audit = audit(&f);
            clock.set(now);
            future_audit
        } else {
            audit(&f)
        };
        let before = std::fs::read(store.path()).unwrap();
        let req = TxSignRequest {
            context: &context,
            consumer,
            unsigned_envelope_xdr: &envelope,
            client: &client,
            probe_deadline: Duration::from_secs(1),
            witness: None,
            signer: &agent,
            policy: &policy,
            enablement: &changed_enablement,
            authority: &authority,
            audit: audit_proof,
            store: &store,
            operation: Some(link),
            restriction: None,
            sac_payment_context: None,
        };
        refused(run_classic_shared_checks(req).await, expected);
        assert_eq!(std::fs::read(store.path()).unwrap(), before);
    } else {
        let authenticated = consumer == MainnetConsumer::X402Authenticated;
        let (policy_tool, other_tool) = if authenticated {
            (
                "stellar_x402_authenticated_payment",
                "stellar_x402_create_payment",
            )
        } else {
            (
                "stellar_x402_create_payment",
                "stellar_x402_authenticated_payment",
            )
        };
        assert!(policy.engine().has_rule_for_tool(policy_tool));
        assert!(!policy.engine().has_rule_for_tool(other_tool));
        let root = testnet_x402_root(agent.public_key(), source.destination());
        let intent = SorobanIntent {
            consumer,
            root_invocation: &root,
            network_id: network_id(&context),
        };
        let home_domain = authenticated.then_some(CONSUMER_HOME_DOMAIN);
        let entry = PendingApproval::new_x402_pending(
            &intent.network_id,
            &root,
            home_domain.map(str::to_owned),
            process_uid_for_attestation().unwrap(),
            600_000,
        )
        .unwrap();
        let (inbox, blob) = f.consent(&entry);
        let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(blob.unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let digest = soroban_intent_digest(&intent.network_id, &root).unwrap();
        let subject = home_domain.map_or_else(
            || approval_subject_x402(&digest),
            |domain| approval_subject_x402_authenticated(&digest, domain),
        );
        let proof = verify_approval(
            &inbox,
            f.profile(),
            f.name(),
            &entry.approval_nonce,
            &blob,
            &ApprovalExpectation {
                kind: ApprovedKind::X402Payment,
                subject,
            },
            &policy,
            now,
        )
        .unwrap();
        let clock = crate::clock::set_now_ms_for_test(now);
        let link = retain(
            &f,
            &store,
            &proof,
            inbox.get(&entry.approval_nonce).unwrap(),
            None,
        );
        let tool = descriptor(&context, policy_tool);
        let scope = if authenticated {
            EvaluationScope::X402Authenticated {
                home_domain: CONSUMER_HOME_DOMAIN.to_owned(),
                tool: policy_tool.to_owned(),
            }
        } else {
            EvaluationScope::Classic
        };
        let decision = evaluate_mainnet(
            &policy,
            scope,
            now,
            MainnetEvaluationRequest {
                chain_id: context.chain().caip2_str(),
                tool: &tool,
                args: &serde_json::json!({"chain_id": context.chain().caip2_str()}),
                profile: context.profile(),
                value: Some(ValueClass::single(ValueLeg {
                    kind: ActionKind::X402Payment,
                    amount: Some(10),
                    asset: Some(token),
                    destination: Some(source.destination().to_owned()),
                })),
                account_view: None,
                identity_view: None,
                counterparty_cache: None,
                sep10_sessions: None,
                sep45_sessions: None,
            },
        )
        .unwrap();
        let authority = MainnetAuthority::from_decision(&decision, Some(&proof)).unwrap();
        let receipt = if authenticated {
            let message = MessageFacts {
                domain: crate::mainnet::MessageDomain {
                    home_domain: CONSUMER_HOME_DOMAIN.to_owned(),
                    web_auth_domain: "auth.anchor.example.com".to_owned(),
                    server_key: [0x5e; 32],
                },
                content_digest: [1; 32],
                ephemeral_public_key: CONSUMER_EPHEMERAL,
            };
            let message_req = MessageSignRequest {
                approval_operation: Some(link.operation_id),
                context: &context,
                consumer: MainnetConsumer::X402Authenticated,
                intent: &intent,
                message: &message,
                policy: &policy,
                enablement: &matching_enablement,
                authority: &authority,
                audit: audit(&f),
                store: &store,
            };
            run_message_shared_checks(&message_req).unwrap();
            let authorization = resolve_message_sign(message_req).unwrap();
            Some(consume_message_sign(&context, authorization, &store).unwrap())
        } else {
            None
        };
        let audit_proof = if future {
            clock.set(now + 1);
            let future_audit = audit(&f);
            clock.set(now);
            future_audit
        } else {
            audit(&f)
        };
        let before = std::fs::read(store.path()).unwrap();
        let req = SorobanIntentRequest {
            context: &context,
            intent: &intent,
            nonce: 41,
            signature_expiration_ledger: 1_060,
            client: &client,
            probe_deadline: Duration::from_secs(1),
            witness: None,
            signer: &agent,
            policy: &policy,
            enablement: &changed_enablement,
            authority: &authority,
            audit: audit_proof,
            store: &store,
            authenticated: receipt.as_ref(),
            operation: Some(link),
        };
        refused(run_intent_shared_checks(req).await, expected);
        assert_eq!(std::fs::read(store.path()).unwrap(), before);
    }
    let methods: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| {
            request.body_json::<serde_json::Value>().unwrap()["method"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(methods, ["getNetwork", "getLedgerEntries"]);
}

macro_rules! consumer_final_cases {
    ($($name:ident => ($consumer:expr, $future:literal)),+ $(,)?) => {$(
        #[tokio::test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn $name() {
            consumer_final_case($consumer, $future).await;
        }
    )+};
}

consumer_final_cases! {
    resolver_cli_pay_testnet_refuses_enablement_mismatch => (MainnetConsumer::CliPay, false),
    resolver_cli_pay_testnet_refuses_future_audit => (MainnetConsumer::CliPay, true),
    resolver_mcp_pay_testnet_refuses_enablement_mismatch => (MainnetConsumer::McpPay, false),
    resolver_mcp_pay_testnet_refuses_future_audit => (MainnetConsumer::McpPay, true),
    resolver_x402_create_testnet_refuses_enablement_mismatch => (MainnetConsumer::X402Create, false),
    resolver_x402_create_testnet_refuses_future_audit => (MainnetConsumer::X402Create, true),
    resolver_x402_authenticated_testnet_refuses_enablement_mismatch => (MainnetConsumer::X402Authenticated, false),
    resolver_x402_authenticated_testnet_refuses_future_audit => (MainnetConsumer::X402Authenticated, true),
}
