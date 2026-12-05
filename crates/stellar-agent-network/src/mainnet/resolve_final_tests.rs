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

fn checked(f: &MainnetConsentFixture) -> CheckedWriteContext<Testnet> {
    NetworkContext::testnet_write(
        f.profile(),
        &ResolvedProfileName::from_flag(f.name()),
        &f.home().join("profiles"),
        MainnetEndpointFlags::default(),
    )
    .unwrap()
}

fn enabled(f: &MainnetConsentFixture, policy: &VerifiedPolicy, nonce: &str) -> EnablementRecord {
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

fn audit(f: &MainnetConsentFixture) -> AuditReadiness {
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

struct Rows;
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

fn retain(
    f: &MainnetConsentFixture,
    store: &PersistedWindowStore,
    proof: &ApprovalWitness,
    entry: &stellar_agent_core::approval::PendingApproval,
    intent: Option<&stellar_agent_core::approval::ClassicIntent>,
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

const CONSUMER_SIGNER_SEED: [u8; 32] = [0x2a; 32];
const CONSUMER_HOME_DOMAIN: &str = "anchor.example.com";
const CONSUMER_EPHEMERAL: [u8; 32] = [0xe1; 32];

fn consumer_protect(name: &str, p: &mut stellar_agent_core::profile::schema::Profile) {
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

fn consumer_signer(f: &MainnetConsentFixture, role: EnrolledRole) -> EnrolledSigner {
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

async fn testnet_server(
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
    use stellar_agent_core::{
        approval::store::governing_ttl_ms,
        asset_id::CanonicalAsset,
        cross_check::CrossCheckValue,
        envelope_decode::{MemoKind, decode_authoritative_args, payment_memo_shape},
        error::FeeSource,
        policy::PolicyEngine as _,
    };
    use stellar_xdr::{ReadXdr as _, TransactionEnvelope};
    let now = crate::clock::now_ms()
        .map_err(|_| MainnetAuthorizationError::Refused(P::ClockUnavailable))?;
    let deadline = tokio::time::Instant::now() + req.probe_deadline;
    let body = policy_body(req.context, req.policy, req.enablement)?;
    let (identity, tools) = OperationContext::classic(req.context, req.consumer)?;
    assert_eq!(Some(tools), classic_consumer_tools(req.consumer));
    let envelope = TransactionEnvelope::from_xdr_base64(
        req.unsigned_envelope_xdr,
        stellar_agent_xdr_limits::untrusted_decode_limits(req.unsigned_envelope_xdr.len()),
    )
    .map_err(|_| MainnetAuthorizationError::Refused(P::EnvelopeShape))?;
    let TransactionEnvelope::Tx(tx) = &envelope else {
        return Err(MainnetAuthorizationError::Refused(P::EnvelopeShape));
    };
    let args = decode_authoritative_args(req.unsigned_envelope_xdr, tools.decoder_tool)
        .map_err(|_| MainnetAuthorizationError::Refused(P::EnvelopeShape))?;
    assert!(tx.signatures.is_empty());
    check_classic_deadline(&tx.tx.cond, now).map_err(MainnetAuthorizationError::Refused)?;
    let _endpoint = endpoint(req.context, req.client, deadline, req.enablement).await?;
    let hash =
        crate::submit::compute_local_tx_hash_hex(&envelope, req.context.network_passphrase())
            .map_err(|_| MainnetAuthorizationError::Refused(P::EnvelopeShape))?;
    let tx_hash = stellar_agent_core::hex::decode_hex32(&hash)
        .map_err(|_| MainnetAuthorizationError::Refused(P::EnvelopeShape))?;
    let identity = identity.classic_source(
        &tx.tx.source_account,
        args["source"].as_str(),
        req.signer.public_key(),
    )?;
    crate::fees::check_classic_fee_cap_signed(
        tx.tx.fee,
        FeeSource::Envelope,
        req.context.profile(),
        Some(body.classic_max_fee_per_op_stroops),
    )
    .map_err(|_| MainnetAuthorizationError::Refused(P::FeeAboveCap))?;
    let view = crate::account::fetch_account(req.client, &identity.source, &[])
        .await
        .map_err(|_| MainnetAuthorizationError::Refused(P::AccountUnavailable))?;
    let tool = descriptor(req.context, tools.policy_tool);
    assert_eq!(tool.name, tools.policy_tool);
    assert_eq!(tool.chain_id, "stellar:testnet");
    let engine = req.policy.engine();
    let adapter = crate::policy_view::AccountViewAdapter::new(&view);
    let evaluation = engine
        .evaluate_full(
            &tool,
            &args,
            req.context.profile(),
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
    let rule_ttl_ms = governing_ttl_ms(&evaluation);
    let asset = CanonicalAsset::parse_payment_asset(args["asset"].as_str().unwrap_or(""))
        .map_err(|_| MainnetAuthorizationError::Refused(P::EnvelopeShape))?;
    let amount = args["amount_stroops"]
        .as_str()
        .and_then(|value| value.parse::<i128>().ok())
        .ok_or(MainnetAuthorizationError::Refused(P::EnvelopeShape))?;
    let shape = payment_memo_shape(req.unsigned_envelope_xdr, tools.decoder_tool)
        .map_err(|_| MainnetAuthorizationError::Refused(P::EnvelopeShape))?;
    let memo = shape.memo == MemoKind::None && !shape.destination_muxed;
    witness(
        req.context,
        body,
        CrossCheckValue::Amount {
            asset: &asset,
            base_units: amount,
        },
        memo,
        tx_hash,
        req.witness,
    )?;
    let digest = approval_subject_classic(req.unsigned_envelope_xdr);
    final_checks(
        req.context,
        req.policy,
        req.authority,
        digest,
        tools.approved_kind,
        rule_ttl_ms,
        &req.audit,
        req.signer,
        now,
        req.store,
        req.operation,
    )?;
    enablement_agreement(req.context, body, req.enablement)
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

fn testnet_x402_root(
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

#[allow(
    clippy::too_many_arguments,
    reason = "assembles a storage-fixture message receipt from existing test facts"
)]
fn testnet_message_receipt(
    context: &CheckedWriteContext<Testnet>,
    store: &PersistedWindowStore,
    policy: &VerifiedPolicy,
    enablement: &EnablementRecord,
    proof: &ApprovalWitness,
    message: MessageFacts,
    audit_proof: AuditReadiness,
    now: u64,
) -> MessageUseReceipt<Testnet> {
    use crate::mainnet::{
        SignerRole,
        authorization::{Header, SignerBinding},
        digest::BindingFacts,
    };
    use crate::policy_state::{DomainBinding, MintAuthority, MintRequest, MintedRecord};
    let request = MintRequest {
        pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
        intent_digest: None,
        predecessor: None,
        approval_operation: None,
        chain: Caip2::Testnet,
        binding: DomainBinding::Message {
            domain: message.domain.clone(),
            content_digest: message.content_digest,
            ephemeral_public_key: message.ephemeral_public_key,
        },
        consumer: MainnetConsumer::X402Authenticated,
        policy_sequence: policy.sequence(),
        policy_digest: policy.digest(),
        authority: MintAuthority::Approval {
            nonce: proof.nonce().to_owned(),
            expires_at_ms: proof.expires_at_ms(),
        },
        chain_deadline_ms: None,
        restriction_end_ms: None,
        authorization_ttl_ms: 60_000,
        bindings: BindingFacts {
            endpoint: None,
            signer: [1; 32],
            policy: policy.fact_digest(),
            enablement: enablement.fact_digest(),
            witness: None,
            reservation: None,
            authority: proof.fact_digest(),
            audit: audit_proof.fact_digest(),
            restriction: None,
        },
        holds: vec![],
        parent: None,
        operation: None,
        floor: None,
        native_reservation: None,
    };
    let minted = MintedRecord {
        id: AuthorizationId::from_bytes([51; 32]),
        issued_at_ms: now,
        expires_at_ms: now + 60_000,
        bindings_digest: [54; 32],
        reservation: None,
    };
    let header = Header::assemble(
        context,
        store,
        &request,
        minted,
        None,
        SignerBinding {
            public_key: message.ephemeral_public_key,
            role: SignerRole::Sep10Ephemeral,
        },
        *enablement.nonce_digest(),
        None,
        audit_proof,
    )
    .unwrap();
    crate::mainnet::message::tests::storage_receipt(header, message)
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
            Some(testnet_message_receipt(
                &context,
                &store,
                &policy,
                &matching_enablement,
                &proof,
                message,
                audit(&f),
                now,
            ))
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
