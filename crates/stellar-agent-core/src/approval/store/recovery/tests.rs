#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use super::super::tests::{assert_memory_follows_disk, persists_during};
use super::*;
use crate::approval::subject::SubjectKind;
use crate::approval::{
    AttestedApprover, ConsumedOutcome, protected_fixtures::ProtectedConsentFixture,
};
use crate::policy::ApprovalRequest;

const START: u64 = 1_800_000_000_000;
const END: u64 = START + 1_001;
const RETAIN: u64 = START + 10_000;

fn recovery_context<'a>(
    profile: &'a str,
    chain: Caip2,
    setting: Option<ProtectionSetting>,
    policy: &'a VerifiedPolicy,
    operation: Option<([u8; 16], u64)>,
) -> PaymentRecoveryContext<'a> {
    PaymentRecoveryContext {
        profile,
        chain,
        requirements: ProtectionRequirements::derive(chain, setting).unwrap(),
        policy,
        operation,
    }
}

fn payment_entry(created: u64, expires: u64, reason: Option<&str>) -> PendingApproval {
    PendingApproval::new_payment_pending_until(
        envelope(),
        "1000".to_owned(),
        created,
        expires,
        created,
        reason.map(str::to_owned),
    )
    .unwrap()
}

fn fill_entries_to(
    store: &mut PendingApprovalStore,
    target_count: usize,
    template: &PendingApproval,
) {
    while store.image.entries.len() < target_count {
        let mut entry = template.clone();
        entry.approval_nonce = format!("capacity{:014}", store.image.entries.len());
        store.image.entries.push(entry);
    }
}

fn sac_testnet_native_sample() -> (String, crate::sac_payment::SacPaymentContext) {
    use crate::approval::{IntentAsset, fixtures};
    let sample = fixtures::sac_payment_pending(Caip2::Testnet, IntentAsset::Native);
    let ApprovalKind::PaymentSimulated {
        envelope_xdr_b64,
        sac_payment_context: Some(sac),
        ..
    } = sample.kind
    else {
        panic!("sac payment fixture");
    };
    (envelope_xdr_b64, sac)
}

fn wrong_asset_sac_context() -> crate::sac_payment::SacPaymentContext {
    crate::sac_payment::SacPaymentContext::new(
        Caip2::Testnet,
        crate::approval::IntentAsset::Issued {
            code: "USD".into(),
            issuer: format!("{}", stellar_strkey::ed25519::PublicKey([9; 32])),
        },
    )
    .unwrap()
}

fn presence_approver_and_receipt(
    presence: crate::approval::VerifiedPresence,
) -> (AttestedApprover, crate::approval::PresenceReceipt) {
    let approver = AttestedApprover::MainnetPasskey {
        credential_id_b64url: presence.credential_id_b64url(),
    };
    let receipt = presence.into_parts().receipt;
    (approver, receipt)
}

fn exact_selection(case: &str) {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let chain = Caip2::Testnet;
    let mut context = recovery_context("recovery", chain, None, &policy, Some(([7; 16], RETAIN)));
    let mut envelope = envelope();
    let entry = store
        .recover_payment(
            context,
            &envelope,
            "1000".into(),
            START,
            END,
            START,
            &ApprovalRequest::new("original".into(), 600),
            SubjectKind::EnvelopeText,
        )
        .unwrap();
    let mut interval = (START, RETAIN);
    let mut now = START;
    let mut convention = SubjectKind::EnvelopeText;
    match case {
        "absent" => context.operation = Some(([8; 16], RETAIN)),
        "context" => context.chain = Caip2::Mainnet,
        "setting" => {
            context.requirements =
                ProtectionRequirements::derive(chain, Some(ProtectionSetting::MainnetEquivalent))
                    .unwrap()
        }
        "retention" => context.operation = Some(([7; 16], RETAIN + 1)),
        "no-operation" => {
            context.operation = None;
            store.image.payment_recovery[0].key.operation = None;
            store.image.payment_recovery[0].retain_until = END;
            interval.1 = END;
        }
        "missing" => store.image.entries.clear(),
        "bad-link" => store.image.entries[0].created_at_unix_ms -= 1,
        "rejected" => {
            store.image.entries.clear();
            store.image.payment_recovery[0].disposition = Disposition::Rejected;
        }
        "recorded-expiry" => store.image.payment_recovery[0].disposition = Disposition::Expired,
        "retained-start" => {
            now = START - 1;
            interval.0 = now;
        }
        "retained-end" => now = END,
        "caller-start" => interval.0 += 1,
        "caller-end" => {
            now = START + 1;
            interval.1 = now;
        }
        "convention" => convention = SubjectKind::IntentDigest,
        "invalid-envelope" => {
            envelope = "not xdr".into();
            let subject = crate::approval::subject::approval_subject_classic(&envelope);
            store.image.payment_recovery[0].key.subject = subject;
            let ApprovalKind::PaymentSimulated {
                envelope_xdr_b64,
                envelope_sha256_hex,
                ..
            } = &mut store.image.entries[0].kind
            else {
                unreachable!()
            };
            *envelope_xdr_b64 = envelope.clone();
            *envelope_sha256_hex = crate::hex::encode(&subject);
        }
        "duplicate-binding" => store
            .image
            .payment_recovery
            .push(store.image.payment_recovery[0].clone()),
        "live" => {}
        _ => unreachable!(),
    }
    let before = std::fs::read(&path).unwrap();
    let result = store.select_payment_recovery(context, &envelope, interval, convention, now);
    match case {
        "live" | "no-operation" => {
            assert_eq!(
                serde_json::to_value(result.unwrap().unwrap()).unwrap(),
                serde_json::to_value(&entry).unwrap(),
                "{case}"
            );
        }
        "absent" => assert!(matches!(result, Ok(None)), "{result:?}"),
        "context" | "duplicate-binding" => assert!(
            matches!(result, Err(ApprovalError::InvalidEntry { .. })),
            "{result:?}"
        ),
        "recorded-expiry" | "retained-start" | "retained-end" | "caller-start" | "caller-end" => {
            assert!(
                matches!(result, Err(ApprovalError::Expired)),
                "{case}: {result:?}"
            )
        }
        "rejected" => assert!(
            matches!(
                result,
                Err(ApprovalError::Rejected(Some(PaymentRejection::Operation)))
            ),
            "{result:?}"
        ),
        _ => assert!(
            matches!(result, Err(ApprovalError::RecoveryInconsistent)),
            "{case}: {result:?}"
        ),
    }
    assert_eq!(
        std::fs::read(path).unwrap(),
        before,
        "selection is read-only"
    );
}

macro_rules! exact {
    ($name:ident, $case:literal) => {
        #[test]
        #[serial_test::serial]
        fn $name() {
            exact_selection($case);
        }
    };
}
exact!(exact_payment_recovery_live, "live");
exact!(exact_payment_recovery_absent, "absent");
exact!(exact_payment_recovery_context, "context");
exact!(exact_payment_recovery_setting, "setting");
exact!(exact_payment_recovery_retention, "retention");
exact!(exact_payment_recovery_no_operation, "no-operation");
exact!(exact_payment_recovery_missing, "missing");
exact!(exact_payment_recovery_bad_link, "bad-link");
exact!(exact_payment_recovery_rejected, "rejected");
exact!(exact_payment_recovery_recorded_expiry, "recorded-expiry");
exact!(exact_payment_recovery_retained_start, "retained-start");
exact!(exact_payment_recovery_retained_end, "retained-end");
exact!(exact_payment_recovery_caller_start, "caller-start");
exact!(exact_payment_recovery_caller_end, "caller-end");
exact!(exact_payment_recovery_convention, "convention");
exact!(exact_payment_recovery_invalid_envelope, "invalid-envelope");
exact!(
    exact_payment_recovery_duplicate_binding,
    "duplicate-binding"
);

fn contextual_selection(chain: Caip2, matches_chain: bool) {
    use crate::approval::{IntentAsset, fixtures};
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let mut entry = fixtures::sac_payment_pending(chain, IntentAsset::Native);
    entry.created_at_unix_ms = START;
    entry.expires_at_unix_ms = END;
    let ApprovalKind::PaymentSimulated {
        envelope_xdr_b64, ..
    } = &entry.kind
    else {
        unreachable!()
    };
    let envelope = envelope_xdr_b64.clone();
    let context = recovery_context(
        "recovery",
        Caip2::Testnet,
        None,
        &policy,
        Some(([7; 16], RETAIN)),
    );
    store.bind_payment(context, entry, START).unwrap();
    let before = std::fs::read(&path).unwrap();
    let result = store.select_payment_recovery(
        context,
        &envelope,
        (START, END),
        SubjectKind::EnvelopeText,
        START,
    );
    if matches_chain {
        assert!(matches!(result, Ok(Some(_))), "{result:?}");
    } else {
        assert!(
            matches!(result, Err(ApprovalError::RecoveryInconsistent)),
            "{result:?}"
        );
    }
    assert_eq!(std::fs::read(path).unwrap(), before);
}

#[test]
#[serial_test::serial]
fn exact_payment_recovery_checks_contextual_chain() {
    for (chain, matches_chain) in [(Caip2::Mainnet, false), (Caip2::Testnet, true)] {
        contextual_selection(chain, matches_chain);
    }
}

#[test]
#[serial_test::serial]
fn exact_payment_recovery_keeps_muxed_credit_payment() {
    use stellar_strkey::ed25519::{MuxedAccount, PublicKey};
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let source = PublicKey([1; 32]).to_string();
    let destination = MuxedAccount {
        ed25519: [9; 32],
        id: 7,
    }
    .to_string()
    .to_string();
    let asset = format!("USD:{}", PublicKey([4; 32]));
    let envelope = crate::approval::fixtures::payment_envelope(
        &source,
        &destination,
        &asset,
        10,
        None,
        100,
        1,
    );
    let context = recovery_context("recovery", Caip2::Testnet, None, &policy, None);
    let entry = store
        .recover_payment(
            context,
            &envelope,
            "1000".into(),
            START,
            END,
            START,
            &ApprovalRequest::new("fixture".into(), 1),
            SubjectKind::EnvelopeText,
        )
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    let found = store
        .select_payment_recovery(
            context,
            &envelope,
            (START, END),
            SubjectKind::EnvelopeText,
            START,
        )
        .unwrap()
        .unwrap();
    assert_eq!(found.approval_nonce, entry.approval_nonce);
    let ApprovalKind::PaymentSimulated {
        summary_to,
        summary_asset,
        ..
    } = found.kind
    else {
        panic!("payment")
    };
    assert_eq!(summary_to, destination);
    assert_eq!(summary_asset, asset);
    assert_eq!(std::fs::read(path).unwrap(), before);
}

fn selected_identity_case(case: &str) {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let chain = if case == "no_operation" {
        Caip2::Testnet
    } else {
        Caip2::Mainnet
    };
    let entry = store
        .recover_payment(
            recovery_context(
                "recovery",
                chain,
                None,
                &policy,
                (case != "no_operation").then_some(([7; 16], RETAIN)),
            ),
            &envelope(),
            "1000".into(),
            START,
            END,
            START,
            &ApprovalRequest::new("review".into(), 600),
            SubjectKind::EnvelopeText,
        )
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    let mut nonce = entry.approval_nonce.as_str();
    let mut profile = "recovery";
    let mut expected_chain = chain;
    let mut operation = [7; 16];
    let mut subject = crate::approval::subject::approval_subject_classic(&envelope());
    match case {
        "profile" => profile = "foreign",
        "chain" => expected_chain = Caip2::Testnet,
        "operation" | "no_operation" => operation = [8; 16],
        "subject" => subject = [9; 32],
        "absent" => {
            nonce = "different-nonce";
            profile = "foreign";
        }
        "metadata" => {
            let key = &mut store.image.payment_recovery[0].key;
            key.policy_digest = [6; 32];
            key.policy_sequence += 1;
            key.version = None;
            key.protections = None;
        }
        "matching" => {}
        _ => panic!("case"),
    }
    let result = store.checked_payment_recovery_entry(
        nonce,
        profile,
        expected_chain,
        operation,
        subject,
        START,
    );
    if matches!(case, "profile" | "chain" | "operation" | "subject") {
        assert!(
            matches!(result, Err(ApprovalError::RecoveryInconsistent)),
            "{case}"
        );
    } else {
        assert!(result.is_ok(), "{case}: {result:?}");
    }
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "identity validation is read-only"
    );
}

macro_rules! selected_identity {
    ($name:ident, $case:literal) => {
        #[test]
        #[serial_test::serial]
        fn $name() {
            selected_identity_case($case);
        }
    };
}
selected_identity!(selected_identity_profile, "profile");
selected_identity!(selected_identity_chain, "chain");
selected_identity!(selected_identity_operation, "operation");
selected_identity!(selected_identity_subject, "subject");
selected_identity!(selected_identity_absent, "absent");
selected_identity!(selected_identity_without_operation, "no_operation");
selected_identity!(selected_identity_ignores_policy_metadata, "metadata");
selected_identity!(selected_identity_matching, "matching");

#[test]
#[serial_test::serial]
fn recovery_retains_explicit_protection_in_every_entry() {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let request = ApprovalRequest::new("review".into(), 600);
    for (chain, setting, retained) in [
        (Caip2::Mainnet, ProtectionSetting::MainnetEquivalent, true),
        (Caip2::Testnet, ProtectionSetting::MainnetEquivalent, true),
        (Caip2::Testnet, ProtectionSetting::Standard, true),
        (Caip2::Testnet, ProtectionSetting::Standard, false),
    ] {
        let chain_label = if chain.is_mainnet() {
            "mainnet"
        } else {
            "testnet"
        };
        for route in 0..3 {
            let path = fixture.home().join(format!(
                "origin-{chain_label}-{setting}-{retained}-{route}.toml"
            ));
            let context = recovery_context(
                "recovery",
                chain,
                Some(setting),
                &policy,
                retained.then_some(([7; 16], RETAIN)),
            );
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            let entry = match route {
                0 => store.recover_payment(
                    context,
                    &envelope(),
                    "1000".into(),
                    START,
                    END,
                    START,
                    &request,
                    SubjectKind::EnvelopeText,
                ),
                1 => store.recover_payment_with_context(
                    context,
                    &envelope(),
                    "1000".into(),
                    START,
                    END,
                    START,
                    &request,
                    SubjectKind::IntentDigest,
                    None,
                ),
                _ => {
                    let entry = payment_entry(START, END, None);
                    store.bind_payment(context, entry, START)
                }
            }
            .unwrap();
            let bytes = std::fs::read(&path).unwrap();
            drop(store);
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            assert_eq!(
                store.recovery_requirements(&entry.approval_nonce).unwrap(),
                Some(context.requirements)
            );
            assert_eq!(store.recovery_requirements("absent").unwrap(), None);
            assert_eq!(
                std::fs::read(&path).unwrap(),
                bytes,
                "origin inspection and open are read-only"
            );
            let binding = &store.image.payment_recovery[0];
            assert_eq!(binding.key.version, Some(1));
            assert_eq!(binding.key.protections, Some(setting));
            assert_eq!(binding.key.chain, chain);
            assert_eq!(binding.key.operation, context.operation.map(|(id, _)| id));
            assert_eq!(
                (binding.created, binding.expires, binding.retain_until),
                (START, END, if retained { RETAIN } else { END })
            );
            let retry = store
                .recover_payment(
                    context,
                    &envelope(),
                    "2000".into(),
                    START + 1,
                    END + 1,
                    START + 1,
                    &request,
                    entry.subject_kind,
                )
                .unwrap();
            assert_eq!(
                serde_json::to_value(&retry).unwrap(),
                serde_json::to_value(&entry).unwrap()
            );
            // Reuse by a retry of the other subject kind would be wrong: the
            // approval would stand for a payment its consent does not bind.
            let other_kind = match entry.subject_kind {
                SubjectKind::EnvelopeText => SubjectKind::IntentDigest,
                SubjectKind::IntentDigest => SubjectKind::EnvelopeText,
            };
            assert!(
                matches!(
                    store.recover_payment(
                        context,
                        &envelope(),
                        "1000".into(),
                        START,
                        END,
                        START,
                        &request,
                        other_kind,
                    ),
                    Err(ApprovalError::RecoveryInconsistent)
                ),
                "{route}/{chain}: another subject kind"
            );
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "retry is read-only");
            for case in ["profile", "interval", "retention", "chain", "operation"] {
                if case == "operation" && !context.requirements.is_protected() {
                    continue;
                }
                let mut bad = context;
                let (mut created, mut expires) = (START, END);
                match case {
                    "profile" => bad.profile = "../foreign",
                    "interval" => created = END,
                    "retention" => {
                        bad.operation = Some(([7; 16], END - 1));
                        expires = END;
                    }
                    "chain" => {
                        bad.chain = if chain.is_mainnet() {
                            Caip2::Testnet
                        } else {
                            Caip2::Mainnet
                        }
                    }
                    "operation" => bad.operation = None,
                    _ => unreachable!(),
                }
                assert!(
                    matches!(
                        store.recover_payment(
                            bad,
                            &envelope(),
                            "1000".into(),
                            created,
                            expires,
                            START,
                            &request,
                            SubjectKind::EnvelopeText
                        ),
                        Err(ApprovalError::InvalidEntry { .. })
                    ),
                    "{route}/{chain}/{case}: invalid context before lookup"
                );
                let mut built = entry.clone();
                built.created_at_unix_ms = created;
                built.expires_at_unix_ms = expires;
                assert!(
                    matches!(
                        store.bind_payment(bad, built, START),
                        Err(ApprovalError::InvalidEntry { .. })
                    ),
                    "{case}: binding validates before lookup"
                );
                assert_eq!(std::fs::read(&path).unwrap(), bytes);
                assert_eq!(
                    store.image.payment_recovery[0].disposition,
                    Disposition::Active
                );
            }
            if chain == Caip2::Testnet && retained {
                let other = if setting == ProtectionSetting::Standard {
                    ProtectionSetting::MainnetEquivalent
                } else {
                    ProtectionSetting::Standard
                };
                let changed = PaymentRecoveryContext {
                    requirements: ProtectionRequirements::derive(chain, Some(other)).unwrap(),
                    ..context
                };
                for now in [START, END, END + 1] {
                    assert!(
                        matches!(
                            store.recover_payment(
                                changed,
                                &envelope(),
                                "1000".into(),
                                START,
                                END,
                                now,
                                &request,
                                SubjectKind::EnvelopeText
                            ),
                            Err(ApprovalError::RecoveryInconsistent)
                        ),
                        "setting mismatch precedes expiry"
                    );
                    let built = payment_entry(START, END, None);
                    assert!(
                        matches!(
                            store.bind_payment(changed, built, now),
                            Err(ApprovalError::RecoveryInconsistent)
                        ),
                        "binding setting mismatch precedes expiry"
                    );
                    assert_eq!(
                        store.image.payment_recovery.len(),
                        1,
                        "no duplicate old identity"
                    );
                    assert_eq!(std::fs::read(&path).unwrap(), bytes);
                    assert_eq!(
                        store.image.payment_recovery[0].disposition,
                        Disposition::Active
                    );
                }
            }
        }
    }
}

#[test]
#[serial_test::serial]
fn legacy_recovery_normalizes_without_guessing_or_rewriting() {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let first = queue(&mut store, &policy, START).unwrap();
    drop(store);
    let original: toml::Value = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    for case in [
        "mainnet",
        "testnet",
        "ambiguous testnet",
        "unlinked mainnet",
        "version",
        "partial protection",
        "partial version",
        "standard mainnet",
        "mixed duplicate",
        "opposite duplicate",
        "unknown field",
        "negative sequence",
        "unlinked retention",
    ] {
        let mut file = original.clone();
        let key = file["payment_recovery"][0]["key"].as_table_mut().unwrap();
        match case {
            "version" => {
                key.insert("version".into(), 2.into());
            }
            "partial protection" => {
                key.remove("protections");
            }
            "partial version" => {
                key.remove("version");
            }
            "standard mainnet" => {
                key.insert("protections".into(), "standard".into());
            }
            "unknown field" => {
                key.insert("unexpected".into(), true.into());
            }
            "negative sequence" => {
                key.insert("policy_sequence".into(), (-1).into());
            }
            "unlinked retention" => {
                key.insert("chain".into(), "stellar:testnet".into());
                key.insert("protections".into(), "standard".into());
                key.remove("operation");
            }
            "opposite duplicate" => {
                key.insert("chain".into(), "stellar:testnet".into());
                let mut other = file["payment_recovery"][0].clone();
                other["key"]["protections"] = "standard".into();
                other["nonce"] = "B".repeat(22).into();
                file["payment_recovery"].as_array_mut().unwrap().push(other);
            }
            _ => {
                key.remove("version");
                key.remove("protections");
                if case.contains("testnet") {
                    key.insert("chain".into(), "stellar:testnet".into());
                }
                if case == "testnet" || case == "unlinked mainnet" {
                    key.remove("operation");
                }
                if case == "testnet" {
                    file["payment_recovery"][0]["retain_until"] = (END as i64).into();
                }
                if case == "mixed duplicate" {
                    let mut other = original["payment_recovery"][0].clone();
                    other["nonce"] = "B".repeat(22).into();
                    file["payment_recovery"].as_array_mut().unwrap().push(other);
                }
            }
        }
        let bytes = toml::to_string(&file).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let opened = PendingApprovalStore::open(path.clone());
        if case == "mainnet" || case == "testnet" {
            let mut store = opened.unwrap();
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                bytes,
                "{case}: no rewrite"
            );
            assert_eq!(
                store.image.payment_recovery[0].key.version,
                Some(RECOVERY_KEY_VERSION)
            );
            assert_eq!(
                store.image.payment_recovery[0].key.protections,
                Some(if case == "mainnet" {
                    ProtectionSetting::MainnetEquivalent
                } else {
                    ProtectionSetting::Standard
                })
            );
            let origin = store
                .recovery_requirements(&first.approval_nonce)
                .unwrap()
                .unwrap();
            assert_eq!(
                origin.chain(),
                if case == "mainnet" {
                    Caip2::Mainnet
                } else {
                    Caip2::Testnet
                }
            );
            assert_eq!(origin.is_protected(), case == "mainnet");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
            store.check_payment_recovery(&first.approval_nonce).unwrap();
            store.reject(&first.approval_nonce, START + 1, 300).unwrap();
            drop(store);
            let store = PendingApprovalStore::open(path.clone()).unwrap();
            assert_eq!(
                store.image.payment_recovery[0].key.version,
                Some(RECOVERY_KEY_VERSION)
            );
            assert_eq!(
                store.image.payment_recovery[0].disposition,
                Disposition::Rejected
            );
        } else {
            assert!(
                matches!(opened, Err(ApprovalError::InvalidEntry { .. })),
                "{case}: malformed origin refuses"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
        }
    }
}

#[test]
#[serial_test::serial]
fn attestation_recovery_link_precedes_expiry() {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let (approver, receipt) =
        presence_approver_and_receipt(fixture.presence(&fixture.payment(60_000), &policy));
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let entry = queue(&mut store, &policy, START).unwrap();
    store.image.entries.clear();
    store.image.persist(&store.path).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    for now in [END - 1, END, END + 1] {
        assert!(matches!(
            store.record_protected_attestation_at(
                &entry.approval_nonce,
                [9; 32],
                approver.clone(),
                receipt.clone(),
                None,
                now
            ),
            Err(ApprovalError::RecoveryInconsistent)
        ));
        assert!(matches!(
            store.record_attestation_at(
                &entry.approval_nonce,
                [9; 32],
                AttestedApprover::Local,
                now
            ),
            Err(ApprovalError::RecoveryInconsistent)
        ));
        assert_eq!(
            store.image.payment_recovery[0].disposition,
            Disposition::Active
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
}

#[test]
#[serial_test::serial]
fn protected_recovery_migration_preserves_terminal_history() {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let context = recovery_context(
        "recovery",
        Caip2::Testnet,
        Some(ProtectionSetting::MainnetEquivalent),
        &policy,
        Some(([7; 16], RETAIN)),
    );
    for mode in ["active", "rejected", "expired", "consumed", "collected"] {
        let path = fixture.home().join(format!("protected-{mode}.toml"));
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let request = ApprovalRequest::new("review".into(), 600);
        let first = store
            .recover_payment(
                context,
                &envelope(),
                "1000".into(),
                START,
                END,
                START,
                &request,
                SubjectKind::EnvelopeText,
            )
            .unwrap();
        let key = store.image.payment_recovery[0].key.clone();
        match mode {
            "rejected" => {
                store.reject(&first.approval_nonce, START + 1, 300).unwrap();
            }
            "expired" => {
                assert!(matches!(
                    store.check_payment_recovery_at(&first.approval_nonce, END),
                    Err(ApprovalError::Expired)
                ));
            }
            "consumed" => {
                store
                    .consume(
                        &first.approval_nonce,
                        &"ab".repeat(32),
                        ConsumedOutcome::Unknown,
                    )
                    .unwrap();
                store.allow_collection_with(|_| true);
                assert_eq!(store.gc_expired_and_consumed(START + 1).unwrap(), 1);
            }
            "collected" => {
                store.remove(&first.approval_nonce).unwrap();
            }
            "active" => {
                store
                    .record_attestation_at(
                        &first.approval_nonce,
                        [9; 32],
                        AttestedApprover::Local,
                        START,
                    )
                    .unwrap();
            }
            _ => unreachable!(),
        }
        let disposition = store.image.payment_recovery[0].disposition;
        assert_eq!(store.image.retained_count(), 1);
        drop(store);
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        assert_eq!(store.image.payment_recovery[0].key, key);
        assert_eq!(store.image.payment_recovery[0].disposition, disposition);
        assert_eq!(store.image.payment_recovery[0].nonce, first.approval_nonce);
        assert_eq!(
            (
                store.image.payment_recovery[0].created,
                store.image.payment_recovery[0].expires,
                store.image.payment_recovery[0].retain_until
            ),
            (START, END, RETAIN)
        );
        let bytes = std::fs::read(path).unwrap();
        let retry = store.recover_payment(
            context,
            &envelope(),
            "1000".into(),
            START,
            END,
            START,
            &request,
            SubjectKind::EnvelopeText,
        );
        assert_eq!(retry.is_ok(), mode == "active");
        assert_eq!(std::fs::read(store.path.clone()).unwrap(), bytes);
    }
}

#[test]
#[serial_test::serial]
fn contract_recovery_keeps_the_captured_interval_and_context() {
    use crate::approval::IntentAsset;
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let (envelope, sac) = sac_testnet_native_sample();
    let envelope = &envelope;
    let sac = &sac;
    let context = recovery_context("recovery", Caip2::Testnet, None, &policy, None);
    let request = ApprovalRequest::new("review".into(), 600).with_reason("review".into());
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    for now in [START - 1, END] {
        assert!(matches!(
            store.recover_payment_with_context(
                context,
                envelope,
                "1000".into(),
                START,
                END,
                now,
                &request,
                SubjectKind::EnvelopeText,
                Some(sac)
            ),
            Err(ApprovalError::Expired)
        ));
    }
    let wrong_asset = wrong_asset_sac_context();
    assert!(matches!(
        store.recover_payment_with_context(
            context,
            envelope,
            "1000".into(),
            START,
            END,
            START,
            &request,
            SubjectKind::EnvelopeText,
            Some(&wrong_asset)
        ),
        Err(ApprovalError::RecoveryInconsistent)
    ));
    let first = store
        .recover_payment_with_context(
            context,
            envelope,
            "1000".into(),
            START,
            END,
            START + 50,
            &request,
            SubjectKind::EnvelopeText,
            Some(sac),
        )
        .unwrap();
    assert_eq!(
        (first.created_at_unix_ms, first.expires_at_unix_ms),
        (START, END)
    );
    assert_eq!(first.reason.as_deref(), Some("review"));
    assert_eq!(first.subject_kind, SubjectKind::EnvelopeText);
    let wire = std::fs::read(&path).unwrap();
    drop(store);
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let again = store
        .recover_payment_with_context(
            context,
            envelope,
            "1001".into(),
            START + 100,
            END + 100,
            START + 100,
            &request,
            SubjectKind::EnvelopeText,
            Some(sac),
        )
        .unwrap();
    assert_eq!(again.approval_nonce, first.approval_nonce);
    assert_eq!(again.expires_at_unix_ms, END);
    assert_eq!(store.len(), 1);
    assert_eq!(std::fs::read(&path).unwrap(), wire);
    assert!(matches!(
        store.recover_payment(
            context,
            envelope,
            "1000".into(),
            START,
            END,
            START,
            &request,
            SubjectKind::EnvelopeText
        ),
        Err(ApprovalError::RecoveryInconsistent)
    ));
    for now in [START - 1, END] {
        assert!(
            store
                .recover_payment_with_context(
                    context,
                    envelope,
                    "retry".into(),
                    START,
                    END,
                    now,
                    &request,
                    SubjectKind::EnvelopeText,
                    Some(sac)
                )
                .is_err()
        );
    }
    let wrong =
        crate::sac_payment::SacPaymentContext::new(Caip2::Mainnet, IntentAsset::Native).unwrap();
    assert!(matches!(
        store.recover_payment_with_context(
            context,
            envelope,
            "retry".into(),
            START,
            END,
            START,
            &request,
            SubjectKind::EnvelopeText,
            Some(&wrong)
        ),
        Err(ApprovalError::RecoveryInconsistent)
    ));
    let mut entry = first.clone();
    store.image.payment_recovery[0].disposition = Disposition::Active;
    if let ApprovalKind::PaymentSimulated {
        sac_payment_context,
        ..
    } = &mut store.image.entries[0].kind
    {
        *sac_payment_context = None;
    }
    assert!(matches!(
        store.recover_payment_with_context(
            context,
            envelope,
            "1000".into(),
            START,
            END,
            START,
            &request,
            SubjectKind::EnvelopeText,
            Some(sac)
        ),
        Err(ApprovalError::RecoveryInconsistent)
    ));
    if let ApprovalKind::PaymentSimulated {
        summary_amount_stroops,
        ..
    } = &mut entry.kind
    {
        *summary_amount_stroops += 1;
    }
    store.image.entries[0] = entry;
    assert!(matches!(
        store.recover_payment_with_context(
            context,
            envelope,
            "retry".into(),
            START,
            END,
            START,
            &request,
            SubjectKind::EnvelopeText,
            Some(sac)
        ),
        Err(ApprovalError::RecoveryInconsistent)
    ));
    for now in [START - 1, END] {
        assert_eq!(
            PendingApproval::new_sac_payment_pending_until(
                envelope.clone(),
                sac.clone(),
                "uid".into(),
                START,
                END,
                now
            )
            .unwrap_err()
            .code(),
            "approval.expired"
        );
    }
}

#[test]
fn contextual_constructor_keeps_verified_context() {
    use crate::approval::{IntentAsset, fixtures};
    use stellar_xdr::{Limits, TransactionEnvelope, WriteXdr};
    let context =
        crate::sac_payment::SacPaymentContext::new(Caip2::Testnet, IntentAsset::Native).unwrap();
    let envelope = TransactionEnvelope::Tx(fixtures::sac_transfer(&context))
        .to_xdr_base64(Limits::none())
        .unwrap();
    let entry = PendingApproval::new_sac_payment_pending_until(
        envelope,
        context.clone(),
        "captured-uid".into(),
        START,
        END,
        START,
    )
    .unwrap();
    assert_eq!(entry.process_uid, "captured-uid");
    assert_eq!(entry.created_at_unix_ms, START);
    assert_eq!(entry.expires_at_unix_ms, END);
    assert!(
        matches!(
            &entry.kind,
            ApprovalKind::PaymentSimulated {
                sac_payment_context: Some(stored),
                ..
            } if stored == &context
        ),
        "{:?}",
        entry.kind
    );
}

fn envelope() -> String {
    crate::approval::fixtures::payment_envelope(
        &stellar_strkey::ed25519::PublicKey([3; 32]).to_string(),
        crate::approval::protected_fixtures::ALLOWED_DESTINATION,
        "XLM",
        1_000_000,
        Some("é"),
        177,
        101,
    )
}

fn queue(
    store: &mut PendingApprovalStore,
    policy: &VerifiedPolicy,
    now: u64,
) -> Result<PendingApproval, ApprovalError> {
    queue_with(
        store,
        policy,
        Caip2::Mainnet,
        Some(([7; 16], RETAIN)),
        (now, now + 1_001, now),
    )
}

#[test]
#[serial_test::serial]
fn payment_recovery_preserves_consent_and_each_key_component() {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let first = queue(&mut store, &policy, START).unwrap();
    store
        .record_attestation_at(
            &first.approval_nonce,
            [9; 32],
            AttestedApprover::Local,
            START,
        )
        .unwrap();
    let original = serde_json::to_value(store.get(&first.approval_nonce).unwrap()).unwrap();
    drop(store);
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let recovered = queue(&mut store, &policy, START + 100).unwrap();
    assert_eq!(
        serde_json::to_value(&recovered).unwrap(),
        original,
        "original consent bytes"
    );
    assert_eq!(store.len(), 1);
    assert_eq!(store.image.payment_recovery.len(), 1);
    let original_key = store.image.payment_recovery[0].key.clone();
    for component in 0..5 {
        store.image.payment_recovery[0].key = original_key.clone();
        match component {
            0 => store.image.payment_recovery[0].key.profile = "another".to_owned(),
            1 => {
                store.image.payment_recovery[0].key.chain = Caip2::Testnet;
            }
            2 => store.image.payment_recovery[0].key.operation = Some([8; 16]),
            3 => store.image.payment_recovery[0].key.policy_digest[0] ^= 1,
            4 => store.image.payment_recovery[0].key.policy_sequence += 1,
            _ => unreachable!(),
        }
        let next = queue(&mut store, &policy, START).unwrap();
        assert_ne!(
            next.approval_nonce, first.approval_nonce,
            "component {component}"
        );
        store
            .image
            .entries
            .retain(|e| e.approval_nonce == first.approval_nonce);
        store.image.payment_recovery.truncate(1);
        store.image.payment_recovery[0].retain_until = RETAIN;
    }
    store.image.payment_recovery[0].key = original_key;
    let mut other_envelope = envelope();
    use stellar_xdr::{ReadXdr, WriteXdr};
    let mut tx = stellar_xdr::TransactionEnvelope::from_xdr_base64(
        &other_envelope,
        stellar_xdr::Limits::none(),
    )
    .unwrap();
    if let stellar_xdr::TransactionEnvelope::Tx(ref mut v1) = tx {
        v1.tx.seq_num.0 += 1;
    }
    other_envelope = tx.to_xdr_base64(stellar_xdr::Limits::none()).unwrap();
    let second = store
        .recover_payment(
            recovery_context(
                "recovery",
                Caip2::Mainnet,
                None,
                &policy,
                Some(([7; 16], RETAIN)),
            ),
            &other_envelope,
            "1000".to_owned(),
            START,
            END,
            START,
            &ApprovalRequest::new("review".to_owned(), 600),
            SubjectKind::EnvelopeText,
        )
        .unwrap();
    assert_ne!(
        second.approval_nonce, first.approval_nonce,
        "envelope subject"
    );
    // A matching request succeeds even when all other slots are occupied.
    fill_entries_to(&mut store, super::super::MAX_PENDING_APPROVALS, &first);
    let at_capacity = queue(&mut store, &policy, START).unwrap();
    assert_eq!(at_capacity.approval_nonce, first.approval_nonce);
    assert_eq!(store.len(), super::super::MAX_PENDING_APPROVALS);
    store.image.entries.push(store.image.entries[2].clone());
    assert_eq!(
        store.image.retained_count(),
        super::super::MAX_PENDING_APPROVALS,
        "one slot per retained nonce"
    );
    store.image.entries.pop();
    store.remove(&first.approval_nonce).unwrap();
    assert_eq!(store.len(), super::super::MAX_PENDING_APPROVALS - 1);
    let mut fresh = first;
    fresh.approval_nonce = "fresh00000000000000000".to_owned();
    assert!(
        matches!(
            store.insert(fresh, START),
            Err(ApprovalError::PendingStoreFull { .. })
        ),
        "collected bindings still consume capacity"
    );
    store.gc_expired(RETAIN).unwrap();
    assert_eq!(
        store.image.retained_count(),
        0,
        "ended retention releases capacity"
    );
}

#[test]
#[serial_test::serial]
fn payment_recovery_process_exit_preserves_atomic_pair() {
    use super::super::persist_test_seam::{self, Step};
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let queue = |store: &mut PendingApprovalStore, chain| {
        store.recover_payment(
            recovery_context(
                "recovery",
                chain,
                Some(ProtectionSetting::MainnetEquivalent),
                &policy,
                Some(([7; 16], RETAIN)),
            ),
            &envelope(),
            "1000".into(),
            START,
            END,
            START,
            &ApprovalRequest::new("review".into(), 600),
            SubjectKind::EnvelopeText,
        )
    };
    if let Ok(path) = std::env::var("PAYMENT_RECOVERY_CHILD_PATH") {
        let path = std::path::PathBuf::from(path);
        let step = match std::env::var("PAYMENT_RECOVERY_CRASH").unwrap().as_str() {
            "temporary" => Step::TemporarySynced,
            "rename" => Step::Renamed,
            "file" => Step::FileSynced,
            "directory" => Step::DirectorySynced,
            _ => panic!("known persistence boundary"),
        };
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        persist_test_seam::on_step(&path, step, || std::process::exit(81));
        let chain = if std::env::var("PAYMENT_RECOVERY_TESTNET").unwrap() == "true" {
            Caip2::Testnet
        } else {
            Caip2::Mainnet
        };
        queue(&mut store, chain).unwrap();
        panic!("the selected persistence boundary exits");
    }
    for (chain, step) in [Caip2::Mainnet, Caip2::Testnet]
        .into_iter()
        .flat_map(|chain| ["temporary", "rename", "file", "directory"].map(|step| (chain, step)))
    {
        let chain_label = if chain.is_mainnet() {
            "mainnet"
        } else {
            "testnet"
        };
        let path = fixture.home().join(format!("{chain_label}-{step}.toml"));
        let store = PendingApprovalStore::open(path.clone()).unwrap();
        store.image.persist(&store.path).unwrap();
        drop(store);
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact").arg("approval::store::recovery::tests::payment_recovery_process_exit_preserves_atomic_pair")
            .env("PAYMENT_RECOVERY_CHILD_PATH", &path).env("PAYMENT_RECOVERY_CRASH", step)
            .env("PAYMENT_RECOVERY_TESTNET", (!chain.is_mainnet()).to_string())
            .output().unwrap();
        assert_eq!(child.status.code(), Some(81), "child reaches {step}");
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let old_or_new = if step == "temporary" { 0 } else { 1 };
        assert_eq!(store.len(), old_or_new, "payload at {step}");
        assert_eq!(
            store.image.payment_recovery.len(),
            old_or_new,
            "binding at {step}"
        );
        let original_nonce = store
            .image
            .payment_recovery
            .first()
            .map(|b| b.nonce.clone());
        let recovered = queue(&mut store, chain).unwrap();
        if let Some(nonce) = original_nonce {
            assert_eq!(recovered.approval_nonce, nonce, "post-rename recovery");
        }
        drop(store);
        let store = PendingApprovalStore::open(path).unwrap();
        assert_eq!(store.len(), 1);
        assert_eq!(store.image.payment_recovery.len(), 1);
        assert_eq!(
            store.image.payment_recovery[0].key.version,
            Some(RECOVERY_KEY_VERSION)
        );
        assert_eq!(store.image.payment_recovery[0].key.chain, chain);
        assert_eq!(
            store.image.payment_recovery[0].key.protections,
            Some(ProtectionSetting::MainnetEquivalent)
        );
    }
}

#[test]
#[serial_test::serial]
fn payment_recovery_terminal_writers_and_backward_clock_refuse() {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    for mode in [
        "expired",
        "rejected",
        "consumed",
        "collected",
        "attest-expired",
    ] {
        let path = fixture.home().join(format!("{mode}.toml"));
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let first = queue(&mut store, &policy, START).unwrap();
        match mode {
            "expired" => assert!(matches!(
                queue(&mut store, &policy, END),
                Err(ApprovalError::Expired)
            )),
            "attest-expired" => assert!(matches!(
                store.record_attestation_at(
                    &first.approval_nonce,
                    [9; 32],
                    AttestedApprover::Local,
                    END
                ),
                Err(ApprovalError::Expired)
            )),
            "rejected" => {
                store.reject(&first.approval_nonce, START + 1, 300).unwrap();
            }
            "consumed" => {
                store
                    .consume(
                        &first.approval_nonce,
                        &"ab".repeat(32),
                        ConsumedOutcome::Unknown,
                    )
                    .unwrap();
                store.allow_collection_with(|_| true);
                assert_eq!(store.gc_expired_and_consumed(START + 1).unwrap(), 1);
            }
            "collected" => {
                store.remove(&first.approval_nonce).unwrap();
            }
            _ => unreachable!(),
        }
        drop(store);
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let before = std::fs::read(&path).unwrap();
        let retry = queue(&mut store, &policy, START);
        assert!(
            retry.is_err(),
            "{mode}: terminal retry never queues a replacement"
        );
        let check = store.check_payment_recovery(&first.approval_nonce);
        assert!(check.is_err(), "{mode}: read-only status remains terminal");
        for error in [retry.unwrap_err(), check.unwrap_err()] {
            assert!(
                match mode {
                    "rejected" => matches!(error, ApprovalError::Rejected(_)),
                    "consumed" => matches!(error, ApprovalError::Consumed),
                    _ => matches!(error, ApprovalError::Expired),
                },
                "{mode}: {error:?}"
            );
        }
        assert_eq!(store.image.payment_recovery.len(), 1);
        assert_eq!(store.image.payment_recovery[0].nonce, first.approval_nonce);
        assert_eq!(store.image.payment_recovery[0].expires, END);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        // Every ordinary writer carries the binding into its replacement.
        let mut unrelated = first.clone();
        unrelated.approval_nonce = "unrelated00000000000000".to_owned();
        store.insert(unrelated, START).unwrap();
        store.gc_expired(END).unwrap();
        drop(store);
        let store = PendingApprovalStore::open(path).unwrap();
        assert_eq!(
            store.image.payment_recovery.len(),
            1,
            "{mode}: binding survives writers"
        );
        assert!(store.get(&first.approval_nonce).is_none());
        assert!(store.check_payment_recovery(&first.approval_nonce).is_err());
    }
}

#[test]
#[serial_test::serial]
fn payment_recovery_attestation_checks_recorded_expiry() {
    use crate::approval::{attest, user_id::ApproverIdentity};
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let now = crate::timefmt::now_unix_ms().unwrap();
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let entry = store
        .recover_payment(
            recovery_context(
                "recovery",
                Caip2::Mainnet,
                None,
                &policy,
                Some(([7; 16], now + 120_000)),
            ),
            &envelope(),
            "1000".to_owned(),
            now,
            now + 60_000,
            now,
            &ApprovalRequest::new("review".to_owned(), 60),
            SubjectKind::EnvelopeText,
        )
        .unwrap();
    let identity = ApproverIdentity::OsUid("1000".to_owned());
    assert!(attest::load_and_validate_entry(&store, &entry.approval_nonce, &identity, &[]).is_ok());
    let (approver, receipt) = presence_approver_and_receipt(fixture.presence(&entry, &policy));
    assert!(matches!(
        store.record_protected_attestation_at(
            &entry.approval_nonce,
            [9; 32],
            approver,
            receipt,
            None,
            now + 60_000
        ),
        Err(ApprovalError::Expired)
    ));
    drop(store);
    let store = PendingApprovalStore::open(path).unwrap();
    let loaded = attest::load_and_validate_entry(&store, &entry.approval_nonce, &identity, &[]);
    assert!(
        loaded.is_err(),
        "attestation load refuses recorded expiry despite earlier clock"
    );
    assert_eq!(loaded.unwrap_err().code(), "approval.expired");
    let checked = attest::refuse_unless_still_pending(&store, &entry, now);
    assert!(
        checked.is_err(),
        "final pending recheck refuses recorded expiry despite earlier clock"
    );
    assert_eq!(checked.unwrap_err().code(), "approval.expired");
}

#[test]
#[serial_test::serial]
fn payment_recovery_schema_refuses_ambiguous_or_missing_facts() {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    queue(&mut store, &policy, START).unwrap();
    drop(store);
    let original = std::fs::read_to_string(&path).unwrap();
    for case in [
        "duplicate_entry",
        "missing_expires",
        "invalid_nonce",
        "short_operation_id",
        "retain_before_expires",
        "duplicate_key",
        "duplicate_nonce",
    ] {
        let mut file: toml::Value = toml::from_str(&original).unwrap();
        match case {
            "duplicate_entry" => {
                let duplicate = file["payment_recovery"][0].clone();
                file["payment_recovery"]
                    .as_array_mut()
                    .unwrap()
                    .push(duplicate);
            }
            "missing_expires" => {
                file["payment_recovery"][0]
                    .as_table_mut()
                    .unwrap()
                    .remove("expires");
            }
            "invalid_nonce" => file["payment_recovery"][0]["nonce"] = "bad".into(),
            "short_operation_id" => {
                file["payment_recovery"][0]["key"]["operation"] = toml::Value::Array(vec![0.into()])
            }
            "retain_before_expires" => {
                file["payment_recovery"][0]["retain_until"] = (START as i64).into()
            }
            "duplicate_key" => {
                let mut duplicate = file["payment_recovery"][0].clone();
                duplicate["nonce"] = "B".repeat(22).into();
                file["payment_recovery"]
                    .as_array_mut()
                    .unwrap()
                    .push(duplicate);
                let mut payload = file["pending"][0].clone();
                payload["approval_nonce"] = "B".repeat(22).into();
                file["pending"].as_array_mut().unwrap().push(payload);
            }
            "duplicate_nonce" => {
                let mut duplicate = file["payment_recovery"][0].clone();
                duplicate["key"]["profile"] = "another".into();
                file["payment_recovery"]
                    .as_array_mut()
                    .unwrap()
                    .push(duplicate);
            }
            _ => unreachable!(),
        }
        std::fs::write(&path, toml::to_string(&file).unwrap()).unwrap();
        assert!(
            matches!(
                PendingApprovalStore::open(path.clone()),
                Err(ApprovalError::InvalidEntry { .. })
            ),
            "schema case {case}"
        );
    }
}

/// A binding whose created, expires, or subject link to its payload fails,
/// or whose active payload is missing, opens with the store. Only its own
/// payment refuses; listing, rejection, collection, and other approvals work.
#[test]
#[serial_test::serial]
fn payment_recovery_link_failure_refuses_only_its_payment() {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let first = queue(&mut store, &policy, START).unwrap();
    drop(store);
    let original = std::fs::read_to_string(&path).unwrap();
    for case in ["created", "expires", "subject", "missing payload"] {
        let mut file: toml::Value = toml::from_str(&original).unwrap();
        match case {
            "created" => file["payment_recovery"][0]["created"] = (START as i64 + 1).into(),
            "expires" => file["payment_recovery"][0]["expires"] = (END as i64 + 1).into(),
            "subject" => file["payment_recovery"][0]["key"]["subject"][0] = 44.into(),
            "missing payload" => file["pending"].as_array_mut().unwrap().clear(),
            _ => unreachable!(),
        }
        std::fs::write(&path, toml::to_string(&file).unwrap()).unwrap();
        let mut store = PendingApprovalStore::open(path.clone())
            .unwrap_or_else(|e| panic!("{case}: the store opens despite one broken link: {e}"));
        let before = std::fs::read(&path).unwrap();
        assert!(
            matches!(
                store.recovery_requirements(&first.approval_nonce),
                Err(ApprovalError::RecoveryInconsistent)
            ),
            "{case}: origin refuses the broken link"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(
            matches!(
                store.check_payment_recovery(&first.approval_nonce),
                Err(ApprovalError::RecoveryInconsistent)
            ),
            "{case}: use refuses"
        );
        if case != "subject" {
            assert!(
                matches!(
                    queue(&mut store, &policy, START),
                    Err(ApprovalError::RecoveryInconsistent)
                ),
                "{case}: retry refuses"
            );
        }
        let listed = store.snapshot(START).len();
        assert_eq!(listed, store.len(), "{case}: list");
        const UNRELATED: &str = "unrelated0000000000000";
        let mut unrelated = first.clone();
        unrelated.approval_nonce = UNRELATED.to_owned();
        store.insert(unrelated, START).unwrap();
        store.check_payment_recovery(UNRELATED).unwrap();
        if case != "missing payload" {
            store.reject(&first.approval_nonce, START + 1, 300).unwrap();
        }
        store.gc_expired(START + 2).unwrap();
        drop(store);
        let store = PendingApprovalStore::open(path.clone())
            .unwrap_or_else(|e| panic!("{case}: the store reopens after its writers: {e}"));
        assert!(
            store.get(UNRELATED).is_some(),
            "{case}: other approvals persist"
        );
    }
}

/// The clock-aware check persists an observed expiry before it refuses, keeps
/// recorded terminal states under an earlier clock, refuses a broken link
/// before any write, and passes unindexed entries unchanged.
#[test]
#[serial_test::serial]
fn payment_recovery_check_at_persists_expiry_and_keeps_terminal_state() {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    for case in ["expired", "rejected", "broken link"] {
        let path = fixture.home().join(format!("check-at-{case}.toml"));
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let first = queue(&mut store, &policy, START).unwrap();
        let live = std::fs::read(&path).unwrap();
        store
            .check_payment_recovery_at(&first.approval_nonce, END - 1)
            .unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            live,
            "a live check writes nothing"
        );
        match case {
            "expired" => assert!(matches!(
                store.check_payment_recovery_at(&first.approval_nonce, END),
                Err(ApprovalError::Expired)
            )),
            "rejected" => {
                store.reject(&first.approval_nonce, START + 1, 300).unwrap();
            }
            "broken link" => {
                let mut file: toml::Value =
                    toml::from_str(&String::from_utf8(live).unwrap()).unwrap();
                file["payment_recovery"][0]["created"] = (START as i64 + 1).into();
                std::fs::write(&path, toml::to_string(&file).unwrap()).unwrap();
            }
            _ => unreachable!(),
        }
        drop(store);
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let stored = std::fs::read(&path).unwrap();
        for now in [START, END] {
            let error = store
                .check_payment_recovery_at(&first.approval_nonce, now)
                .unwrap_err();
            assert!(
                match case {
                    "expired" => matches!(error, ApprovalError::Expired),
                    "rejected" => matches!(error, ApprovalError::Rejected(_)),
                    _ => matches!(error, ApprovalError::RecoveryInconsistent),
                },
                "{case} at {now}: {error:?}"
            );
        }
        if case == "expired" {
            assert!(
                matches!(
                    store.check_payment_recovery(&first.approval_nonce),
                    Err(ApprovalError::Expired)
                ),
                "the observed expiry persists"
            );
        }
        if case == "broken link" {
            assert_eq!(
                std::fs::read(&path).unwrap(),
                stored,
                "a broken link refuses before any write"
            );
        }
        const UNRELATED: &str = "unrelated0000000000000";
        let mut unrelated = first.clone();
        unrelated.approval_nonce = UNRELATED.to_owned();
        store.insert(unrelated, START).unwrap();
        store.check_payment_recovery_at(UNRELATED, END + 1).unwrap();
    }
}

/// The writers of a recovery binding change the memory only with the file.
#[test]
#[serial_test::serial]
fn memory_follows_the_disk_in_the_recovery_writers() {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    assert_memory_follows_disk(
        "recover_payment",
        |_| {},
        |store| queue(store, &policy, START),
    );
    assert_memory_follows_disk(
        "bind_payment",
        |_| {},
        |store| {
            store.bind_payment(
                recovery_context(
                    "recovery",
                    Caip2::Mainnet,
                    None,
                    &policy,
                    Some(([7; 16], RETAIN)),
                ),
                payment_entry(START, END, None),
                START,
            )
        },
    );
    let nonce = std::cell::RefCell::new(String::new());
    assert_memory_follows_disk(
        "check_payment_recovery_at",
        |store| *nonce.borrow_mut() = queue(store, &policy, START).unwrap().approval_nonce,
        |store| match store.check_payment_recovery_at(&nonce.borrow(), END) {
            // The write that records the expiry succeeded.
            Err(ApprovalError::Expired) => Ok(()),
            other => other,
        },
    );
}

/// A queue call with an explicit chain, operation, and interval.
fn queue_with(
    store: &mut PendingApprovalStore,
    policy: &VerifiedPolicy,
    chain: Caip2,
    operation: Option<([u8; 16], u64)>,
    (created, expires, now): (u64, u64, u64),
) -> Result<PendingApproval, ApprovalError> {
    store.recover_payment(
        recovery_context("recovery", chain, None, policy, operation),
        &envelope(),
        "1000".to_owned(),
        created,
        expires,
        now,
        &ApprovalRequest::new("review".to_owned(), 600),
        SubjectKind::EnvelopeText,
    )
}

/// Selection names the cutoff only while the rejection is retained. At the
/// cutoff, queuing a fresh approval removes the old binding and rejection.
#[test]
#[serial_test::serial]
fn payment_recovery_standard_testnet_retry_after_retention_gets_fresh_consent() {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let first = queue_with(
        &mut store,
        &policy,
        Caip2::Testnet,
        None,
        (START, END, START),
    )
    .unwrap();
    store.reject(&first.approval_nonce, START, 1).unwrap();
    let context = recovery_context("recovery", Caip2::Testnet, None, &policy, None);
    for now in [END - 1, END, END + 1] {
        let error = store
            .select_payment_recovery(
                context,
                &envelope(),
                (START, END),
                SubjectKind::EnvelopeText,
                now,
            )
            .unwrap_err();
        let ApprovalError::Rejected(payment) = error else {
            panic!("{error:?}")
        };
        assert_eq!(payment, (now < END).then_some(PaymentRejection::Until(END)));
    }
    drop(store);
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let retry = queue_with(
        &mut store,
        &policy,
        Caip2::Testnet,
        None,
        (END, END + 1_001, END),
    );
    let fresh = retry.expect("retry after retention end gets fresh consent");
    assert_ne!(fresh.approval_nonce, first.approval_nonce);
    drop(store);
    let store = PendingApprovalStore::open(path).unwrap();
    assert!(
        store.get(&first.approval_nonce).is_none(),
        "the rejected entry should have been collected"
    );
    assert_eq!(store.len(), 1);
    assert_eq!(store.image.payment_recovery.len(), 1);
    assert_eq!(store.image.payment_recovery[0].nonce, fresh.approval_nonce);
}

#[test]
#[serial_test::serial]
fn recovery_capacity_prunes_expired_payloads_without_evidence() {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let first = queue_with(
        &mut store,
        &policy,
        Caip2::Testnet,
        None,
        (START, END, START),
    )
    .unwrap();
    fill_entries_to(&mut store, super::super::MAX_PENDING_APPROVALS, &first);
    store.image.persist(&store.path).unwrap();
    queue_with(
        &mut store,
        &policy,
        Caip2::Testnet,
        None,
        (END, END + 1000, END),
    )
    .unwrap();
    assert_eq!(store.image.retained_count(), 1);
    drop(store);
    assert_eq!(PendingApprovalStore::open(path).unwrap().len(), 1);
}

#[test]
#[serial_test::serial]
fn recovery_collection_grants_bind_the_consumed_snapshot() {
    let fixture = ProtectedConsentFixture::new("recovery-grants");
    let policy = fixture.current_policy();
    for full in [false, true] {
        let mut store =
            PendingApprovalStore::open(fixture.home().join(format!("grants-{full}.toml"))).unwrap();
        let first = queue_with(
            &mut store,
            &policy,
            Caip2::Testnet,
            None,
            (START, END, START),
        )
        .unwrap();
        store.allow_collection_with(|_| true);
        store
            .consume(
                &first.approval_nonce,
                &"ab".repeat(32),
                ConsumedOutcome::Unknown,
            )
            .unwrap();
        if full {
            let template = store.image.entries[0].clone();
            fill_entries_to(&mut store, super::super::MAX_PENDING_APPROVALS, &template);
            store.image.persist(&store.path).unwrap();
        }
        let before = std::fs::read(&store.path).unwrap();
        let result = queue_with(
            &mut store,
            &policy,
            Caip2::Testnet,
            None,
            (END, END + 1000, END),
        );
        if full {
            assert!(
                matches!(result, Err(ApprovalError::PendingStoreFull { .. })),
                "pre-consume grants cannot project capacity"
            );
            assert_eq!(std::fs::read(&store.path).unwrap(), before);
        } else {
            assert!(result.is_ok());
            assert_eq!(store.len(), 2, "bound insertion retains the spent payload");
        }
        assert!(store.get(&first.approval_nonce).is_some());
        store.allow_collection_with(|_| true);
        if full {
            queue_with(
                &mut store,
                &policy,
                Caip2::Testnet,
                None,
                (END, END + 1000, END),
            )
            .unwrap();
            assert_eq!(
                store.len(),
                1,
                "fresh evidence projects and prunes the same rows"
            );
        } else {
            assert_eq!(store.gc_expired(END).unwrap(), 1);
        }
        assert!(
            !store
                .image
                .collection_evidence
                .contains_key(&first.approval_nonce)
        );
    }
}

#[test]
#[serial_test::serial]
fn terminal_refusals_keep_recovery_disposition() {
    let fixture = ProtectedConsentFixture::new("terminal-recovery");
    let policy = fixture.current_policy();
    for first_outcome in [
        Some(ConsumedOutcome::Unknown),
        Some(ConsumedOutcome::Confirmed),
        None,
    ] {
        let consumed = first_outcome.is_some();
        let path = fixture
            .home()
            .join(format!("terminal-{first_outcome:?}.toml"));
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let first = queue(&mut store, &policy, START).unwrap();
        let nonce = &first.approval_nonce;
        if let Some(outcome) = first_outcome {
            store.consume(nonce, &"ab".repeat(32), outcome).unwrap();
        } else {
            store.reject(nonce, START + 1, 300).unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        if let Some(outcome) = first_outcome {
            assert!(!store.reject(nonce, END + 1, 300).unwrap());
            assert!(!store.consume(nonce, &"ab".repeat(32), outcome).unwrap());
            assert!(matches!(
                store.consume(nonce, &"cd".repeat(32), ConsumedOutcome::Unknown),
                Err(ApprovalError::InvalidEntry { .. })
            ));
            let changed = match outcome {
                ConsumedOutcome::Unknown => ConsumedOutcome::Confirmed,
                ConsumedOutcome::Confirmed => ConsumedOutcome::Unknown,
            };
            for call in [
                PendingApprovalStore::consume,
                PendingApprovalStore::record_sent_consumption,
            ] {
                assert!(matches!(
                    call(&mut store, nonce, &"ab".repeat(32), changed),
                    Err(ApprovalError::InvalidEntry { .. })
                ));
                assert_eq!(std::fs::read(&path).unwrap(), before);
                assert_eq!(
                    store.image.payment_recovery[0].disposition,
                    Disposition::Consumed
                );
            }
        } else {
            for call in [
                PendingApprovalStore::consume,
                PendingApprovalStore::record_sent_consumption,
            ] {
                assert!(matches!(
                    call(
                        &mut store,
                        nonce,
                        &"ab".repeat(32),
                        ConsumedOutcome::Unknown
                    ),
                    Err(ApprovalError::InvalidEntry { .. })
                ));
            }
        }
        assert_eq!(std::fs::read(&path).unwrap(), before);
        drop(store);
        let store = PendingApprovalStore::open(path).unwrap();
        assert_eq!(
            store.image.payment_recovery[0].disposition,
            if consumed {
                Disposition::Consumed
            } else {
                Disposition::Rejected
            }
        );
    }
}

#[test]
#[serial_test::serial]
fn bound_recovery_does_not_transfer_collection_grants() {
    let fixture = ProtectedConsentFixture::new("bound-invalidation");
    let policy = fixture.current_policy();
    let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
    let entry = payment_entry(START, END, None);
    let nonce = entry.approval_nonce.clone();
    // An absent payload leaves this seeded stale grant outside the pruning loop.
    store
        .image
        .collection_evidence
        .insert(nonce.clone(), toml::to_string(&entry).unwrap());
    assert!(store.get(&nonce).is_none());
    assert!(store.image.collection_evidence.contains_key(&nonce));
    let bound = store
        .bind_payment(
            recovery_context("recovery", Caip2::Testnet, None, &policy, None),
            entry,
            START,
        )
        .unwrap();
    assert_eq!(bound.approval_nonce, nonce);
    assert!(store.get(&nonce).is_some());
    assert!(store.has_recovery_binding(&nonce));
    assert!(!store.image.collection_evidence.contains_key(&nonce));
}

/// A rejected unlinked testnet binding whose tombstone outlives its retention
/// meets a retry at the retention end. A full store refuses the retry without a
/// write, so the old binding stays; with one free slot, a process exit after
/// the durable write leaves the fresh consent. Neither case leaves zero
/// bindings.
#[test]
#[serial_test::serial]
fn payment_recovery_capacity_refusal_keeps_old_binding_or_fresh_consent() {
    use super::super::persist_test_seam::{self, Step};
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    if let Ok(path) = std::env::var("PAYMENT_RECOVERY_CAPACITY_PATH") {
        let path = std::path::PathBuf::from(path);
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        persist_test_seam::on_step(&path, Step::DirectorySynced, || std::process::exit(81));
        let retry = queue_with(
            &mut store,
            &policy,
            Caip2::Testnet,
            None,
            (END, END + 1_001, END),
        );
        assert!(
            matches!(retry, Err(ApprovalError::PendingStoreFull { .. })),
            "a retry that writes exits at the durable write: {retry:?}"
        );
        std::process::exit(82);
    }
    for (case, free) in [("full", 0), ("one free slot", 1)] {
        let path = fixture.home().join(format!("capacity-{free}.toml"));
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let first = queue_with(
            &mut store,
            &policy,
            Caip2::Testnet,
            None,
            (START, END, START),
        )
        .unwrap();
        store
            .reject(&first.approval_nonce, START + 1, RETAIN - START)
            .unwrap();
        let mut template = first.clone();
        template.expires_at_unix_ms = RETAIN;
        fill_entries_to(
            &mut store,
            super::super::MAX_PENDING_APPROVALS - free,
            &template,
        );
        store.image.persist(&store.path).unwrap();
        drop(store);
        let before = std::fs::read(&path).unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("approval::store::recovery::tests::payment_recovery_capacity_refusal_keeps_old_binding_or_fresh_consent")
            .env("PAYMENT_RECOVERY_CAPACITY_PATH", &path)
            .output()
            .unwrap();
        let code = child.status.code();
        assert!(
            matches!(code, Some(81 | 82)),
            "{case}: child reaches the durable write or the refusal: {} {}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        let store = PendingApprovalStore::open(path.clone()).unwrap();
        assert_eq!(
            store.image.payment_recovery.len(),
            1,
            "{case}: the old binding or the fresh consent survives; child exit {code:?}"
        );
        let survivor = &store.image.payment_recovery[0].nonce;
        if free == 0 {
            assert_eq!(code, Some(82), "{case}: the refusal writes nothing");
            assert_eq!(survivor, &first.approval_nonce, "{case}: old binding");
            assert_eq!(std::fs::read(&path).unwrap(), before, "{case}: file bytes");
        } else {
            assert_eq!(
                code,
                Some(81),
                "{case}: the retry reaches the durable write"
            );
            assert_ne!(survivor, &first.approval_nonce, "{case}: fresh binding");
            assert!(store.get(survivor).is_some(), "{case}: fresh payload");
        }
    }
}

/// An active binding refuses a retry whose clock precedes the binding's
/// creation, and a retry whose own captured end has passed.
#[test]
#[serial_test::serial]
fn payment_recovery_retry_interval_refuses_on_reuse() {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
    let operation = Some(([7; 16], RETAIN));
    queue_with(
        &mut store,
        &policy,
        Caip2::Mainnet,
        operation,
        (START, END, START),
    )
    .unwrap();
    let before = START - 1;
    assert!(
        matches!(
            queue_with(
                &mut store,
                &policy,
                Caip2::Mainnet,
                operation,
                (before, before + 1_001, before)
            ),
            Err(ApprovalError::Expired)
        ),
        "a clock before the binding's creation"
    );
    assert!(
        matches!(
            queue_with(
                &mut store,
                &policy,
                Caip2::Mainnet,
                operation,
                (START, START + 100, START + 100)
            ),
            Err(ApprovalError::Expired)
        ),
        "the retry's own end has passed"
    );
    assert_eq!(store.image.payment_recovery.len(), 1);
    assert_eq!(store.len(), 1);
}

/// Collecting a rejected payload keeps the binding's rejection: a retry and
/// the read-only check still answer `Rejected`.
#[test]
#[serial_test::serial]
fn payment_recovery_remove_after_reject_keeps_rejection() {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let first = queue(&mut store, &policy, START).unwrap();
    store.reject(&first.approval_nonce, START + 1, 300).unwrap();
    assert!(store.remove(&first.approval_nonce).unwrap());
    drop(store);
    let mut store = PendingApprovalStore::open(path).unwrap();
    assert!(store.get(&first.approval_nonce).is_none());
    assert!(
        matches!(
            queue(&mut store, &policy, START + 2),
            Err(ApprovalError::Rejected(_))
        ),
        "removal keeps the terminal rejection"
    );
    assert!(matches!(
        store.check_payment_recovery(&first.approval_nonce),
        Err(ApprovalError::Rejected(None))
    ));
}

/// Removing a nonce whose payload is gone answers `false` and still closes its
/// active binding on disk. A second removal changes and writes nothing.
#[test]
#[serial_test::serial]
fn payment_recovery_remove_without_entry_closes_the_binding() {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let nonce = queue(&mut store, &policy, START).unwrap().approval_nonce;
    store.image.entries.clear();
    store.image.persist(&store.path).unwrap();
    assert!(!store.remove(&nonce).unwrap());
    drop(store);
    let mut store = PendingApprovalStore::open(path).unwrap();
    assert_eq!(
        store.image.payment_recovery[0].disposition,
        Disposition::Collected
    );
    let (removed, persists) = persists_during(|| store.remove(&nonce).unwrap());
    assert_eq!((removed, persists), (false, 0));
}

#[test]
#[serial_test::serial]
fn payment_recovery_survives_unrelated_inbox_writers() {
    use super::super::{AssertionInput, RegistrationInput};
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let legacy_path = fixture.home().join("legacy.toml");
    std::fs::write(
        &legacy_path,
        include_str!("../../inbox_vectors/base_inbox.toml"),
    )
    .unwrap();
    let legacy = PendingApprovalStore::open(legacy_path).unwrap();
    assert_eq!(
        legacy.len(),
        40,
        "base_inbox.toml fixture entries remain readable"
    );
    assert!(
        legacy.image.payment_recovery.is_empty(),
        "legacy entries gain no guessed binding"
    );
    let entries: Vec<_> = [34, 35, 24, 30]
        .into_iter()
        .map(|index| {
            legacy
                .get(&format!("baseinboxnonce{index:08}"))
                .unwrap()
                .clone()
        })
        .collect();
    drop(legacy);
    let now = crate::timefmt::now_unix_ms().unwrap();
    let path = fixture.home().join("mixed.toml");
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    let original = store
        .recover_payment(
            recovery_context(
                "recovery",
                Caip2::Mainnet,
                None,
                &policy,
                Some(([7; 16], now + 120_000)),
            ),
            &envelope(),
            "1000".to_owned(),
            now,
            now + 60_000,
            now,
            &ApprovalRequest::new("review".to_owned(), 60),
            SubjectKind::EnvelopeText,
        )
        .unwrap();
    let binding = serde_json::to_value(&store.image.payment_recovery).unwrap();
    for (writer, mut entry) in entries.into_iter().enumerate() {
        entry.created_at_unix_ms = now;
        entry.expires_at_unix_ms = now + 120_000;
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, now).unwrap();
        match writer {
            0 => store
                .record_passkey_assertion(
                    &nonce,
                    AssertionInput {
                        credential_id: vec![0xAB; 32],
                        authenticator_data: vec![0xCD; 37],
                        client_data_json: vec![0xEF; 50],
                        signature_compact: vec![0x30; 64],
                    },
                )
                .unwrap(),
            1 => {
                let mut public_key = vec![0; 65];
                public_key[0] = 4;
                let input = RegistrationInput::new(
                    vec![0xAB; 32],
                    public_key,
                    None,
                    vec!["internal".to_owned()],
                )
                .unwrap();
                store.record_passkey_registration(&nonce, input).unwrap();
            }
            2 => store
                .record_trustline_clawback_opt_in_attestation(
                    &nonce,
                    [9; 32],
                    AttestedApprover::Local,
                )
                .unwrap(),
            3 => store
                .record_rule_proposal_attestation(&nonce, [9; 32], AttestedApprover::Local)
                .unwrap(),
            _ => unreachable!(),
        }
        drop(store);
        store = PendingApprovalStore::open(path.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(&store.image.payment_recovery).unwrap(),
            binding,
            "writer {writer}: unrelated writer keeps recovery binding"
        );
        assert_eq!(
            serde_json::to_value(store.get(&original.approval_nonce).unwrap()).unwrap(),
            serde_json::to_value(&original).unwrap(),
            "writer {writer}: original payment consent stays unchanged"
        );
    }
}

/// A built payment entry binds with its own nonce and signed interval, so
/// the recovery path later reuses exactly that entry. A second entry for the
/// same key refuses while the first binding is retained, and nothing changes.
#[test]
#[serial_test::serial]
fn payment_binding_of_a_built_entry_keeps_one_entry_per_key() {
    let fixture = ProtectedConsentFixture::new("recovery");
    let policy = fixture.current_policy();
    let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
    let context = recovery_context(
        "recovery",
        Caip2::Mainnet,
        None,
        &policy,
        Some(([7; 16], RETAIN)),
    );
    let built = || payment_entry(START, END, Some("review"));
    let entry = built();
    let elapsed = store.bind_payment(context, entry.clone(), END);
    assert!(
        matches!(elapsed, Err(ApprovalError::Expired)),
        "an entry whose signed interval has ended refuses, as recovery does: {elapsed:?}"
    );
    assert!(store.image.payment_recovery.is_empty() && store.snapshot(START).is_empty());
    let bound = store.bind_payment(context, entry.clone(), START).unwrap();
    assert_eq!(bound.approval_nonce, entry.approval_nonce);
    store.check_payment_recovery(&entry.approval_nonce).unwrap();
    let reused = queue(&mut store, &policy, START).unwrap();
    assert_eq!(
        reused.approval_nonce, entry.approval_nonce,
        "recovery reuses the bound entry"
    );
    let before = serde_json::to_value(&store.image.payment_recovery).unwrap();
    let refused = store.bind_payment(context, built(), START + 1);
    assert!(
        matches!(refused, Err(ApprovalError::RecoveryInconsistent)),
        "a retained binding refuses a second entry: {refused:?}"
    );
    assert_eq!(
        serde_json::to_value(&store.image.payment_recovery).unwrap(),
        before
    );
    assert_eq!(store.snapshot(START + 1).len(), 1);
}

#[test]
#[serial_test::serial]
fn protected_testnet_sac_recovery_retains_protection_and_context() {
    use crate::approval::IntentAsset;
    let fixture = ProtectedConsentFixture::new("protected-sac-recovery");
    let policy = fixture.current_policy();
    let (envelope, sac) = sac_testnet_native_sample();
    let envelope = &envelope;
    let sac = &sac;
    let protected = recovery_context(
        "protected-sac-recovery",
        Caip2::Testnet,
        Some(ProtectionSetting::MainnetEquivalent),
        &policy,
        Some(([7; 16], RETAIN)),
    );
    let request = ApprovalRequest::new("review".into(), 600).with_reason("review".into());
    let path = fixture.store_path();
    let mut store = PendingApprovalStore::open(path.clone()).unwrap();

    // Protected testnet requires an operation ID before inserting or selecting.
    let no_operation = PaymentRecoveryContext {
        operation: None,
        ..protected
    };
    assert!(matches!(
        store.recover_payment_with_context(
            no_operation,
            envelope,
            "1000".into(),
            START,
            END,
            START,
            &request,
            SubjectKind::EnvelopeText,
            Some(sac),
        ),
        Err(ApprovalError::InvalidEntry { .. })
    ));

    let first = store
        .recover_payment_with_context(
            protected,
            envelope,
            "1000".into(),
            START,
            END,
            START + 25,
            &request,
            SubjectKind::EnvelopeText,
            Some(sac),
        )
        .unwrap();
    let wire = std::fs::read(&path).unwrap();
    drop(store);

    let mut store = PendingApprovalStore::open(path.clone()).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), wire, "open is read-only");
    let binding = &store.image.payment_recovery[0];
    assert_eq!(binding.key.version, Some(RECOVERY_KEY_VERSION));
    assert_eq!(
        binding.key.protections,
        Some(ProtectionSetting::MainnetEquivalent)
    );
    assert_eq!(binding.key.chain, Caip2::Testnet);
    assert_eq!(binding.key.operation, Some([7; 16]));
    assert_eq!(
        (binding.created, binding.expires, binding.retain_until),
        (START, END, RETAIN)
    );

    let reused = store
        .recover_payment_with_context(
            protected,
            envelope,
            "1001".into(),
            START + 50,
            END + 50,
            START + 50,
            &request,
            SubjectKind::EnvelopeText,
            Some(sac),
        )
        .unwrap();
    assert_eq!(reused.approval_nonce, first.approval_nonce);
    assert_eq!(std::fs::read(&path).unwrap(), wire, "retry is read-only");

    let selected = store
        .select_payment_recovery(
            protected,
            envelope,
            (START, RETAIN),
            SubjectKind::EnvelopeText,
            START + 50,
        )
        .unwrap()
        .unwrap();
    assert_eq!(selected.approval_nonce, first.approval_nonce);
    assert_eq!(std::fs::read(&path).unwrap(), wire);

    // Standard setting on the same identity refuses on both recovery and selection.
    let standard = PaymentRecoveryContext {
        requirements: ProtectionRequirements::derive(
            Caip2::Testnet,
            Some(ProtectionSetting::Standard),
        )
        .unwrap(),
        ..protected
    };
    assert!(matches!(
        store.recover_payment_with_context(
            standard,
            envelope,
            "1000".into(),
            START,
            END,
            START + 50,
            &request,
            SubjectKind::EnvelopeText,
            Some(sac),
        ),
        Err(ApprovalError::RecoveryInconsistent)
    ));
    assert!(matches!(
        store.select_payment_recovery(
            standard,
            envelope,
            (START, RETAIN),
            SubjectKind::EnvelopeText,
            START + 50,
        ),
        Err(ApprovalError::RecoveryInconsistent)
    ));

    // Omitting SAC context or presenting a wrong SAC chain/asset refuses.
    assert!(matches!(
        store.recover_payment(
            protected,
            envelope,
            "1000".into(),
            START,
            END,
            START + 50,
            &request,
            SubjectKind::EnvelopeText,
        ),
        Err(ApprovalError::RecoveryInconsistent)
    ));
    let wrong_chain =
        crate::sac_payment::SacPaymentContext::new(Caip2::Mainnet, IntentAsset::Native).unwrap();
    assert!(matches!(
        store.recover_payment_with_context(
            protected,
            envelope,
            "1000".into(),
            START,
            END,
            START + 50,
            &request,
            SubjectKind::EnvelopeText,
            Some(&wrong_chain),
        ),
        Err(ApprovalError::RecoveryInconsistent)
    ));
    let wrong_asset = wrong_asset_sac_context();
    assert!(matches!(
        store.recover_payment_with_context(
            protected,
            envelope,
            "1000".into(),
            START,
            END,
            START + 50,
            &request,
            SubjectKind::EnvelopeText,
            Some(&wrong_asset),
        ),
        Err(ApprovalError::RecoveryInconsistent)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), wire);
}

#[test]
#[serial_test::serial]
fn broken_recovery_links_refuse_every_consumer() {
    use crate::approval::attest::{
        ConsentAudit, ConsentAuthorization, Surface, attest_and_persist, load_and_validate_entry,
        refuse_unless_still_pending,
    };
    use crate::approval::protected_fixtures::ATTESTATION_KEY;
    use crate::approval::subject::approval_subject_classic;
    use crate::approval::user_id::ApproverIdentity;
    use crate::approval::witness::{ApprovalExpectation, ApprovedKind, verify_approval};

    // Part 1: load_and_validate_entry and refuse_unless_still_pending on a valid
    // on-disk store whose recovery binding link is broken.
    let pending_fixture = ProtectedConsentFixture::new("broken-link-pending");
    let pending_policy = pending_fixture.current_policy();
    let now = crate::timefmt::now_unix_ms().unwrap();
    let created = now - 1_000;
    let expires = now + 60_000;
    let retain = now + 120_000;
    let uid = crate::approval::process_uid_for_attestation().unwrap();
    let identity = ApproverIdentity::OsUid(uid.clone());
    let pending_path = pending_fixture.store_path();
    let protected_ctx = recovery_context(
        pending_fixture.name(),
        Caip2::Testnet,
        Some(ProtectionSetting::MainnetEquivalent),
        &pending_policy,
        Some(([7; 16], retain)),
    );
    let mut store = PendingApprovalStore::open(pending_path.clone()).unwrap();
    let entry = store
        .recover_payment(
            protected_ctx,
            &envelope(),
            uid,
            created,
            expires,
            now,
            &ApprovalRequest::new("review".into(), 60),
            SubjectKind::EnvelopeText,
        )
        .unwrap();
    drop(store);

    // Healthy control: valid store passes both consumers.
    let mut store = PendingApprovalStore::open(pending_path.clone()).unwrap();
    let validated = load_and_validate_entry(&store, &entry.approval_nonce, &identity, &[]).unwrap();
    refuse_unless_still_pending(&store, &validated, now).unwrap();

    // Consumer-specific broken link (interval mismatch): open still succeeds,
    // while both consumers refuse with approval.entry_inconsistent.
    store.image.payment_recovery[0].created -= 1;
    store.image.persist(&store.path).unwrap();
    drop(store);
    let mut store = PendingApprovalStore::open(pending_path.clone()).unwrap();
    assert_eq!(
        load_and_validate_entry(&store, &entry.approval_nonce, &identity, &[])
            .unwrap_err()
            .code(),
        "approval.entry_inconsistent"
    );
    assert_eq!(
        refuse_unless_still_pending(&store, &validated, now)
            .unwrap_err()
            .code(),
        "approval.entry_inconsistent"
    );

    // Consumer-specific broken link (missing payload for active binding): open
    // still succeeds, while both consumers refuse with approval.entry_inconsistent
    // rather than approval.not_found.
    store.image.payment_recovery[0].created = created;
    store.image.entries.clear();
    store.image.persist(&store.path).unwrap();
    drop(store);
    let store = PendingApprovalStore::open(pending_path).unwrap();
    assert_eq!(
        load_and_validate_entry(&store, &entry.approval_nonce, &identity, &[])
            .unwrap_err()
            .code(),
        "approval.entry_inconsistent"
    );
    assert_eq!(
        refuse_unless_still_pending(&store, &validated, now)
            .unwrap_err()
            .code(),
        "approval.entry_inconsistent"
    );
    drop(store);
    drop(pending_fixture);

    // Part 2: verify_approval on an attested mainnet payment whose recovery link
    // is broken while the on-disk store itself remains valid to open.
    let verify_fixture = ProtectedConsentFixture::new("broken-link-verify");
    let verify_policy = verify_fixture.current_policy();
    let payment = verify_fixture.payment(60_000);
    let ApprovalKind::PaymentSimulated {
        envelope_xdr_b64: payment_envelope,
        ..
    } = &payment.kind
    else {
        panic!("payment fixture");
    };
    let expected = ApprovalExpectation {
        kind: ApprovedKind::Payment,
        subject: approval_subject_classic(payment_envelope),
    };
    let verify_path = verify_fixture.store_path();
    let mut store = PendingApprovalStore::open(verify_path.clone()).unwrap();
    let mainnet_ctx = recovery_context(
        verify_fixture.name(),
        Caip2::Mainnet,
        None,
        &verify_policy,
        Some(([8; 16], payment.expires_at_unix_ms + 60_000)),
    );
    store
        .bind_payment(mainnet_ctx, payment.clone(), payment.created_at_unix_ms)
        .unwrap();
    let presence = verify_fixture.presence(&payment, &verify_policy);
    let mut writer = verify_fixture.audit_writer();
    attest_and_persist(
        &mut store,
        &payment,
        &ATTESTATION_KEY,
        &verify_fixture.binding(),
        Surface::Cli,
        ConsentAudit::Writer(&mut writer),
        ConsentAuthorization::Presence {
            presence,
            policy: &verify_policy,
        },
        |_, _| Err("no toolset grant".to_owned()),
    )
    .unwrap();
    let blob = store
        .get(&payment.approval_nonce)
        .unwrap()
        .decoded_attestation_blob()
        .unwrap();
    drop(store);

    // Healthy control: verify_approval succeeds on the reopened store.
    let mut store = PendingApprovalStore::open(verify_path.clone()).unwrap();
    let check_now = crate::timefmt::now_unix_ms().unwrap();
    let witness = verify_approval(
        &store,
        verify_fixture.profile(),
        verify_fixture.name(),
        &payment.approval_nonce,
        &blob,
        &expected,
        &verify_policy,
        check_now,
    )
    .unwrap();
    assert_eq!(witness.kind(), ApprovedKind::Payment);

    // Break interval link on disk; open succeeds, verify_approval refuses.
    store.image.payment_recovery[0].created -= 1;
    store.image.persist(&store.path).unwrap();
    drop(store);
    let mut store = PendingApprovalStore::open(verify_path.clone()).unwrap();
    assert_eq!(
        verify_approval(
            &store,
            verify_fixture.profile(),
            verify_fixture.name(),
            &payment.approval_nonce,
            &blob,
            &expected,
            &verify_policy,
            check_now,
        )
        .unwrap_err()
        .code(),
        "approval.entry_inconsistent"
    );

    // Break active-payload link on disk; open succeeds, verify_approval refuses
    // with approval.entry_inconsistent rather than approval.not_found.
    store.image.payment_recovery[0].created = payment.created_at_unix_ms;
    store.image.entries.clear();
    store.image.persist(&store.path).unwrap();
    drop(store);
    let store = PendingApprovalStore::open(verify_path).unwrap();
    assert_eq!(
        verify_approval(
            &store,
            verify_fixture.profile(),
            verify_fixture.name(),
            &payment.approval_nonce,
            &blob,
            &expected,
            &verify_policy,
            check_now,
        )
        .unwrap_err()
        .code(),
        "approval.entry_inconsistent"
    );
    drop(store);

    // Part 3: bind_payment rejects both an entry with a broken digest link and a
    // retry against a retained broken-link binding in a valid reopened store.
    let bind_path = verify_fixture.home().join("broken-link-bind.toml");
    let bind_ctx = recovery_context(
        verify_fixture.name(),
        Caip2::Testnet,
        Some(ProtectionSetting::MainnetEquivalent),
        &verify_policy,
        Some(([9; 16], RETAIN)),
    );
    let mut store = PendingApprovalStore::open(bind_path.clone()).unwrap();
    let mut mismatched = payment_entry(START, END, None);
    let ApprovalKind::PaymentSimulated {
        envelope_sha256_hex,
        ..
    } = &mut mismatched.kind
    else {
        panic!("payment entry");
    };
    *envelope_sha256_hex = "00".repeat(32);
    assert!(matches!(
        store.bind_payment(bind_ctx, mismatched, START),
        Err(ApprovalError::RecoveryInconsistent)
    ));
    assert!(store.is_empty() && store.image.payment_recovery.is_empty());

    let valid = payment_entry(START, END, None);
    store.bind_payment(bind_ctx, valid, START).unwrap();
    store.image.payment_recovery[0].created -= 1;
    store.image.persist(&store.path).unwrap();
    drop(store);

    let mut store = PendingApprovalStore::open(bind_path.clone()).unwrap();
    let before = std::fs::read(&bind_path).unwrap();
    let replacement = payment_entry(START, END, None);
    assert!(matches!(
        store.bind_payment(bind_ctx, replacement, START),
        Err(ApprovalError::RecoveryInconsistent)
    ));
    assert_eq!(std::fs::read(&bind_path).unwrap(), before);
}

#[test]
#[serial_test::serial]
fn protected_testnet_store_lifecycle_insert_gc_and_sent_consumption() {
    let fixture = ProtectedConsentFixture::new("protected-testnet-lifecycle");
    let policy = fixture.current_policy();
    let request = ApprovalRequest::new("review".into(), 600);

    // Part A: insert duplicate-nonce protection across active and retained-after-expiry
    // protected-testnet bindings, and gc_expired pruning at END vs RETAIN.
    let gc_path = fixture.home().join("protected-gc.toml");
    let gc_ctx = recovery_context(
        fixture.name(),
        Caip2::Testnet,
        Some(ProtectionSetting::MainnetEquivalent),
        &policy,
        Some(([7; 16], RETAIN)),
    );
    let mut store = PendingApprovalStore::open(gc_path.clone()).unwrap();
    let first = store
        .recover_payment(
            gc_ctx,
            &envelope(),
            "1000".into(),
            START,
            END,
            START,
            &request,
            SubjectKind::EnvelopeText,
        )
        .unwrap();
    let mut duplicate = payment_entry(START, RETAIN + 1_000, None);
    duplicate.approval_nonce = first.approval_nonce.clone();
    assert!(matches!(
        store.insert(duplicate.clone(), START),
        Err(ApprovalError::DuplicateNonce { .. })
    ));

    // At END (before RETAIN), gc_expired removes the expired payload while retaining
    // the protected-testnet binding in Expired disposition.
    assert_eq!(store.gc_expired(END).unwrap(), 1);
    drop(store);
    let mut store = PendingApprovalStore::open(gc_path.clone()).unwrap();
    assert!(store.get(&first.approval_nonce).is_none());
    assert_eq!(store.image.payment_recovery.len(), 1);
    assert_eq!(
        store.image.payment_recovery[0].disposition,
        Disposition::Expired
    );
    assert_eq!(
        store.image.payment_recovery[0].key.version,
        Some(RECOVERY_KEY_VERSION)
    );
    assert_eq!(
        store.image.payment_recovery[0].key.protections,
        Some(ProtectionSetting::MainnetEquivalent)
    );

    // Retained expired protected-testnet binding still blocks insert of its nonce,
    // while an unrelated live entry inserts cleanly without disturbing the binding.
    assert!(matches!(
        store.insert(duplicate.clone(), END),
        Err(ApprovalError::DuplicateNonce { .. })
    ));
    let unrelated = payment_entry(END, RETAIN + 1_000, None);
    store.insert(unrelated.clone(), END).unwrap();
    assert_eq!(store.image.payment_recovery.len(), 1);
    assert_eq!(store.image.payment_recovery[0].nonce, first.approval_nonce);

    // At RETAIN, gc_expired drops the protected-testnet binding; inserting the old
    // nonce now succeeds because retention has ended.
    assert_eq!(store.gc_expired(RETAIN).unwrap(), 0);
    drop(store);
    let mut store = PendingApprovalStore::open(gc_path).unwrap();
    assert!(store.image.payment_recovery.is_empty());
    assert!(store.get(&unrelated.approval_nonce).is_some());
    store.insert(duplicate, RETAIN).unwrap();
    assert!(store.get(&first.approval_nonce).is_some());

    // Part B: record_sent_consumption on a protected-testnet binding persists
    // Consumed disposition, enforces idempotency/immutability, blocks recovery,
    // and keeps the tombstone until collection evidence is supplied.
    let consume_path = fixture.home().join("protected-consume.toml");
    let consume_ctx = recovery_context(
        fixture.name(),
        Caip2::Testnet,
        Some(ProtectionSetting::MainnetEquivalent),
        &policy,
        Some(([8; 16], RETAIN)),
    );
    let mut store = PendingApprovalStore::open(consume_path.clone()).unwrap();
    let entry = store
        .recover_payment(
            consume_ctx,
            &envelope(),
            "1000".into(),
            START,
            END,
            START,
            &request,
            SubjectKind::EnvelopeText,
        )
        .unwrap();
    let tx_hash = "ab".repeat(32);
    assert!(
        store
            .record_sent_consumption(&entry.approval_nonce, &tx_hash, ConsumedOutcome::Confirmed)
            .unwrap()
    );
    drop(store);

    let mut store = PendingApprovalStore::open(consume_path.clone()).unwrap();
    let binding = &store.image.payment_recovery[0];
    assert_eq!(binding.disposition, Disposition::Consumed);
    assert_eq!(binding.key.version, Some(RECOVERY_KEY_VERSION));
    assert_eq!(
        binding.key.protections,
        Some(ProtectionSetting::MainnetEquivalent)
    );
    assert_eq!(binding.key.chain, Caip2::Testnet);
    assert_eq!(binding.key.operation, Some([8; 16]));
    assert!(matches!(
        &store.get(&entry.approval_nonce).unwrap().kind,
        ApprovalKind::Consumed {
            tx_hash: stored,
            outcome: ConsumedOutcome::Confirmed,
            ..
        } if stored == &tx_hash
    ));

    let before = std::fs::read(&consume_path).unwrap();
    assert!(
        !store
            .record_sent_consumption(&entry.approval_nonce, &tx_hash, ConsumedOutcome::Confirmed)
            .unwrap(),
        "exact replay is write-free"
    );
    assert!(matches!(
        store.record_sent_consumption(&entry.approval_nonce, &tx_hash, ConsumedOutcome::Unknown),
        Err(ApprovalError::InvalidEntry { .. })
    ));
    assert!(matches!(
        store.record_sent_consumption(
            &entry.approval_nonce,
            &"cd".repeat(32),
            ConsumedOutcome::Confirmed
        ),
        Err(ApprovalError::InvalidEntry { .. })
    ));
    assert_eq!(std::fs::read(&consume_path).unwrap(), before);
    assert!(matches!(
        store.recover_payment(
            consume_ctx,
            &envelope(),
            "1000".into(),
            START,
            END,
            START,
            &request,
            SubjectKind::EnvelopeText,
        ),
        Err(ApprovalError::Consumed)
    ));

    // Without collection evidence, gc_expired keeps the consumed tombstone and binding.
    assert_eq!(store.gc_expired(END).unwrap(), 0);
    assert!(store.get(&entry.approval_nonce).is_some());
    assert_eq!(store.image.payment_recovery.len(), 1);

    // With collection evidence at RETAIN, both tombstone and binding are collected.
    store.allow_collection_with(|_| true);
    assert_eq!(store.gc_expired(RETAIN).unwrap(), 1);
    drop(store);
    let store = PendingApprovalStore::open(consume_path).unwrap();
    assert!(store.is_empty() && store.image.payment_recovery.is_empty());
}
