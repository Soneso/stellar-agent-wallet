//! Checked Testnet message authorization through the public library entries.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use super::authorization::{Authorization, MessageSign};
use super::message::{
    ChallengeFacts, MessageFacts, MessageUseReceipt, check_challenge_against_receipt,
};
use super::resolve::soroban_tests::{Authority, Payment};
use super::resolve::{
    consume_message_sign, resolve_message_sign, resolve_soroban_intent,
    take_message_cleanup_entries,
};
use super::{
    AuthorizationId, CheckedAuthorizationError, CheckedConsumer, CheckedPrecondition as P,
};
use crate::{
    Testnet,
    policy_state::{ConsumptionBinding, DomainBinding, PersistedWindowStore},
};
use sha2::{Digest as _, Sha256};
use stellar_agent_core::profile::caip2::Caip2;

const HOME: &str = "anchor.example.com";

fn refused<T: std::fmt::Debug>(result: Result<T, CheckedAuthorizationError>, expected: P) {
    assert!(
        matches!(result, Err(CheckedAuthorizationError::Refused(actual)) if actual == expected),
        "expected {expected:?}, got {result:?}"
    );
    drop(result);
}

fn account(key: [u8; 32]) -> String {
    stellar_strkey::ed25519::PublicKey(key)
        .to_string()
        .to_string()
}

fn network() -> [u8; 32] {
    Sha256::digest(Caip2::Testnet.network_passphrase().as_bytes()).into()
}

fn challenge<'a>(facts: &'a MessageFacts, client: &'a str) -> ChallengeFacts<'a> {
    ChallengeFacts {
        validated_network_id: network(),
        completion_network_id: network(),
        message: facts,
        client_account: client,
    }
}

fn consumption(facts: &MessageFacts) -> ConsumptionBinding {
    ConsumptionBinding::Message {
        domain: facts.domain.clone(),
        content_digest: facts.content_digest,
        ephemeral_public_key: facts.ephemeral_public_key,
    }
}

fn recomputed(
    auth: &Authorization<Testnet, MessageSign>,
    facts: &MessageFacts,
) -> super::RecomputedFacts {
    super::RecomputedFacts {
        content_digest: super::digest::content_digest(
            super::AuthorizationDomain::Message,
            &facts.content_digest,
        ),
        entries_digest: super::digest::entries_digest(&[]),
        audit: auth.header.audit.fresh_facts().unwrap(),
    }
}

fn unchanged(p: &Payment, bytes: &[u8]) {
    assert_eq!(p.bytes(), bytes);
    let reopened = PersistedWindowStore::at_path(p.store.path().to_path_buf());
    reopened
        .open_authorizations(p.context.profile(), p.now)
        .unwrap();
    assert_eq!(std::fs::read(reopened.path()).unwrap(), bytes);
}

fn load_alt_policy(
    dir: &std::path::Path,
    tag: &str,
    profile_name: &str,
    profile: &stellar_agent_core::profile::schema::Profile,
    raw: &str,
) -> stellar_agent_core::protected::verified_policy::VerifiedPolicy {
    use stellar_agent_core::{
        approval::protected_fixtures::signed_policy_text,
        policy::v1::{
            PolicyStateStore,
            verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
        },
    };
    let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
    let path = dir.join(format!("alt-policy-{tag}.toml"));
    std::fs::write(&path, signed_policy_text(raw, &owner)).unwrap();
    let mut alt_profile = profile.clone();
    alt_profile
        .policy_window_state_key_id
        .account
        .push_str(&format!("-{tag}"));
    load_verified_policy(
        &PolicyLoad {
            path: &path,
            profile: &alt_profile,
            profile_name,
            owner_pubkey: &owner.verifying_key().to_bytes(),
            owner_source: OwnerKeySource::Keyring,
            window_path: &dir.join(format!("alt-{tag}.window")),
        },
        PolicyStateStore::new(),
        PinMode::CompareOnly,
    )
    .unwrap()
}

fn verify_alt_enablement(
    dir: &std::path::Path,
    tag: &str,
    profile_name: &str,
    profile: &stellar_agent_core::profile::schema::Profile,
    policy: &stellar_agent_core::protected::verified_policy::VerifiedPolicy,
    nonce: &str,
) -> stellar_agent_core::protected::enablement::EnablementRecord {
    use stellar_agent_core::{
        profile::{loader::save_to_dir, name::ProfileNameSource},
        protected::enablement::verify_enablement,
    };
    let profiles = dir.join(format!("profiles-{tag}"));
    save_to_dir(profile_name, profile, &profiles).unwrap();
    verify_enablement(
        policy,
        profile_name,
        ProfileNameSource::Flag,
        profile,
        &profiles,
        &|_| Ok(nonce.to_owned()),
    )
    .unwrap()
}

fn foreign_approval_witness(
    name: &str,
    chain: Caip2,
) -> stellar_agent_core::approval::witness::ApprovalWitness {
    use base64::Engine as _;
    use stellar_agent_core::approval::{
        ApprovalKind,
        protected_fixtures::ProtectedConsentFixture,
        subject::approval_subject_classic,
        witness::{ApprovalExpectation, ApprovedKind, verify_approval},
    };
    let f = ProtectedConsentFixture::on_chain(name, chain);
    let entry = f.payment(600_000);
    let ApprovalKind::PaymentSimulated {
        envelope_xdr_b64, ..
    } = &entry.kind
    else {
        unreachable!();
    };
    let subject = approval_subject_classic(envelope_xdr_b64);
    let (inbox, blob) = f.consent(&entry);
    let blob: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(blob.unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    verify_approval(
        &inbox,
        f.profile(),
        f.name(),
        &entry.approval_nonce,
        &blob,
        &ApprovalExpectation {
            kind: ApprovedKind::Payment,
            subject,
        },
        &f.current_policy(),
        stellar_agent_core::timefmt::now_unix_ms().unwrap(),
    )
    .unwrap()
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn message_entries_are_checked_chain_typed() {
    for authority in [Authority::Policy, Authority::Approval] {
        let p = Payment::unconsumed(&format!("message-types-{authority:?}"), authority).await;
        let facts = Payment::message_facts(HOME);
        let auth: Authorization<Testnet, MessageSign> = p.message_authorization(&facts);
        assert_eq!(auth.header.chain, Caip2::Testnet);
        assert_eq!(auth.header.profile, p.context.profile_name());
        assert_eq!(auth.header.signer.role, super::SignerRole::Sep10Ephemeral);
        assert_eq!(auth.signer_public_key(), facts.ephemeral_public_key);
        assert_eq!(auth.header.issued_at_ms, p.now);
        let end = auth.expires_at_ms();
        let id = auth.id();
        let weak = std::sync::Arc::downgrade(auth.header.audit.writer());
        let leases = weak.strong_count();
        let receipt: MessageUseReceipt<Testnet> =
            consume_message_sign(&p.context, auth, &p.store).unwrap();
        assert_eq!(receipt.id(), id);
        assert_eq!(receipt.home_domain(), HOME);
        assert_eq!(receipt.content_digest(), facts.content_digest);
        assert_eq!(receipt.ephemeral_public_key(), facts.ephemeral_public_key);
        assert_eq!(receipt.header().expires_at_ms, end);
        assert_eq!(weak.strong_count(), leases);
        let client = account(facts.ephemeral_public_key);
        for _ in 0..2 {
            check_challenge_against_receipt(
                &receipt,
                CheckedConsumer::X402Authenticated,
                &challenge(&facts, &client),
                p.now,
            )
            .unwrap();
        }
        assert_eq!(p.record(id)["state"], "used");
        assert!(p.methods().await.is_empty());
        let _: Testnet = receipt.into_chain_marker();
        assert_eq!(weak.strong_count(), leases - 1);
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn message_mint_binds_actual_chain_and_scoped_authority() {
    for authority in [Authority::Policy, Authority::Approval] {
        let p = Payment::unconsumed(&format!("message-mint-{authority:?}"), authority).await;
        let facts = Payment::message_facts(HOME);
        let before = p.wire();
        let auth = p.message_authorization(&facts);
        assert_eq!(
            auth.payload.binding,
            DomainBinding::Message {
                domain: facts.domain.clone(),
                content_digest: facts.content_digest,
                ephemeral_public_key: facts.ephemeral_public_key
            }
        );
        assert_eq!(auth.header.chain, Caip2::Testnet);
        assert_eq!(auth.header.consumer, CheckedConsumer::X402Authenticated);
        auth.check_endpoint(None).unwrap();
        assert!(auth.header.witness_subject.is_none());
        assert!(auth.header.reservation.is_none());
        assert!(auth.header.submission_anchor.is_none());
        assert_eq!(auth.header.policy.digest, p.policy.digest());
        assert_eq!(auth.header.policy.sequence, p.policy.sequence());
        assert_eq!(
            auth.header.enablement_nonce_digest,
            *p.enablement.nonce_digest()
        );
        assert!(auth.header.intent_digest.is_none());
        assert!(auth.header.operation.is_none());
        let record = p.record(auth.id());
        assert_eq!(record["chain"], "stellar:testnet");
        for absent in [
            "parent",
            "operation",
            "native_reservation",
            "intent_digest",
            "predecessor",
        ] {
            assert!(record[absent].is_null(), "{absent}: {record}");
        }
        assert_eq!(p.wire()["entries"], before["entries"]);
        assert_eq!(p.wire()["holds"], before["holds"]);
        assert!(p.methods().await.is_empty());
    }
    for kind in [Authority::Policy, Authority::Approval] {
        let p = Payment::unconsumed(&format!("message-bound-{kind:?}"), kind).await;
        for (case, expected) in [
            ("profile", P::ProfileMismatch),
            ("chain", P::ChainMismatch),
            ("digest", P::PolicyDigest),
            ("sequence", P::PolicySequence),
            ("future", P::NotYetValid),
            ("ended", P::Expired),
        ] {
            use stellar_agent_core::protected::decision::{AuthorityScope, ProtectedDecision};
            let decision = ProtectedDecision::for_test(
                stellar_agent_core::policy::Decision::Allow,
                None,
                if case == "digest" {
                    [8; 32]
                } else {
                    p.policy.digest()
                },
                p.policy.sequence() + i64::from(case == "sequence"),
                0,
                if case == "profile" {
                    "foreign"
                } else {
                    p.context.profile_name()
                },
                if case == "chain" {
                    "stellar:mainnet"
                } else {
                    "stellar:testnet"
                },
                if case == "future" {
                    p.now + 1
                } else if case == "ended" {
                    p.now - 1
                } else {
                    p.now
                },
                if case == "ended" { 1 } else { 600_000 },
                AuthorityScope::X402Authenticated {
                    home_domain: HOME.into(),
                    tool: "stellar_x402_authenticated_payment".into(),
                },
            );
            let authority = super::authority::ProtectedAuthority::from_decision(
                &decision,
                (kind == Authority::Approval).then_some(&p.proof),
            )
            .unwrap();
            let intent = p.intent_for(&p.root);
            let facts = Payment::message_facts(HOME);
            let before = p.bytes();
            refused(
                resolve_message_sign(p.message_request(&intent, &facts, &authority)),
                expected,
            );
            unchanged(&p, &before);
            assert!(p.methods().await.is_empty());
        }
        let intent = p.intent_for(&p.root);
        let facts = Payment::message_facts(HOME);
        let authority = p.authority();
        let request = p.message_request(&intent, &facts, &authority);
        let before = p.bytes();
        {
            let _clock = crate::clock::set_clock_error_for_test();
            refused(resolve_message_sign(request), P::ClockUnavailable);
        }
        unchanged(&p, &before);
    }
    for (case, expected) in [
        ("consumer", P::ConsumerMismatch),
        ("intent-consumer", P::ConsumerMismatch),
        ("network", P::IntentNetworkMismatch),
        ("home", P::ApprovalSubjectMismatch),
        ("identity", P::ApprovalNonceReused),
        ("future-audit", P::AuditStale),
        ("revoked", P::ApprovalRevoked),
        ("expired", P::ApprovalExpired),
    ] {
        let p = Payment::unconsumed(&format!("message-refuse-{case}"), Authority::Approval).await;
        let mut facts = Payment::message_facts(HOME);
        let mut intent = p.intent_for(&p.root);
        if case == "home" {
            facts.domain.home_domain = "foreign.example".into();
        }
        if case == "intent-consumer" {
            intent.consumer = CheckedConsumer::X402Create;
        }
        if case == "network" {
            intent.network_id = [9; 32];
        }
        if case == "revoked" {
            p.revoke_approval();
        }
        if case == "expired" {
            p.clock.set(p.proof.expires_at_ms());
        }
        if case == "future-audit" {
            p.clock.set(p.now + 1);
        }
        let authority = p.authority();
        let mut req = p.message_request(&intent, &facts, &authority);
        if case == "future-audit" {
            p.clock.set(p.now);
        }
        if case == "consumer" {
            req.consumer = CheckedConsumer::X402Create;
        }
        if case == "identity" {
            req.approval_operation = None;
        }
        let before = p.bytes();
        refused(resolve_message_sign(req), expected);
        unchanged(&p, &before);
        assert!(p.methods().await.is_empty());
    }

    // Protected-Testnet stages: policy_body, approval_scope,
    // audit profile/age, enablement_agreement, paired precedence, and store
    // duplicate-open / policy-pin refusals.
    const RULE2_PROFILE: &str = "message-r2-rules";
    let foreign_profile_witness = foreign_approval_witness("foreign-approval", Caip2::Testnet);
    let mainnet_chain_witness = foreign_approval_witness(RULE2_PROFILE, Caip2::Mainnet);
    let mut p = Payment::unconsumed(RULE2_PROFILE, Authority::Approval).await;
    let auth_cred = stellar_agent_test_support::webauthn::fixture_authenticator();
    let base_raw = p.f.policy_body(2, &[&auth_cred]);
    let nonce_str = stellar_agent_core::approval::protected_fixtures::ENABLEMENT_NONCE;

    let standard_profile = stellar_agent_core::profile::schema::Profile::builder_testnet_named(
        p.f.name(),
        "signer",
        p.source.source(),
        "nonce",
        "default",
    )
    .build();
    let without_mainnet_raw = format!(
        "version = 2\nscope = \"profile:{}\"\nsequence = 2\n\n[[rules]]\n\
         match = {{ tool = \"stellar_pay\", chain = \"stellar:testnet\" }}\n\
         criteria = [{{ kind = \"rate_limit\", window = \"1d\", max_calls = 10 }}]\n\
         decision = \"allow\"\n",
        p.f.name()
    );
    let without_mainnet = load_alt_policy(
        p.f.home(),
        "no-mainnet",
        p.f.name(),
        &standard_profile,
        &without_mainnet_raw,
    );

    let mut foreign_profile = p.f.profile().clone();
    foreign_profile.policy_window_state_key_id.account = "foreign-window".into();
    let foreign_raw = base_raw
        .replace(
            &format!("scope = \"profile:{RULE2_PROFILE}\""),
            "scope = \"profile:foreign-policy\"",
        )
        .replace(
            &format!("profile = \"{RULE2_PROFILE}\""),
            "profile = \"foreign-policy\"",
        );
    let foreign_policy = load_alt_policy(
        p.f.home(),
        "foreign-profile",
        "foreign-policy",
        &foreign_profile,
        &foreign_raw,
    );
    let foreign_enablement = verify_alt_enablement(
        p.f.home(),
        "foreign-profile",
        "foreign-policy",
        &foreign_profile,
        &foreign_policy,
        nonce_str,
    );

    let seq3_raw = base_raw.replace("sequence = 2", "sequence = 3");
    let seq3_policy = load_alt_policy(p.f.home(), "seq3", p.f.name(), p.f.profile(), &seq3_raw);
    let seq3_enablement = verify_alt_enablement(
        p.f.home(),
        "seq3",
        p.f.name(),
        p.f.profile(),
        &seq3_policy,
        nonce_str,
    );

    let mut mainnet_profile = stellar_agent_core::profile::schema::Profile::builder_mainnet_named(
        p.f.name(),
        "https://rpc.example.invalid",
        "signer",
        p.source.source(),
        "nonce",
        "default",
    )
    .build();
    stellar_agent_core::approval::protected_fixtures::set_fixture_oracle(&mut mainnet_profile);
    let mainnet_raw = stellar_agent_core::approval::protected_fixtures::policy_body_for(
        p.f.name(),
        stellar_agent_core::approval::protected_fixtures::ENDPOINT_HOST,
        2,
        &[&auth_cred],
    );
    let mainnet_policy = load_alt_policy(
        p.f.home(),
        "mainnet-chain",
        p.f.name(),
        &mainnet_profile,
        &mainnet_raw,
    );

    let other_digest_raw = base_raw.replace("max_stroops = \"100\"", "max_stroops = \"101\"");
    let other_digest_policy = load_alt_policy(
        p.f.home(),
        "other-digest",
        p.f.name(),
        p.f.profile(),
        &other_digest_raw,
    );

    let mut host_profile = p.f.profile().clone();
    host_profile.rpc_url = "https://different.example.invalid/path".into();
    host_profile.providers.as_mut().unwrap().primary = Some(
        stellar_agent_core::profile::schema::PrimaryProviderRecord::new(
            "different",
            "different.example.invalid",
        ),
    );
    let host_raw = base_raw.replace("rpc.example.invalid", "different.example.invalid");
    let host_policy = load_alt_policy(p.f.home(), "host", p.f.name(), &host_profile, &host_raw);
    let host_enablement = verify_alt_enablement(
        p.f.home(),
        "host",
        p.f.name(),
        &host_profile,
        &host_policy,
        nonce_str,
    );

    let host_and_fee_raw = host_raw.replace(
        "classic_max_fee_per_op_stroops = 500",
        "classic_max_fee_per_op_stroops = 501",
    );
    let host_and_fee_policy = load_alt_policy(
        p.f.home(),
        "host-fee",
        p.f.name(),
        &host_profile,
        &host_and_fee_raw,
    );
    let host_and_fee_enablement = verify_alt_enablement(
        p.f.home(),
        "host-fee",
        p.f.name(),
        &host_profile,
        &host_and_fee_policy,
        nonce_str,
    );

    let fee_raw = base_raw.replace(
        "classic_max_fee_per_op_stroops = 500",
        "classic_max_fee_per_op_stroops = 501",
    );
    let fee_policy = load_alt_policy(p.f.home(), "fee", p.f.name(), p.f.profile(), &fee_raw);
    let fee_enablement = verify_alt_enablement(
        p.f.home(),
        "fee",
        p.f.name(),
        p.f.profile(),
        &fee_policy,
        nonce_str,
    );

    let other_nonce = "different-enablement-nonce";
    let nonce_raw = base_raw.replace(
        &stellar_agent_core::hex::encode(&Sha256::digest(nonce_str.as_bytes())),
        &stellar_agent_core::hex::encode(&Sha256::digest(other_nonce.as_bytes())),
    );
    let nonce_policy = load_alt_policy(p.f.home(), "nonce", p.f.name(), p.f.profile(), &nonce_raw);
    let nonce_enablement = verify_alt_enablement(
        p.f.home(),
        "nonce",
        p.f.name(),
        p.f.profile(),
        &nonce_policy,
        other_nonce,
    );

    let mut oracle_profile = p.f.profile().clone();
    oracle_profile.oracle_provider_url =
        Some(url::Url::parse("https://other-oracle.example.invalid").unwrap());
    oracle_profile.providers.as_mut().unwrap().oracle =
        Some(stellar_agent_core::profile::schema::ProviderRecord::new(
            "other",
            "other-oracle.example.invalid",
            true,
        ));
    let oracle_raw = base_raw.replace("oracle.example.invalid", "other-oracle.example.invalid");
    let oracle_policy = load_alt_policy(
        p.f.home(),
        "oracle",
        p.f.name(),
        &oracle_profile,
        &oracle_raw,
    );
    let oracle_enablement = verify_alt_enablement(
        p.f.home(),
        "oracle",
        p.f.name(),
        &oracle_profile,
        &oracle_policy,
        nonce_str,
    );

    const OTHER_AUDIT: &str = "other-message-r2-audit";
    stellar_agent_core::audit_log::writer::AuditWriterRegistry::remove_for_test(OTHER_AUDIT);
    let mut other_audit_profile = p.f.profile().clone();
    other_audit_profile.audit_log_path = p.f.home().join("other-r2-audit.jsonl");
    let audit_at = |profile: &stellar_agent_core::profile::schema::Profile, name: &str, at: u64| {
        p.clock.set(at);
        let readiness = super::audit_readiness::audit_readiness(profile, name).unwrap();
        p.clock.set(p.now);
        readiness
    };
    let stale_at = p.now - super::resolve::PROTECTED_AUDIT_READINESS_TTL_SECONDS * 1000 - 1;

    let facts = Payment::message_facts(HOME);
    let intent = p.intent_for(&p.root);
    let authority = p.authority();
    let before = p.bytes();

    // 1. policy_body refusals and consumer/policy_body/network precedence.
    {
        let mut bad_intent = p.intent_for(&p.root);
        bad_intent.network_id = [9; 32];
        let mut req = p.message_request(&bad_intent, &facts, &authority);
        req.consumer = CheckedConsumer::X402Create;
        req.policy = &without_mainnet;
        refused(resolve_message_sign(req), P::ConsumerMismatch);
        unchanged(&p, &before);
        assert!(p.methods().await.is_empty());

        for (policy, enablement, expected) in [
            (&without_mainnet, &p.enablement, P::PolicyNotMainnet),
            (&foreign_policy, &p.enablement, P::ProfileMismatch),
            (&p.policy, &foreign_enablement, P::ProfileMismatch),
            (&p.policy, &seq3_enablement, P::EnablementSequenceMismatch),
            (&mainnet_policy, &p.enablement, P::ChainMismatch),
        ] {
            let mut req = p.message_request(&bad_intent, &facts, &authority);
            req.policy = policy;
            req.enablement = enablement;
            refused(resolve_message_sign(req), expected);
            unchanged(&p, &before);
            assert!(p.methods().await.is_empty());
        }
    }

    // 2. approval_scope refusals and precedence over kind, subject and expiry.
    {
        let mut wrong_home = facts.clone();
        wrong_home.domain.home_domain = "wrong.example".into();
        for (witness, policy, expected) in [
            (
                &foreign_profile_witness,
                &p.policy,
                P::ApprovalProfileMismatch,
            ),
            (&mainnet_chain_witness, &p.policy, P::ApprovalChainMismatch),
            (&p.proof, &other_digest_policy, P::ApprovalPolicyMismatch),
        ] {
            let scoped =
                super::authority::ProtectedAuthority::from_decision(&p.decision, Some(witness))
                    .unwrap();
            for expired in [false, true] {
                if expired {
                    p.clock.set(witness.expires_at_ms());
                }
                let mut req = p.message_request(&intent, &wrong_home, &scoped);
                req.policy = policy;
                refused(resolve_message_sign(req), expected);
                p.clock.set(p.now);
                unchanged(&p, &before);
                assert!(p.methods().await.is_empty());
            }
        }
    }

    // 3. Audit profile-before-stale, >120s stale, and audit-before-enablement.
    {
        let mut req = p.message_request(&intent, &facts, &authority);
        req.audit = audit_at(&other_audit_profile, OTHER_AUDIT, stale_at);
        req.enablement = &host_enablement;
        refused(resolve_message_sign(req), P::AuditProfileMismatch);
        unchanged(&p, &before);
        assert!(p.methods().await.is_empty());

        let mut req = p.message_request(&intent, &facts, &authority);
        req.audit = audit_at(p.f.profile(), p.f.name(), stale_at);
        req.enablement = &host_enablement;
        refused(resolve_message_sign(req), P::AuditStale);
        unchanged(&p, &before);
        assert!(p.methods().await.is_empty());

        let mut req = p.message_request(&intent, &facts, &authority);
        req.audit = audit_at(p.f.profile(), p.f.name(), p.now + 1);
        req.enablement = &fee_enablement;
        refused(resolve_message_sign(req), P::AuditStale);
        unchanged(&p, &before);
        assert!(p.methods().await.is_empty());
    }

    // 4. enablement_agreement refusals (host before fee/nonce/oracle).
    for (enablement, expected) in [
        (&host_enablement, P::EnablementHostMismatch),
        (&host_and_fee_enablement, P::EnablementHostMismatch),
        (&fee_enablement, P::EnablementMismatch),
        (&nonce_enablement, P::EnablementMismatch),
        (&oracle_enablement, P::EnablementMismatch),
    ] {
        let mut req = p.message_request(&intent, &facts, &authority);
        req.enablement = enablement;
        refused(resolve_message_sign(req), expected);
        unchanged(&p, &before);
        assert!(p.methods().await.is_empty());
    }

    // 5. Store mint rules on Testnet: DuplicateOpen and PolicyPinMismatch.
    let first = Payment::message_facts(HOME);
    let mut other_content = Payment::message_facts(HOME);
    other_content.content_digest = [2; 32];
    let _open = p.message_authorization(&first);
    let (fresh, fresh_link) = p.another_approval(Some(HOME), true);
    let fresh_authority =
        super::authority::ProtectedAuthority::from_decision(&p.decision, Some(&fresh)).unwrap();
    let fresh_intent = p.intent_for(&p.root);
    let before = p.bytes();
    let mut dup_req = p.message_request(&fresh_intent, &first, &fresh_authority);
    dup_req.approval_operation = fresh_link.map(|link| link.operation_id);
    refused(resolve_message_sign(dup_req), P::DuplicateOpen);
    unchanged(&p, &before);
    assert!(p.methods().await.is_empty());

    let pin = stellar_agent_core::profile::schema::policy_pin_entry_ref(
        &p.f.profile().policy_window_state_key_id,
    );
    let entry = keyring_core::Entry::new(&pin.service, &pin.account).unwrap();
    let mut value: serde_json::Value =
        serde_json::from_str(&entry.get_password().unwrap()).unwrap();
    value["sequence"] = serde_json::json!(8);
    entry.set_password(&value.to_string()).unwrap();
    let mut pin_req = p.message_request(&fresh_intent, &other_content, &fresh_authority);
    pin_req.approval_operation = fresh_link.map(|link| link.operation_id);
    refused(resolve_message_sign(pin_req), P::PolicyPinMismatch);
    unchanged(&p, &before);
    assert!(p.methods().await.is_empty());
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn message_consume_checks_identity_before_audit_and_cleanup() {
    for case in [
        "profile-lag",
        "profile-poison",
        "profile-chain",
        "profile-binding",
        "chain-lag",
        "chain-store",
        "chain-binding",
        "store",
        "store-locked-write-fail",
        "store-lag",
        "store-poison",
        "store-binding",
        "unknown",
        "audit-lag",
        "audit-lag-cleanup-fail",
        "audit-poison",
        "binding",
        "used",
        "same-path",
    ] {
        let p = Payment::unconsumed(&format!("message-use-{case}"), Authority::Approval).await;
        let facts = Payment::message_facts(HOME);
        let mut auth = p.message_authorization(&facts);
        let id = auth.id();
        let other = if case == "store-locked-write-fail" {
            let dir = p.f.home().join("foreign-locked");
            std::fs::create_dir_all(&dir).unwrap();
            PersistedWindowStore::at_path(dir.join("other-window"))
        } else {
            p.other_store()
        };
        let reopened = PersistedWindowStore::at_path(p.store.path().to_path_buf());
        let wrong_store = case.contains("store");
        let store = if wrong_store { &other } else { &reopened };
        if case.starts_with("profile") {
            auth.header.profile = "foreign".into();
        }
        if case.contains("chain") {
            auth.header.chain = Caip2::Mainnet;
        }
        if case.contains("binding") {
            auth.payload.binding = DomainBinding::Soroban {
                intent_digest: [8; 32],
            };
        }
        if case.contains("lag") {
            p.lag_audit_anchor();
        }
        if case.contains("poison") {
            let writer = auth.header.audit.writer().clone();
            let _ = std::panic::catch_unwind(move || {
                let _held = writer.lock().unwrap();
                panic!("poison the writer");
            });
        }
        if case == "unknown" {
            auth.header.id = AuthorizationId::from_bytes([0xcd; 32]);
        }
        if case == "used" {
            p.store
                .consume_authorization(
                    p.context.profile(),
                    id,
                    &auth.consume_expect(&recomputed(&auth, &facts)),
                    &consumption(&facts),
                )
                .unwrap();
        }
        let before = p.bytes();
        let other_before = std::fs::read(other.path()).ok();
        let expected = if case.starts_with("profile") {
            Some(P::ProfileMismatch)
        } else if case.starts_with("chain") {
            Some(P::ChainMismatch)
        } else if case.starts_with("store") {
            Some(P::StoreMismatch)
        } else {
            match case {
                "unknown" => Some(P::UnknownAuthorization),
                "audit-lag" | "audit-lag-cleanup-fail" => Some(P::AuditNotAnchored),
                "audit-poison" => Some(P::AuditProvenance),
                "binding" => Some(P::BindingMismatch),
                "used" => Some(P::NotOpen),
                _ => None,
            }
        };
        let held_lock = (case == "store-locked-write-fail").then(|| {
            crate::policy_state::lock::WindowStoreLock::acquire_for(
                other.path(),
                &p.context.profile().policy_window_state_key_id,
            )
            .unwrap()
        });
        let write_fail = matches!(case, "store-locked-write-fail" | "audit-lag-cleanup-fail")
            .then(crate::policy_state::store::fail_store_writes);
        take_message_cleanup_entries();
        let (warnings, guard) =
            stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
        let result = consume_message_sign(&p.context, auth, store);
        let warnings = warnings.seen();
        drop(guard);
        drop(write_fail);
        drop(held_lock);
        let cleanup = matches!(
            case,
            "audit-lag" | "audit-lag-cleanup-fail" | "audit-poison" | "binding" | "used"
        );
        assert_eq!(
            take_message_cleanup_entries(),
            usize::from(cleanup),
            "{case}"
        );
        if let Some(expected) = expected {
            refused(result, expected);
            let expected_warnings = if case == "audit-lag-cleanup-fail" {
                2
            } else {
                1
            };
            assert_eq!(warnings.len(), expected_warnings, "{case}: {warnings:?}");
            for (field, value) in [
                ("message", "mainnet authorization refused"),
                ("path", "consume_message_sign"),
                ("precondition", expected.label()),
            ] {
                assert_eq!(warnings[0][field].trim_matches('"'), value, "{case}");
            }
            if case == "audit-lag-cleanup-fail" {
                for (field, value) in [
                    ("message", "mainnet authorization cleanup failed"),
                    ("path", "consume_message_sign"),
                    ("precondition", P::StoreUnavailable.label()),
                ] {
                    assert_eq!(warnings[1][field].trim_matches('"'), value, "{case}");
                }
                assert_eq!(p.record(id)["state"], "open");
                assert!(p.reopened_open().contains(&id));
                unchanged(&p, &before);
            } else if cleanup && case != "used" {
                assert_eq!(p.record(id)["state"], "invalidated");
            } else {
                unchanged(&p, &before);
            }
        } else {
            assert_eq!(result.unwrap().id(), id);
            assert!(warnings.is_empty());
            assert_eq!(p.record(id)["state"], "used");
        }
        assert_eq!(std::fs::read(other.path()).ok(), other_before, "{case}");
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn message_challenge_binds_network_key_domains_and_expiry() {
    let p = Payment::new("message-challenge", CheckedConsumer::X402Authenticated).await;
    let receipt = p.receipt.as_ref().unwrap();
    let bound = Payment::message_facts(HOME);
    let before = p.bytes();
    for (case, expected) in [
        ("network-consumer", Some(P::ChainMismatch)),
        ("consumer-expired", Some(P::ConsumerMismatch)),
        ("expired-content", Some(P::Expired)),
        ("content-home", Some(P::MessageUseMismatch)),
        ("home-web", Some(P::MessageHomeDomain)),
        ("web-server", Some(P::MessageWebAuthDomain)),
        ("server-client", Some(P::MessageServerKey)),
        ("valid", None),
        ("validated", Some(P::ChainMismatch)),
        ("completion", Some(P::ChainMismatch)),
        ("unsupported", Some(P::ChainMismatch)),
        ("consumer", Some(P::ConsumerMismatch)),
        ("before", Some(P::NotYetValid)),
        ("issue", None),
        ("last", None),
        ("expired", Some(P::Expired)),
        ("content", Some(P::MessageUseMismatch)),
        ("key", Some(P::MessageUseMismatch)),
        ("both", Some(P::MessageUseMismatch)),
        ("home", Some(P::MessageHomeDomain)),
        ("web", Some(P::MessageWebAuthDomain)),
        ("server", Some(P::MessageServerKey)),
        ("account", Some(P::MessageClientAccount)),
        ("malformed", Some(P::MessageClientAccount)),
        ("muxed", Some(P::MessageClientAccount)),
        ("nong", Some(P::MessageClientAccount)),
    ] {
        let mut facts = bound.clone();
        let mut client = account(bound.ephemeral_public_key);
        let mut now = p.now;
        let mut consumer = CheckedConsumer::X402Authenticated;
        match case {
            "consumer" => consumer = CheckedConsumer::X402Create,
            "before" => now = receipt.header().issued_at_ms - 1,
            "issue" => now = receipt.header().issued_at_ms,
            "last" => now = receipt.header().expires_at_ms - 1,
            "expired" => now = receipt.header().expires_at_ms,
            "content" => facts.content_digest = [2; 32],
            "key" => facts.ephemeral_public_key = [2; 32],
            "both" => {
                facts.content_digest = [2; 32];
                facts.ephemeral_public_key = [2; 32];
            }
            "home" => facts.domain.home_domain = "other.example".into(),
            "web" => facts.domain.web_auth_domain = "other.example".into(),
            "server" => facts.domain.server_key = [2; 32],
            "account" => client = account([2; 32]),
            "malformed" => client = "malformed".into(),
            "muxed" => {
                client = stellar_strkey::ed25519::MuxedAccount {
                    ed25519: facts.ephemeral_public_key,
                    id: 7,
                }
                .to_string()
                .to_string()
            }
            "nong" => {
                client = stellar_strkey::Contract(facts.ephemeral_public_key)
                    .to_string()
                    .to_string()
            }
            _ => {}
        }
        if case.contains('-') {
            if case.contains("consumer") {
                consumer = CheckedConsumer::X402Create;
            }
            if case.contains("expired") {
                now = receipt.header().expires_at_ms;
            }
            if case.contains("content") {
                facts.content_digest = [2; 32];
            }
            if case.contains("home") {
                facts.domain.home_domain = "other.example.com".into();
            }
            if case.contains("web") {
                facts.domain.web_auth_domain = "other.example.com".into();
            }
            if case.contains("server") {
                facts.domain.server_key = [2; 32];
            }
            if case.contains("client") {
                client = account([2; 32]);
            }
        }
        let mut challenge = challenge(&facts, &client);
        if case == "network-consumer" {
            challenge.validated_network_id = [0; 32];
        }
        if matches!(case, "validated" | "unsupported") {
            challenge.validated_network_id = [9; 32];
        }
        if matches!(case, "completion" | "unsupported") {
            challenge.completion_network_id = [9; 32];
        }
        let result = check_challenge_against_receipt(receipt, consumer, &challenge, now);
        if let Some(expected) = expected {
            refused(result, expected);
        } else {
            result.unwrap();
        }
        unchanged(&p, &before);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn message_receipt_is_single_use_across_restart_and_continuation() {
    use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, WindowLimit};

    for authority in [Authority::Approval, Authority::Policy] {
        let mut p = Payment::unconsumed(&format!("message-once-{authority:?}"), authority).await;
        let facts = Payment::message_facts(HOME);
        let auth = p.message_authorization(&facts);
        let id = auth.id();
        let expect = auth.consume_expect(&recomputed(&auth, &facts));
        let receipt = consume_message_sign(&p.context, auth, &p.store).unwrap();
        let consumed = p.bytes();
        assert!(
            p.wire()["entries"].as_array().is_none_or(Vec::is_empty),
            "{authority:?}: message consume records zero spend"
        );
        let after_message_state = PolicyStateStore::new();
        p.store
            .load_into_at(p.f.name(), p.context.profile(), &after_message_state, p.now)
            .unwrap();
        let reopened = PersistedWindowStore::at_path(p.store.path().to_path_buf());
        let replay =
            reopened.consume_authorization(p.context.profile(), id, &expect, &consumption(&facts));
        refused(replay.map_err(super::refusal::store_error), P::NotOpen);
        unchanged(&p, &consumed);
        p.receipt = Some(receipt);
        let child = p.resolved().await;
        let payment_key = child
            .payload
            .entries
            .iter()
            .find(|entry| matches!(entry.limit(), WindowLimit::Amount { .. }))
            .unwrap()
            .key()
            .clone();
        let calls_key = child
            .payload
            .entries
            .iter()
            .find(|entry| matches!(entry.limit(), WindowLimit::Count { .. }))
            .unwrap()
            .key()
            .clone();
        assert_eq!(
            after_message_state
                .query_window(&payment_key, p.now)
                .unwrap(),
            (0, 0),
            "{authority:?}: zero message payment debit"
        );
        assert_eq!(
            after_message_state.query_window(&calls_key, p.now).unwrap(),
            (0, 0),
            "{authority:?}: zero message call count"
        );
        let parent_record = p.record(id);
        let child_record = p.record(child.id());
        assert_eq!(child_record["parent"], serde_json::to_value(id).unwrap());
        assert_eq!(parent_record["state"], "used");
        assert_eq!(parent_record["profile"], p.context.profile_name());
        assert_eq!(parent_record["chain"], "stellar:testnet");
        assert_eq!(parent_record["policy_sequence"], p.policy.sequence());
        assert_eq!(
            parent_record["policy_digest"],
            stellar_agent_core::hex::encode(&p.policy.digest())
        );
        assert_eq!(parent_record["profile"], child_record["profile"]);
        assert_eq!(parent_record["chain"], child_record["chain"]);
        assert_eq!(
            parent_record["policy_sequence"],
            child_record["policy_sequence"]
        );
        assert_eq!(
            parent_record["policy_digest"],
            child_record["policy_digest"]
        );
        assert_eq!(
            parent_record["approval_nonce"],
            child_record["approval_nonce"]
        );
        assert_eq!(
            parent_record["approval_expires_ms"],
            child_record["approval_expires_ms"]
        );
        assert_eq!(
            parent_record["policy_authority"],
            child_record["policy_authority"]
        );
        assert_eq!(p.children(id).len(), 1);
        super::resolve::consume_soroban_intent(
            &p.context,
            child.into_signed(),
            &p.intent_for(&p.root),
            &p.store,
        )
        .unwrap();
        let assert_intent_spend = |store: &PersistedWindowStore| {
            let state = PolicyStateStore::new();
            store
                .load_into_at(p.f.name(), p.context.profile(), &state, p.now)
                .unwrap();
            assert_eq!(
                state.query_window(&payment_key, p.now).unwrap().0,
                10,
                "{authority:?}: retained intent amount"
            );
            assert_eq!(
                state.query_window(&calls_key, p.now).unwrap().1,
                1,
                "{authority:?}: retained intent call count"
            );
        };
        assert!(
            p.wire()["entries"]
                .as_array()
                .is_some_and(|buckets| !buckets.is_empty()),
            "{authority:?}: intent consume persists spend"
        );
        assert_intent_spend(&p.store);
        let reopened = PersistedWindowStore::at_path(p.store.path().to_path_buf());
        assert_intent_spend(&reopened);
        let before = p.bytes();
        let intent = p.intent_for(&p.root);
        let auth_arg = p.authority();
        refused(
            resolve_soroban_intent(p.request(&intent, &auth_arg)).await,
            P::IntentRecordMismatch,
        );
        unchanged(&p, &before);
        assert_intent_spend(&PersistedWindowStore::at_path(p.store.path().to_path_buf()));
        assert_eq!(p.children(id).len(), 1);
    }

    // Invalidating an unused Soroban child of a Used message parent keeps the
    // parent Used, zero intent spend, spent consent, and no second child.
    for authority in [Authority::Approval, Authority::Policy] {
        let mut p =
            Payment::unconsumed(&format!("message-unused-child-{authority:?}"), authority).await;
        let receipt = p.message_receipt();
        let parent_id = receipt.id();
        let consent = p.wire()["approvals"].clone();
        if authority == Authority::Approval {
            assert_eq!(consent["records"][0]["state"], "consumed");
            assert!(consent["records"][0]["consent"].is_object());
        }
        p.receipt = Some(receipt);
        let child = p.resolved().await;
        let child_id = child.id();
        let payment_key = child
            .payload
            .entries
            .iter()
            .find(|entry| matches!(entry.limit(), WindowLimit::Amount { .. }))
            .unwrap()
            .key()
            .clone();
        let calls_key = child
            .payload
            .entries
            .iter()
            .find(|entry| matches!(entry.limit(), WindowLimit::Count { .. }))
            .unwrap()
            .key()
            .clone();
        super::resolve::invalidate_unconsumed(
            &p.store,
            &p.context,
            child_id,
            super::resolve::InvalidationStage::IntentConsumeRefused,
        )
        .unwrap();
        let assert_invalidated_state = |store: &PersistedWindowStore| {
            let state = PolicyStateStore::new();
            store
                .load_into_at(p.f.name(), p.context.profile(), &state, p.now)
                .unwrap();
            assert_eq!(
                state.query_window(&payment_key, p.now).unwrap(),
                (0, 0),
                "{authority:?}: zero intent spend after child invalidation"
            );
            assert_eq!(
                state.query_window(&calls_key, p.now).unwrap(),
                (0, 0),
                "{authority:?}: zero intent calls after child invalidation"
            );
            assert!(
                p.wire()["entries"].as_array().is_none_or(Vec::is_empty),
                "{authority:?}: entries remain empty"
            );
            assert_eq!(p.record(parent_id)["state"], "used");
            assert_eq!(p.record(child_id)["state"], "invalidated");
            assert_eq!(p.wire()["approvals"], consent);
            assert_eq!(p.children(parent_id).len(), 1);
        };
        assert_invalidated_state(&p.store);
        let reopened = PersistedWindowStore::at_path(p.store.path().to_path_buf());
        assert_invalidated_state(&reopened);
        let before = p.bytes();
        let intent = p.intent_for(&p.root);
        let auth_arg = p.authority();
        refused(
            resolve_soroban_intent(p.request(&intent, &auth_arg)).await,
            P::IntentRecordMismatch,
        );
        unchanged(&p, &before);
        assert_invalidated_state(&PersistedWindowStore::at_path(p.store.path().to_path_buf()));
    }

    // Barrier-synchronized concurrent message consumption: one wins, loser
    // refuses NotOpen, and the record stays Used across reopen.
    {
        let p = Payment::unconsumed("message-race-consume", Authority::Approval).await;
        let facts = Payment::message_facts(HOME);
        let auth = p.message_authorization(&facts);
        let id = auth.id();
        let expect = auth.consume_expect(&recomputed(&auth, &facts));
        let binding = consumption(&facts);
        let barrier = std::sync::Barrier::new(2);
        let outcomes: Vec<Result<(), CheckedAuthorizationError>> =
            tokio::task::block_in_place(|| {
                std::thread::scope(|scope| {
                    let handles: Vec<_> = (0..2)
                        .map(|_| {
                            scope.spawn(|| {
                                let store =
                                    PersistedWindowStore::at_path(p.store.path().to_path_buf());
                                barrier.wait();
                                for _ in 0..200 {
                                    match store.consume_authorization(
                                        p.context.profile(),
                                        id,
                                        &expect,
                                        &binding,
                                    ) {
                                        Ok(_) => return Ok(()),
                                        Err(
                                            crate::policy_state::WindowStoreError::WriterLocked,
                                        ) => {
                                            std::thread::sleep(std::time::Duration::from_millis(5));
                                        }
                                        Err(error) => {
                                            return Err(super::refusal::store_error(error));
                                        }
                                    }
                                }
                                panic!("competing message consume remained locked");
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|handle| handle.join().unwrap())
                        .collect()
                })
            });
        assert_eq!(
            outcomes.iter().filter(|r| r.is_ok()).count(),
            1,
            "{outcomes:?}"
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|r| matches!(r, Err(CheckedAuthorizationError::Refused(P::NotOpen))))
                .count(),
            1,
            "{outcomes:?}"
        );
        assert_eq!(p.record(id)["state"], "used");
        assert!(!p.reopened_open().contains(&id));
    }

    // Barrier-synchronized concurrent authenticated continuations against one
    // Used message parent with distinct payment roots: one child mints, loser
    // refuses IntentRecordMismatch under the parent one-child check.
    {
        let mut p = Payment::unconsumed("message-race-child", Authority::Policy).await;
        p.receipt = Some(p.message_receipt());
        let parent_id = p.receipt.as_ref().unwrap().id();
        let mut alt_root = p.root.clone();
        let stellar_xdr::SorobanAuthorizedFunction::ContractFn(function) = &mut alt_root.function
        else {
            unreachable!();
        };
        let mut args = function.args.to_vec();
        args[2] = stellar_xdr::ScVal::I128(stellar_xdr::Int128Parts { hi: 0, lo: 11 });
        function.args = args.try_into().unwrap();
        let roots = [p.root.clone(), alt_root];
        let handle = tokio::runtime::Handle::current();
        let barrier = std::sync::Barrier::new(2);
        let outcomes: Vec<Result<AuthorizationId, CheckedAuthorizationError>> =
            tokio::task::block_in_place(|| {
                std::thread::scope(|scope| {
                    let handles: Vec<_> = roots
                        .iter()
                        .map(|root| {
                            scope.spawn(|| {
                                let store =
                                    PersistedWindowStore::at_path(p.store.path().to_path_buf());
                                let intent = p.intent_for(root);
                                let authority = p.authority();
                                barrier.wait();
                                for _ in 0..200 {
                                    let mut req = p.request(&intent, &authority);
                                    req.store = &store;
                                    match handle.block_on(resolve_soroban_intent(req)) {
                                        Ok(child) => return Ok(child.id()),
                                        Err(CheckedAuthorizationError::Refused(
                                            P::StoreUnavailable,
                                        )) => {
                                            std::thread::sleep(std::time::Duration::from_millis(5));
                                        }
                                        Err(error) => return Err(error),
                                    }
                                }
                                panic!("competing continuation remained locked");
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|handle| handle.join().unwrap())
                        .collect()
                })
            });
        assert_eq!(
            outcomes.iter().filter(|r| r.is_ok()).count(),
            1,
            "{outcomes:?}"
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|r| matches!(
                    r,
                    Err(CheckedAuthorizationError::Refused(P::IntentRecordMismatch))
                ))
                .count(),
            1,
            "{outcomes:?}"
        );
        let winner_id = outcomes
            .iter()
            .find_map(|r| r.as_ref().ok().copied())
            .unwrap();
        assert_eq!(p.children(parent_id).len(), 1);
        assert_eq!(p.record(parent_id)["state"], "used");
        assert_eq!(p.reopened_open(), vec![winner_id]);
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn message_receipt_owner_precedes_continuation_requests() {
    let p = Payment::new("message-owner", CheckedConsumer::X402Authenticated).await;
    let other = p.other_store();
    let intent = p.intent_for(&p.root);
    let authority = p.authority();
    let mut request = p.request(&intent, &authority);
    request.store = &other;
    let before = p.bytes();
    refused(resolve_soroban_intent(request).await, P::StoreMismatch);
    assert!(p.methods().await.is_empty());
    assert!(!other.path().exists());
    unchanged(&p, &before);

    // Creating another fixture installs a fresh mock keyring. The original
    // store's authenticated bytes are compared directly through a reopened handle.
    let foreign = Payment::unconsumed("message-foreign-owner", Authority::Approval).await;
    let intent = foreign.intent_for(&foreign.root);
    let authority = foreign.authority();
    let mut request = foreign.request(&intent, &authority);
    request.authenticated = p.receipt.as_ref();
    let foreign_before = foreign.bytes();
    refused(resolve_soroban_intent(request).await, P::ProfileMismatch);
    assert!(foreign.methods().await.is_empty());
    assert_eq!(p.bytes(), before);
    let reopened = PersistedWindowStore::at_path(p.store.path().to_path_buf());
    assert_eq!(std::fs::read(reopened.path()).unwrap(), before);
    unchanged(&foreign, &foreign_before);
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn authenticated_intent_names_its_message_parent() {
    let p = Payment::new("message-parent", CheckedConsumer::X402Authenticated).await;
    let parent = p.receipt.as_ref().unwrap().id();
    let auth = p.resolved().await;
    let record = p.record(auth.id());
    assert_eq!(record["parent"], serde_json::to_value(parent).unwrap());
    assert_eq!(record["domain"], "soroban");
    assert_eq!(record["consumer"], "x402_authenticated");
    assert_eq!(p.record(parent)["state"], "used");
    assert_eq!(auth.header.profile, p.context.profile_name());
    assert_eq!(auth.header.chain, Caip2::Testnet);
}

async fn pairing_refusal(case: &str, expected: P) {
    let mut p = Payment::new(
        &format!("message-pair-{case}"),
        CheckedConsumer::X402Authenticated,
    )
    .await;
    let replacement = if case == "plain" {
        Some(p.another_approval(None, true))
    } else if case == "home" {
        Some(p.another_approval(Some("other.example.com"), true))
    } else {
        None
    };
    let authority = if let Some((witness, _)) = &replacement {
        super::authority::ProtectedAuthority::from_decision(&p.decision, Some(witness)).unwrap()
    } else {
        p.authority()
    };
    let mut intent = p.intent_for(&p.root);
    if case == "create" {
        intent.consumer = CheckedConsumer::X402Create;
    }
    let mut request = p.request(&intent, &authority);
    if case == "absent" {
        request.authenticated = None;
    }
    if let Some((_, link)) = replacement {
        request.operation = link;
    }
    let before = p.bytes();
    refused(resolve_soroban_intent(request).await, expected);
    unchanged(&p, &before);
    assert!(p.children(p.receipt.as_ref().unwrap().id()).is_empty());
}

macro_rules! pairing_case {
    ($name:ident, $case:literal, $expected:ident) => {
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn $name() {
            pairing_refusal($case, P::$expected).await;
        }
    };
}

pairing_case!(
    authenticated_intent_without_receipt_refuses,
    "absent",
    IntentRecordMismatch
);
pairing_case!(
    create_intent_with_receipt_refuses,
    "create",
    ConsumerMismatch
);
pairing_case!(
    authenticated_intent_plain_subject_refuses,
    "plain",
    ApprovalSubjectMismatch
);
pairing_case!(
    authenticated_intent_other_receipt_domain_refuses,
    "home",
    ApprovalSubjectMismatch
);

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn policy_authority_refuses_a_scope_mismatch() {
    use stellar_agent_core::protected::decision::{AuthorityScope, ProtectedDecision};
    for kind in [Authority::Policy, Authority::Approval] {
        let p = Payment::unconsumed(&format!("message-scope-{kind:?}"), kind).await;
        let facts = Payment::message_facts(HOME);
        let intent = p.intent_for(&p.root);
        let before = p.bytes();
        for scope in [
            AuthorityScope::Classic,
            AuthorityScope::X402Authenticated {
                home_domain: "other.example.com".into(),
                tool: "stellar_x402_authenticated_payment".into(),
            },
        ] {
            let decision = ProtectedDecision::for_test(
                stellar_agent_core::policy::Decision::Allow,
                None,
                p.policy.digest(),
                p.policy.sequence(),
                0,
                p.context.profile_name(),
                Caip2::Testnet.caip2_str(),
                p.now,
                600_000,
                scope,
            );
            let authority = super::authority::ProtectedAuthority::from_decision(
                &decision,
                (kind == Authority::Approval).then_some(&p.proof),
            )
            .unwrap();
            let (warnings, guard) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
            let error =
                resolve_message_sign(p.message_request(&intent, &facts, &authority)).unwrap_err();
            assert_eq!(
                stellar_agent_core::error::WalletError::from(error.clone()).code(),
                "network.mainnet_authorization_refused"
            );
            refused::<()>(Err(error), P::AuthorityScopeMismatch);
            assert_eq!(
                warnings.seen()[0]["precondition"].trim_matches('"'),
                "authority_scope_mismatch"
            );
            drop(guard);
            unchanged(&p, &before);
        }
        p.message_authorization(&facts);
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn captured_approval_end_bounds_message() {
    let mut p = Payment::unconsumed("message-original-end", Authority::Approval).await;
    p.decision.bound_governing_ttl(30_001);
    let end = p.now + 30_001;
    p.clock.set(p.now + 1_234);
    let facts = Payment::message_facts(HOME);
    let auth = p.message_authorization(&facts);
    assert_eq!(auth.expires_at_ms(), end);
    assert_eq!(auth.header.signer.role, super::SignerRole::Sep10Ephemeral);
    let reopened = PersistedWindowStore::at_path(p.store.path().to_path_buf());
    let records = reopened
        .open_authorizations(p.context.profile(), p.now + 1_234)
        .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].expires_at_ms, end);
    assert_eq!(p.record(auth.id())["approval_expires_ms"], end);
    assert!(p.record(auth.id())["parent"].is_null());
    assert!(p.wire()["holds"].as_array().is_none_or(Vec::is_empty));
    p.clock.set(end);
    let intent = p.intent_for(&p.root);
    let authority = p.authority();
    refused(
        resolve_message_sign(p.message_request(&intent, &facts, &authority)),
        P::Expired,
    );
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn missing_record_refuses_with_its_own_precondition() {
    let mut p = Payment::matching_payment_tools("message-missing-record").await;
    for home in [None, Some(HOME)] {
        let (witness, _) = p.another_approval(home, false);
        let authority =
            super::authority::ProtectedAuthority::from_decision(&p.decision, Some(&witness))
                .unwrap();
        let mut intent = p.intent_for(&p.root);
        if home.is_none() {
            intent.consumer = CheckedConsumer::X402Create;
        }
        let mut request = p.request(&intent, &authority);
        if home.is_none() {
            request.authenticated = None;
        }
        let before = p.bytes();
        refused(resolve_soroban_intent(request).await, P::ApprovalNotFound);
        unchanged(&p, &before);
        if home.is_some() {
            let facts = Payment::message_facts(HOME);
            refused(
                resolve_message_sign(p.message_request(&intent, &facts, &authority)),
                P::ApprovalNotFound,
            );
            unchanged(&p, &before);
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn message_mint_without_identity_refuses() {
    let p = Payment::unconsumed("message-no-operation", Authority::Approval).await;
    let facts = Payment::message_facts(HOME);
    let intent = p.intent_for(&p.root);
    let authority = p.authority();
    let mut req = p.message_request(&intent, &facts, &authority);
    req.approval_operation = None;
    let before = p.bytes();
    let reads = crate::policy_state::approvals::facade_calls::count(p.store.path());
    refused(resolve_message_sign(req), P::ApprovalNonceReused);
    assert_eq!(
        crate::policy_state::approvals::facade_calls::count(p.store.path()) - reads,
        1
    );
    unchanged(&p, &before);
    let facts = crate::policy_state::ApprovalStatus::new(&p.store, p.context.profile())
        .facts_by_nonce(p.proof.nonce())
        .unwrap()
        .unwrap();
    assert_eq!(
        facts.record().disposition,
        stellar_agent_core::approval::witness::ApprovalDisposition::Pending
    );
    assert!(
        p.wire()["authorizations"]
            .as_array()
            .is_none_or(Vec::is_empty)
    );
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn second_message_mint_refuses_reuse() {
    let p = Payment::unconsumed("message-nonce-replay", Authority::Approval).await;
    let mut facts = Payment::message_facts(HOME);
    p.message_authorization(&facts);
    let before = p.bytes();
    let intent = p.intent_for(&p.root);
    let authority = p.authority();
    for content in [2, 3] {
        facts.content_digest = [content; 32];
        refused(
            resolve_message_sign(p.message_request(&intent, &facts, &authority)),
            P::ApprovalNonceReused,
        );
        unchanged(&p, &before);
    }
    assert_eq!(
        p.wire()["authorizations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["approval_nonce"] == p.proof.nonce())
            .count(),
        1
    );
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn used_parent_payment_refuses_after_revocation() {
    for case in [
        "used-then-revoked",
        "revoked-before-use",
        "wrong-parent",
        "wrong-operation",
        "plain",
        "used",
        "at-cap",
        "before-consent",
    ] {
        let mut p = if case == "plain" {
            Payment::denying_authenticated("message-revoke-plain").await
        } else {
            Payment::unconsumed(&format!("message-revoke-{case}"), Authority::Approval).await
        };
        if case != "revoked-before-use" && p.receipt.is_none() {
            p.receipt = Some(p.message_receipt());
        }
        if case == "wrong-parent" {
            let (witness, link) = p.another_approval(Some(HOME), true);
            p.proof = witness;
            p.link = link.unwrap();
        }
        let facts = crate::policy_state::ApprovalStatus::new(&p.store, p.context.profile())
            .facts_by_nonce(p.proof.nonce())
            .unwrap()
            .unwrap();
        let consumed_at = facts.record().consumed_at_ms;
        assert_eq!(
            consumed_at.is_some(),
            !matches!(case, "wrong-parent" | "revoked-before-use")
        );
        let consent = facts.record().consent.as_ref().unwrap();
        let cap = consent.execution_expires_at_ms.min(p.proof.expires_at_ms());
        match case {
            "used" => {}
            "at-cap" => p.clock.set(cap),
            "before-consent" => p.clock.set(consent.consent_at_ms - 1),
            _ => p.revoke_approval(),
        }
        let before = p.bytes();
        let mut intent = p.intent_for(&p.root);
        let authority = p.authority();
        if case == "revoked-before-use" {
            refused(
                resolve_message_sign(p.message_request(
                    &intent,
                    &Payment::message_facts(HOME),
                    &authority,
                )),
                P::ApprovalRevoked,
            );
            unchanged(&p, &before);
            continue;
        }
        if case == "plain" {
            intent.consumer = CheckedConsumer::X402Create;
        }
        let mut request = p.request(&intent, &authority);
        if case == "plain" {
            request.authenticated = None;
        }
        if case == "wrong-operation" {
            request.operation = Some(crate::policy_state::OperationLink {
                operation_id: crate::policy_state::OperationId::from_bytes([99; 16]),
                attempt_index: 1,
            });
        }
        let result = resolve_soroban_intent(request).await;
        if case == "used" {
            let child = result.unwrap();
            assert!(child.expires_at_ms() <= cap);
            let retained = crate::policy_state::ApprovalStatus::new(&p.store, p.context.profile())
                .facts_by_nonce(p.proof.nonce())
                .unwrap()
                .unwrap();
            assert_eq!(retained.record().consumed_at_ms, consumed_at);
            p.reopened_open();
            assert_eq!(p.children(p.receipt.as_ref().unwrap().id()).len(), 1);
            p.clock.set(cap);
            refused(
                resolve_soroban_intent(p.request(&intent, &authority)).await,
                P::ApprovalExpired,
            );
        } else {
            refused(
                result,
                if matches!(case, "at-cap" | "before-consent") {
                    P::ApprovalExpired
                } else {
                    P::ApprovalRevoked
                },
            );
            unchanged(&p, &before);
        }
        assert_eq!(p.record(p.receipt.as_ref().unwrap().id())["state"], "used");
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn message_mint_leaves_the_operation_waiting() {
    let p = Payment::new("message-waiting", CheckedConsumer::X402Authenticated).await;
    let facts = crate::policy_state::ApprovalStatus::new(&p.store, p.context.profile())
        .facts_by_nonce(p.proof.nonce())
        .unwrap()
        .unwrap();
    assert_eq!(
        facts.record().disposition,
        stellar_agent_core::approval::witness::ApprovalDisposition::Consumed
    );
    assert_eq!(facts.record().operation_id, *p.link.operation_id.as_bytes());
    let parent = p.receipt.as_ref().unwrap().id();
    assert!(p.record(parent)["operation"].is_null());
    let wire = p.wire();
    let operation = wire["operations"]["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == serde_json::to_value(p.link.operation_id).unwrap())
        .unwrap();
    assert_eq!(
        operation["state"],
        serde_json::to_value(crate::policy_state::OperationState::AwaitingApproval).unwrap()
    );
    assert!(operation["authority"].is_null());
    assert!(operation["attempts"].as_array().is_none_or(Vec::is_empty));
    let cap = facts
        .record()
        .consent
        .as_ref()
        .unwrap()
        .execution_expires_at_ms
        .min(p.proof.expires_at_ms());
    let child = p.resolved().await;
    assert!(child.expires_at_ms() <= cap);
    assert_eq!(p.children(parent).len(), 1);
    p.adopt_operation();
    let wire = p.wire();
    let adopted = wire["operations"]["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == serde_json::to_value(p.link.operation_id).unwrap())
        .unwrap();
    assert!(!adopted["authority"].is_null());
    let execution = adopted["execution_expires_at_ms"].as_u64().unwrap();
    assert!(child.expires_at_ms() <= execution && execution <= cap);
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn authenticated_intent_evaluates_the_authenticated_rule() {
    let mut p = Payment::denying_authenticated("message-evaluated-tool").await;
    let (plain, link) = p.another_approval(None, true);
    let authority = p.authority();
    let intent = p.intent_for(&p.root);
    let before = p.bytes();
    let result = resolve_soroban_intent(p.request(&intent, &authority)).await;
    assert!(
        matches!(result, Err(CheckedAuthorizationError::PolicyDenied(_))),
        "{result:?}"
    );
    unchanged(&p, &before);
    let decision = stellar_agent_core::protected::decision::ProtectedDecision::for_test(
        stellar_agent_core::policy::Decision::Allow,
        None,
        p.policy.digest(),
        p.policy.sequence(),
        0,
        p.context.profile_name(),
        p.context.chain().caip2_str(),
        p.now,
        600_000,
        stellar_agent_core::protected::decision::AuthorityScope::Classic,
    );
    let authority =
        super::authority::ProtectedAuthority::from_decision(&decision, Some(&plain)).unwrap();
    let mut intent = p.intent_for(&p.root);
    intent.consumer = CheckedConsumer::X402Create;
    let mut request = p.request(&intent, &authority);
    request.authenticated = None;
    request.operation = link;
    resolve_soroban_intent(request).await.unwrap();
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn message_branch_state_matrix() {
    for (case, expected) in [
        ("kind", Some(P::ApprovalKindMismatch)),
        ("subject", Some(P::ApprovalSubjectMismatch)),
        ("signed-times", Some(P::ApprovalExpiry)),
        ("receipt", Some(P::ApprovalReceiptMismatch)),
        ("waiting", Some(P::ApprovalConsentMissing)),
        ("waiting-ended", Some(P::ApprovalExpired)),
        ("live", None),
        ("revoked", Some(P::ApprovalRevoked)),
        ("revoked-expired", Some(P::ApprovalExpired)),
        ("expired", Some(P::ApprovalExpired)),
        ("other-operation", Some(P::ApprovalNonceReused)),
        ("consumed", Some(P::ApprovalNonceReused)),
        ("missing", Some(P::ApprovalNotFound)),
    ] {
        let mut p =
            Payment::unconsumed(&format!("message-record-{case}"), Authority::Approval).await;
        let facts = Payment::message_facts(HOME);
        let comparison = matches!(
            case,
            "kind" | "subject" | "signed-times" | "receipt" | "waiting" | "waiting-ended"
        )
        .then(|| p.approval_record_case(case));
        let missing = if case == "missing" {
            Some(p.another_approval(Some(HOME), false).0)
        } else {
            None
        };
        if case.starts_with("revoked") {
            p.revoke_approval();
        }
        if case.ends_with("expired") || case == "waiting-ended" {
            p.clock.set(
                comparison
                    .as_ref()
                    .map_or(&p.proof, |(w, _)| w)
                    .expires_at_ms(),
            );
        }
        if case == "consumed" {
            let mut other = facts.clone();
            other.content_digest = [2; 32];
            p.message_authorization(&other);
        }
        let authority = super::authority::ProtectedAuthority::from_decision(
            &p.decision,
            Some(
                comparison
                    .as_ref()
                    .map_or_else(|| missing.as_ref().unwrap_or(&p.proof), |(w, _)| w),
            ),
        )
        .unwrap();
        let intent = p.intent_for(&p.root);
        let mut request = p.message_request(&intent, &facts, &authority);
        if let Some((_, link)) = comparison.as_ref() {
            request.approval_operation = Some(link.operation_id);
        }
        if case == "other-operation" {
            request.approval_operation =
                Some(crate::policy_state::OperationId::from_bytes([99; 16]));
        }
        let before = p.bytes();
        let reads = crate::policy_state::approvals::facade_calls::count(p.store.path());
        let result = resolve_message_sign(request);
        if let Some(expected) = expected {
            refused(result, expected);
            unchanged(&p, &before);
        } else {
            result.unwrap();
        }
        assert_eq!(
            crate::policy_state::approvals::facade_calls::count(p.store.path()) - reads,
            usize::from(!case.ends_with("expired") && case != "waiting-ended"),
            "{case}"
        );
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn message_revocation_refuses_before_consumption() {
    let p = Payment::unconsumed("message-revoked-consume", Authority::Approval).await;
    let auth = p.message_authorization(&Payment::message_facts(HOME));
    let id = auth.id();
    p.revoke_approval();
    let before = p.wire();
    refused(
        consume_message_sign(&p.context, auth, &p.store),
        P::ApprovalRevoked,
    );
    let after = p.wire();
    assert_eq!(after["approvals"], before["approvals"]);
    assert_eq!(after["entries"], before["entries"]);
    assert_eq!(p.record(id)["state"], "invalidated");
    p.reopened_open();
    assert_eq!(p.wire()["approvals"], before["approvals"]);
    assert_eq!(p.record(id)["state"], "invalidated");
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn message_store_failures_preserve_authority() {
    for kind in [Authority::Policy, Authority::Approval] {
        let p = Payment::unconsumed(&format!("message-persistence-{kind:?}"), kind).await;
        let facts = Payment::message_facts(HOME);
        let intent = p.intent_for(&p.root);
        let authority = p.authority();
        let request = p.message_request(&intent, &facts, &authority);
        let before = p.bytes();
        {
            let _failure = crate::policy_state::store::fail_store_writes();
            refused(resolve_message_sign(request), P::StoreUnavailable);
        }
        unchanged(&p, &before);
        let auth = p.message_authorization(&facts);
        let id = auth.id();
        let before = p.bytes();
        {
            let _failure = crate::policy_state::store::fail_store_writes();
            refused(
                consume_message_sign(&p.context, auth, &p.store),
                P::StoreUnavailable,
            );
        }
        unchanged(&p, &before);
        assert_eq!(p.record(id)["state"], "open");
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn message_expiry_and_invalidation_preserve_consent() {
    for kind in [Authority::Policy, Authority::Approval] {
        for expired in [false, true] {
            let p = Payment::unconsumed(&format!("message-ended-{kind:?}-{expired}"), kind).await;
            let auth = p.message_authorization(&Payment::message_facts(HOME));
            let id = auth.id();
            if expired {
                p.clock.set(auth.expires_at_ms());
            } else {
                p.store
                    .invalidate_authorization(p.context.profile(), id, "test invalidation")
                    .unwrap();
            }
            let before = p.wire();
            refused(consume_message_sign(&p.context, auth, &p.store), P::NotOpen);
            assert_eq!(p.wire()["approvals"], before["approvals"]);
            assert_eq!(p.wire()["entries"], before["entries"]);
            assert_ne!(p.record(id)["state"], "open");
            p.reopened_open();
            assert_eq!(p.wire()["approvals"], before["approvals"]);
            assert_ne!(p.record(id)["state"], "open");
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn message_settled_cleanup_commits_peer_expiry() {
    let p = Payment::unconsumed("message-settled-maintenance", Authority::Policy).await;
    let mut peer_facts = Payment::message_facts(HOME);
    peer_facts.content_digest = [2; 32];
    let peer = p.message_authorization(&peer_facts);
    let peer_id = peer.id();
    let peer_end = peer.expires_at_ms();
    p.clock.set(p.now + 1);
    let facts = Payment::message_facts(HOME);
    let auth = p.message_authorization(&facts);
    assert!(auth.expires_at_ms() > peer_end);
    let id = auth.id();
    p.store
        .consume_authorization(
            p.context.profile(),
            id,
            &auth.consume_expect(&recomputed(&auth, &facts)),
            &consumption(&facts),
        )
        .unwrap();
    let before = p.wire();
    assert_eq!(p.record(peer_id)["state"], "open");
    assert_eq!(p.record(id)["state"], "used");
    p.clock.set(peer_end);
    take_message_cleanup_entries();
    refused(consume_message_sign(&p.context, auth, &p.store), P::NotOpen);
    assert_eq!(take_message_cleanup_entries(), 1);
    assert_eq!(p.record(id)["state"], "used");
    assert_eq!(p.record(peer_id)["state"], "expired");
    assert_eq!(p.wire()["approvals"], before["approvals"]);
    assert_eq!(p.wire()["entries"], before["entries"]);
    p.reopened_open();
    assert_eq!(p.record(id)["state"], "used");
    assert_eq!(p.record(peer_id)["state"], "expired");
    assert_eq!(p.wire()["approvals"], before["approvals"]);
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn message_consume_foreign_profiles_precede_audit() {
    for poison in [false, true] {
        let p =
            Payment::unconsumed(&format!("message-owner-a-{poison}"), Authority::Approval).await;
        let auth = p.message_authorization(&Payment::message_facts(HOME));
        if poison {
            let writer = auth.header.audit.writer().clone();
            let _ = std::panic::catch_unwind(move || {
                let _held = writer.lock().unwrap();
                panic!("poison the writer");
            });
        } else {
            p.lag_audit_anchor();
        }
        let before = p.bytes();
        let other =
            Payment::unconsumed(&format!("message-owner-b-{poison}"), Authority::Approval).await;
        let other_before = other.bytes();
        take_message_cleanup_entries();
        let (warnings, guard) =
            stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
        refused(
            consume_message_sign(&other.context, auth, &other.store),
            P::ProfileMismatch,
        );
        let warnings = warnings.seen();
        drop(guard);
        assert_eq!(warnings.len(), 1);
        assert_eq!(
            warnings[0]["path"].trim_matches('"'),
            "consume_message_sign"
        );
        assert_eq!(
            warnings[0]["precondition"].trim_matches('"'),
            "profile_mismatch"
        );
        assert_eq!(take_message_cleanup_entries(), 0);
        assert_eq!(p.bytes(), before);
        let reopened = PersistedWindowStore::at_path(p.store.path().to_path_buf());
        assert_eq!(std::fs::read(reopened.path()).unwrap(), before);
        unchanged(&other, &other_before);
        assert!(p.methods().await.is_empty());
        assert!(other.methods().await.is_empty());
    }
}
