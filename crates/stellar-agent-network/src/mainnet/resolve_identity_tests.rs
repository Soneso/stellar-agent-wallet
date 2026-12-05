//! Identity and storage checks; private receipts below are not consumed evidence.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use super::*;
use crate::mainnet::authorization::tests::typed_header::{assemble, inputs};
use crate::mainnet::{MainnetPrecondition as P, MessageDomain};
use stellar_agent_core::profile::caip2::Caip2;
use stellar_xdr::{
    MuxedAccount, ReadXdr as _, ScAddress, TransactionEnvelope, Uint256, WriteXdr as _,
};

fn refusal<T>(result: Result<T, MainnetAuthorizationError>, expected: P) {
    match result {
        Err(MainnetAuthorizationError::Refused(actual)) => assert_eq!(actual, expected),
        Err(other) => panic!("expected {expected:?}, got {other:?}"),
        Ok(_) => panic!("expected {expected:?}, succeeded"),
    }
}

fn account(key: [u8; 32]) -> String {
    stellar_strkey::ed25519::PublicKey(key)
        .to_string()
        .to_string()
}

fn message_facts() -> MessageFacts {
    MessageFacts {
        domain: MessageDomain {
            home_domain: "merchant.example".into(),
            web_auth_domain: "auth.example".into(),
            server_key: [71; 32],
        },
        content_digest: [72; 32],
        ephemeral_public_key: [73; 32],
    }
}

fn consumers() -> [(MainnetConsumer, &'static str, &'static str, ApprovedKind); 8] {
    use MainnetConsumer::*;
    [
        (
            CliPay,
            "stellar_pay_commit",
            "stellar_pay",
            ApprovedKind::Payment,
        ),
        (
            CliCreateAccount,
            "stellar_create_account_commit",
            "stellar_create_account",
            ApprovedKind::Payment,
        ),
        (
            CliTrustline,
            "stellar_trustline_commit",
            "stellar_trustline",
            ApprovedKind::Trustline,
        ),
        (
            CliClaim,
            "stellar_claim_commit",
            "stellar_claim",
            ApprovedKind::Claim,
        ),
        (
            McpPay,
            "stellar_pay_commit",
            "stellar_pay_commit",
            ApprovedKind::Payment,
        ),
        (
            McpCreateAccount,
            "stellar_create_account_commit",
            "stellar_create_account_commit",
            ApprovedKind::Payment,
        ),
        (
            McpTrustline,
            "stellar_trustline_commit",
            "stellar_trustline_commit",
            ApprovedKind::Trustline,
        ),
        (
            McpClaim,
            "stellar_claim_commit",
            "stellar_claim_commit",
            ApprovedKind::Claim,
        ),
    ]
}

#[test]
#[serial_test::serial]
fn classic_request_identity_rejects_source_and_consumer_substitution() {
    inputs(|context, _, _, _, _, _| classic_identity(context));
}

pub(super) fn classic_identity<C: CheckedChain>(context: &CheckedWriteContext<C>) {
    let signer = [62; 32];
    let source = account(signer);
    let destination = account([63; 32]);
    let credit = crate::Asset::from_code_and_issuer("USD", &account([64; 32])).unwrap();
    for (consumer, decoder, policy, kind) in consumers() {
        let (_, tools) = OperationContext::classic(context, consumer).unwrap();
        assert_eq!(
            (tools.decoder_tool, tools.policy_tool, tools.approved_kind),
            (decoder, policy, kind)
        );
        for variant in 0..3 {
            let mut builder =
                crate::ClassicOpBuilder::new(&source, 7, context.network_passphrase(), 100);
            match consumer {
                MainnetConsumer::CliPay | MainnetConsumer::McpPay => {
                    builder
                        .payment(
                            &destination,
                            stellar_agent_core::StellarAmount::from_stroops(12),
                            if variant == 0 {
                                &crate::Asset::Native
                            } else {
                                &credit
                            },
                        )
                        .unwrap();
                }
                MainnetConsumer::CliCreateAccount | MainnetConsumer::McpCreateAccount => {
                    builder
                        .create_account(
                            &destination,
                            stellar_agent_core::StellarAmount::from_stroops(12),
                        )
                        .unwrap();
                }
                MainnetConsumer::CliTrustline | MainnetConsumer::McpTrustline => {
                    builder
                        .change_trust(&credit, [None, Some(99), Some(0)][variant])
                        .unwrap();
                }
                MainnetConsumer::CliClaim | MainnetConsumer::McpClaim => {
                    builder.claim_claimable_balance(&"01".repeat(32)).unwrap();
                }
                _ => unreachable!(),
            }
            let original = builder.build().unwrap();
            let TransactionEnvelope::Tx(mut original) =
                TransactionEnvelope::from_xdr_base64(&original, stellar_xdr::Limits::none())
                    .unwrap()
            else {
                unreachable!()
            };
            if variant == 2 {
                let mut operations = original.tx.operations.to_vec();
                if let stellar_xdr::OperationBody::Payment(payment) = &mut operations[0].body {
                    payment.destination =
                        MuxedAccount::MuxedEd25519(stellar_xdr::MuxedAccountMed25519 {
                            id: 9,
                            ed25519: Uint256([63; 32]),
                        });
                }
                original.tx.operations = operations.try_into().unwrap();
            }
            for case in 0..7 {
                let mut tx = original.clone();
                let mut ops = tx.tx.operations.to_vec();
                ops[0].source_account = match case {
                    0 | 6 => None,
                    1 | 2 => Some(MuxedAccount::Ed25519(Uint256(signer))),
                    3 => Some(MuxedAccount::Ed25519(Uint256([65; 32]))),
                    4 | 5 => Some(MuxedAccount::MuxedEd25519(
                        stellar_xdr::MuxedAccountMed25519 {
                            id: 7,
                            ed25519: Uint256(if case == 4 { signer } else { [65; 32] }),
                        },
                    )),
                    _ => unreachable!(),
                };
                tx.tx.operations = ops.try_into().unwrap();
                if case == 2 {
                    tx.tx.source_account = MuxedAccount::Ed25519(Uint256([65; 32]));
                }
                if case == 6 {
                    tx.tx.source_account =
                        MuxedAccount::MuxedEd25519(stellar_xdr::MuxedAccountMed25519 {
                            id: 7,
                            ed25519: Uint256(signer),
                        });
                }
                let xdr = TransactionEnvelope::Tx(tx.clone())
                    .to_xdr_base64(stellar_xdr::Limits::none())
                    .unwrap();
                let args =
                    stellar_agent_core::envelope_decode::decode_authoritative_args(&xdr, decoder)
                        .unwrap();
                let (identity, _) = OperationContext::classic(context, consumer).unwrap();
                let checked =
                    identity.classic_source(&tx.tx.source_account, args["source"].as_str(), signer);
                if matches!(case, 0 | 1 | 4) {
                    let checked = checked.unwrap();
                    assert!(std::ptr::eq(checked.context, context));
                    assert_eq!(checked.consumer, consumer);
                    assert_eq!(checked.source, source);
                    let canonical = checked.canonical_use([99; 32]);
                    assert_eq!(canonical.chain_id, C::CHAIN.caip2_str());
                    assert_eq!(canonical.source, source);
                    assert_eq!(canonical.policy_digest, [99; 32]);
                    let original_xdr = TransactionEnvelope::Tx(original.clone())
                        .to_xdr_base64(stellar_xdr::Limits::none())
                        .unwrap();
                    assert_eq!(
                        args,
                        stellar_agent_core::envelope_decode::decode_authoritative_args(
                            &original_xdr,
                            decoder
                        )
                        .unwrap()
                    );
                } else {
                    refusal(checked, P::SourceAccount);
                }
            }
        }
        let (identity, _) = OperationContext::classic(context, consumer).unwrap();
        refusal(
            identity.classic_source(&MuxedAccount::Ed25519(Uint256(signer)), None, signer),
            P::SourceAccount,
        );
    }
    for consumer in [
        MainnetConsumer::X402Create,
        MainnetConsumer::X402Authenticated,
    ] {
        refusal(
            OperationContext::classic(context, consumer),
            P::ConsumerMismatch,
        );
    }
}

#[test]
#[serial_test::serial]
fn specialized_request_identity_is_actual_chain_bound() {
    inputs(|context, store, request, minted, audit, present| {
        let mut header = assemble(context, store, request, minted, audit, present).unwrap();
        receipt_context(context, &header).unwrap();
        header.profile = "foreign".into();
        header.chain = Caip2::Mainnet;
        refusal(receipt_context(context, &header), P::ProfileMismatch);
        header.profile = context.profile_name().into();
        refusal(receipt_context(context, &header), P::ChainMismatch);
        header.chain = Caip2::Testnet;
        receipt_context(context, &header).unwrap();
        let receipt = crate::mainnet::message::tests::storage_receipt(header, message_facts());
        specialized_identity(context, &receipt);
    });
}

fn specialized_identity(
    context: &CheckedWriteContext<crate::Testnet>,
    receipt: &MessageUseReceipt<crate::Testnet>,
) {
    use MainnetConsumer::{X402Authenticated, X402Create};
    for consumer in [X402Create, X402Authenticated] {
        for authenticated in [None, Some(receipt)] {
            let result = OperationContext::intent(context, consumer, authenticated);
            match (consumer, authenticated.is_some()) {
                (X402Create, false) | (X402Authenticated, true) => {
                    let identity = result.unwrap();
                    assert!(std::ptr::eq(identity.context, context));
                    assert_eq!(identity.consumer, consumer);
                }
                (X402Authenticated, false) => refusal(result, P::IntentRecordMismatch),
                _ => refusal(result, P::ConsumerMismatch),
            }
        }
    }
    for consumer in consumers().map(|row| row.0).into_iter().chain([X402Create]) {
        if consumer != X402Create {
            for receipt in [None, Some(receipt)] {
                refusal(
                    OperationContext::intent(context, consumer, receipt),
                    P::ConsumerMismatch,
                );
            }
        }
        refusal(
            OperationContext::message(context, consumer, X402Authenticated),
            P::ConsumerMismatch,
        );
        refusal(
            OperationContext::message(context, X402Authenticated, consumer),
            P::ConsumerMismatch,
        );
    }
    let identity =
        OperationContext::message(context, X402Authenticated, X402Authenticated).unwrap();
    assert!(std::ptr::eq(identity.context, context));
    assert_eq!(identity.consumer, X402Authenticated);
    use sha2::{Digest as _, Sha256};
    let expected: [u8; 32] = Sha256::digest(Caip2::Testnet.network_passphrase().as_bytes()).into();
    assert_eq!(network_id(context), expected);
    identity.network(expected).unwrap();
    refusal(
        identity.network(Sha256::digest(Caip2::Mainnet.network_passphrase().as_bytes()).into()),
        P::IntentNetworkMismatch,
    );
    refusal(identity.network([0; 32]), P::IntentNetworkMismatch);
    let standard =
        stellar_agent_core::profile::Profile::builder_testnet_named("standard", "s", "a", "n", "a")
            .build();
    assert_eq!(
        Sha256::digest(standard.network_passphrase.as_bytes()).as_slice(),
        expected
    );
    let key = [62; 32];
    let payer = ScAddress::Account(stellar_xdr::AccountId(
        stellar_xdr::PublicKey::PublicKeyTypeEd25519(Uint256(key)),
    ));
    assert_eq!(identity.payer(&payer, key).unwrap(), account(key));
    refusal(identity.payer(&payer, [63; 32]), P::IntentPayerMismatch);
    for payer in [
        ScAddress::MuxedAccount(stellar_xdr::MuxedEd25519Account {
            id: 7,
            ed25519: Uint256(key),
        }),
        ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash([1; 32]))),
        ScAddress::MuxedContract(stellar_xdr::MuxedContract {
            id: 7,
            contract_id: stellar_xdr::ContractId(stellar_xdr::Hash([1; 32])),
        }),
        ScAddress::ClaimableBalance(stellar_xdr::ClaimableBalanceId::ClaimableBalanceIdTypeV0(
            stellar_xdr::Hash([2; 32]),
        )),
        ScAddress::LiquidityPool(stellar_xdr::PoolId(stellar_xdr::Hash([3; 32]))),
    ] {
        refusal(identity.payer(&payer, key), P::IntentPayerMismatch);
    }
}

#[test]
#[serial_test::serial]
fn resolver_continuation_types_keep_chain_and_ownership() {
    inputs(|context, store, request, minted, audit, present| {
        let weak = std::sync::Arc::downgrade(audit.writer());
        let before = weak.strong_count();
        let header = assemble(context, store, request, minted, audit, present).unwrap();
        let receipt = IntentUseReceipt {
            header,
            intent: [81; 32],
            root: [82; 32],
            facts: request.bindings,
            authorization_ttl_ms: 83,
            nonce: -84,
            signature_expiration_ledger: 85,
        };
        assert_eq!(format!("{receipt:?}"), "IntentUseReceipt { .. }");
        let entries = Vec::new();
        let submit = SorobanSubmitRequest::<crate::Testnet> {
            context,
            receipt,
            final_envelope_xdr: "proposed",
            signed_auth_entries: &entries,
            store,
        };
        assert!(std::ptr::eq(submit.context, context));
        assert!(std::ptr::eq(submit.store, store));
        assert!(std::ptr::eq(
            submit.signed_auth_entries.as_ptr(),
            entries.as_ptr()
        ));
        assert_eq!(submit.final_envelope_xdr, "proposed");
        assert_eq!(submit.receipt.intent, [81; 32]);
        assert_eq!(submit.receipt.root, [82; 32]);
        assert_eq!(submit.receipt.authorization_ttl_ms, 83);
        assert_eq!(submit.receipt.facts, request.bindings);
        let header = submit.receipt.header;
        assert_eq!(header.profile, context.profile_name());
        assert_eq!(header.chain, Caip2::Testnet);
        assert_eq!(header.id, AuthorizationId::from_bytes([51; 32]));
        assert_eq!((header.issued_at_ms, header.expires_at_ms), (52, 553));
        assert_eq!(header.operation, request.operation);
        assert_eq!(header.intent_digest, request.intent_digest);
        assert_eq!(header.predecessor, request.predecessor);
        assert_eq!(header.policy.sequence, 42);
        assert_eq!(header.policy.digest, [43; 32]);
        assert_eq!(header.signer.public_key, [62; 32]);
        assert_eq!(
            header.signer.role,
            crate::mainnet::SignerRole::Sep10Ephemeral
        );
        assert_eq!(header.domain, request.binding.domain());
        assert_eq!(header.consumer, request.consumer);
        assert_eq!(header.authority.mint_authority(), request.authority);
        assert_eq!(
            header
                .endpoint
                .as_ref()
                .map(|e| (e.authority.as_str(), e.client_id)),
            present.then_some(("endpoint-secret", 61))
        );
        assert_eq!(header.reservation.is_some(), present);
        if let Some(reservation) = &header.reservation {
            assert_eq!(reservation.id(), AuthorizationId::from_bytes([51; 32]));
            assert_eq!(reservation.profile(), context.profile_name());
        }
        assert!(header.submission_anchor.is_none());
        assert_eq!(header.claim.store.path(), store.path());
        assert_eq!(header.audit.profile(), context.profile_name());
        assert_eq!(
            serde_json::to_value(&header.claim.profile).unwrap(),
            serde_json::to_value(context.profile()).unwrap()
        );
        assert_eq!(header.enablement_nonce_digest, [63; 32]);
        assert_eq!(header.witness_subject, present.then_some([64; 32]));
        assert_eq!(header.bindings_digest, [54; 32]);
        let facts = message_facts();
        let receipt = crate::mainnet::message::tests::storage_receipt(header, facts.clone());
        assert_eq!(receipt.id(), AuthorizationId::from_bytes([51; 32]));
        assert_eq!(receipt.home_domain(), facts.domain.home_domain);
        assert_eq!(receipt.content_digest(), facts.content_digest);
        assert_eq!(receipt.ephemeral_public_key(), facts.ephemeral_public_key);
        assert_eq!(
            format!("{receipt:?}"),
            format!(
                "MessageUseReceipt {{ domain: Soroban, id: {:?}, home_domain: \"merchant.example\", .. }}",
                AuthorizationId::from_bytes([51; 32])
            )
        );
        assert_eq!(
            weak.strong_count(),
            before,
            "moves retain exactly one audit lease"
        );
        drop(receipt);
        assert_eq!(
            weak.strong_count(),
            before - 1,
            "one final drop releases one lease"
        );
    });
}

#[test]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
fn resolver_requests_carry_checked_chain() {
    use stellar_agent_core::{
        approval::mainnet_fixtures::{ENABLEMENT_NONCE, MainnetConsentFixture},
        mainnet::{
            decision::{AuthorityScope, MainnetDecision},
            enablement::verify_enablement,
        },
        profile::{
            name::{ProfileNameSource, ResolvedProfileName},
            schema::signer_identity_entry_ref,
            signer_identity::SignerIdentityRecord,
        },
    };
    let key = [62; 32];
    let f = MainnetConsentFixture::on_chain("resolver-request", Caip2::Testnet);
    let mut profile = f.profile().clone();
    profile.mcp_signer_default.account = account(key);
    let profiles = f.home().join("profiles");
    stellar_agent_core::profile::loader::save_to_dir(f.name(), &profile, &profiles).unwrap();
    let context = crate::NetworkContext::testnet_write(
        &profile,
        &ResolvedProfileName::from_flag(f.name()),
        &profiles,
        crate::MainnetEndpointFlags::default(),
    )
    .unwrap();
    let policy = f.current_policy();
    let enablement = verify_enablement(
        &policy,
        f.name(),
        ProfileNameSource::Flag,
        &profile,
        &profiles,
        &|_| Ok(ENABLEMENT_NONCE.into()),
    )
    .unwrap();
    let record = SignerIdentityRecord::signed_for_test(
        key,
        f.name(),
        &profile,
        &ed25519_dalek::SigningKey::from_bytes(&[11; 32]),
    );
    let entry = signer_identity_entry_ref(&profile.mcp_signer_default);
    keyring_core::Entry::new(&entry.service, &entry.account)
        .unwrap()
        .set_password(&record.render().unwrap())
        .unwrap();
    let signer = crate::keyring::enrolled_signer(
        f.name(),
        &profiles,
        &profile,
        crate::keyring::EnrolledRole::Agent,
        &key,
        &policy.owner(),
    )
    .unwrap();
    let decision = MainnetDecision::for_test(
        stellar_agent_core::policy::Decision::Allow,
        None,
        policy.digest(),
        policy.sequence(),
        0,
        f.name(),
        Caip2::Testnet.caip2_str(),
        10,
        1000,
        AuthorityScope::Classic,
    );
    let authority = MainnetAuthority::from_decision(&decision, None).unwrap();
    let client = context.primary_client().unwrap();
    let audit_key = &profile.audit_log_hash_chain_key_id;
    crate::keyring::rotate_keyring_secret_32(&audit_key.service, &audit_key.account).unwrap();
    let audit = || crate::mainnet::audit_readiness::audit_readiness(&profile, f.name()).unwrap();
    let store = PersistedWindowStore::at_path(f.home().join("request-only-window"));
    let root = SorobanAuthorizedInvocation {
        function: stellar_xdr::SorobanAuthorizedFunction::ContractFn(
            stellar_xdr::InvokeContractArgs {
                contract_address: ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash(
                    [1; 32],
                ))),
                function_name: "proposed".try_into().unwrap(),
                args: Vec::new().try_into().unwrap(),
            },
        ),
        sub_invocations: Vec::new().try_into().unwrap(),
    };
    let intent = SorobanIntent {
        consumer: MainnetConsumer::X402Create,
        root_invocation: &root,
        network_id: [87; 32],
    };
    let facts = message_facts();
    let audits = [audit(), audit(), audit()];
    let [classic_audit, intent_audit, message_audit] = audits;
    let classic_writer = std::sync::Arc::downgrade(classic_audit.writer());
    let count = classic_writer.strong_count();
    let mutations = stellar_agent_test_support::keyring_mock::record_mutations().unwrap();
    let clock = crate::clock::set_clock_error_for_test();
    let link = Some(OperationLink {
        operation_id: crate::policy_state::OperationId::from_bytes([90; 16]),
        attempt_index: 91,
    });
    let tx = TxSignRequest::<crate::Testnet> {
        context: &context,
        consumer: MainnetConsumer::McpPay,
        unsigned_envelope_xdr: "invalid proposed XDR",
        client: &client,
        probe_deadline: Duration::from_secs(17),
        witness: None,
        signer: &signer,
        policy: &policy,
        enablement: &enablement,
        authority: &authority,
        audit: classic_audit,
        store: &store,
        operation: link,
        restriction: None,
        sac_payment_context: None,
    };
    assert!(std::ptr::eq(tx.context, &context));
    assert_eq!(tx.context.chain(), Caip2::Testnet);
    assert_eq!(tx.consumer, MainnetConsumer::McpPay);
    assert_eq!(tx.unsigned_envelope_xdr, "invalid proposed XDR");
    assert_eq!(tx.probe_deadline, Duration::from_secs(17));
    assert!(std::ptr::eq(tx.client, &client) && std::ptr::eq(tx.signer, &signer));
    assert!(std::ptr::eq(tx.policy, &policy) && std::ptr::eq(tx.enablement, &enablement));
    assert!(std::ptr::eq(tx.authority, &authority) && std::ptr::eq(tx.store, &store));
    assert_eq!(tx.operation, link);
    assert!(tx.restriction.is_none() && tx.witness.is_none() && tx.sac_payment_context.is_none());
    let req = SorobanIntentRequest::<crate::Testnet> {
        context: &context,
        intent: &intent,
        nonce: -27,
        signature_expiration_ledger: 29,
        client: &client,
        probe_deadline: Duration::from_secs(31),
        witness: None,
        signer: &signer,
        policy: &policy,
        enablement: &enablement,
        authority: &authority,
        audit: intent_audit,
        store: &store,
        authenticated: None,
        operation: link,
    };
    assert!(std::ptr::eq(req.context, &context) && std::ptr::eq(req.intent, &intent));
    assert_eq!((req.nonce, req.signature_expiration_ledger), (-27, 29));
    assert_eq!(req.probe_deadline, Duration::from_secs(31));
    assert!(std::ptr::eq(req.client, &client) && std::ptr::eq(req.signer, &signer));
    assert!(std::ptr::eq(req.policy, &policy) && std::ptr::eq(req.enablement, &enablement));
    assert!(std::ptr::eq(req.authority, &authority) && std::ptr::eq(req.store, &store));
    assert_eq!(req.operation, link);
    assert!(req.authenticated.is_none() && req.witness.is_none());
    let message = MessageSignRequest::<crate::Testnet> {
        context: &context,
        consumer: MainnetConsumer::X402Authenticated,
        intent: &intent,
        message: &facts,
        policy: &policy,
        enablement: &enablement,
        authority: &authority,
        audit: message_audit,
        store: &store,
        approval_operation: link.map(|link| link.operation_id),
    };
    assert!(std::ptr::eq(message.context, &context) && std::ptr::eq(message.intent, &intent));
    assert!(std::ptr::eq(message.message, &facts) && std::ptr::eq(message.policy, &policy));
    assert!(
        std::ptr::eq(message.enablement, &enablement)
            && std::ptr::eq(message.authority, &authority)
    );
    assert!(std::ptr::eq(message.store, &store));
    assert_eq!(message.consumer, MainnetConsumer::X402Authenticated);
    assert_eq!(
        message.approval_operation,
        link.map(|link| link.operation_id)
    );
    assert_eq!(classic_writer.strong_count(), count);
    assert!(mutations.mutations().is_empty());
    assert!(!f.home().join("request-only-window").exists());
    drop((tx, req, message, clock));
    assert_eq!(classic_writer.strong_count(), count - 3);
}
