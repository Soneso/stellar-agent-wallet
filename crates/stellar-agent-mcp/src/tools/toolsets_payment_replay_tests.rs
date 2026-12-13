use super::super::common::DispatchOutcome;
use super::super::pay::PreparedPaymentNonce;
use stellar_xdr::Memo;

#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn consumed_preparation_precedes_refreshed_envelope_binding() {
    consumed_preparation_binding_cases(&[]).await;
}

macro_rules! binding_refusal_test {
    ($name:ident, $case:literal) => {
        #[tokio::test]
        #[serial_test::serial(keyring, mainnet_clock)]
        #[serial_test::serial]
        async fn $name() {
            consumed_preparation_binding_cases(&[$case]).await;
        }
    };
}

binding_refusal_test!(binding_refuses_unconsumed, "unconsumed");
binding_refusal_test!(binding_refuses_foreign_target, "target");
binding_refusal_test!(binding_refuses_foreign_subject, "subject");
binding_refusal_test!(binding_refuses_foreign_expiry, "expiry");
binding_refusal_test!(binding_refuses_expired, "expired");
binding_refusal_test!(binding_refuses_clock_failure, "clock");
binding_refusal_test!(binding_refuses_malformed_nonce, "malformed");
binding_refusal_test!(binding_refuses_unknown_nonce, "unknown");

#[allow(clippy::unwrap_used, reason = "test fixtures and assertions")]
async fn consumed_preparation_binding_cases(cases: &[&'static str]) {
    use std::sync::Arc;
    use stellar_agent_core::approval::{IntentPayload, MemoFact};
    use stellar_agent_network::operation_entry::{
        IdentityFacts, IntentBaseFacts, classic_intent, intent_envelope,
    };
    use stellar_agent_network::policy_state::{BusinessId, OperationKind, OperationTool};
    let now = 1_800_000_000_500;
    let _network = stellar_agent_network::mainnet::clock::set_now_ms_for_test(now);
    let _wall = super::super::common::tests::mainnet::install_wall_clock(Arc::new(
        stellar_agent_core::timefmt::MockClock::new(move || Ok(now)),
    ));
    let _policy =
        stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(now);
    let f = super::super::common::tests::mainnet::Fixture::new(|raw| {
        super::super::common::tests::mainnet::classic_policy(&raw)
    });
    let server = &f.server;
    let intent = classic_intent(
        IntentBaseFacts {
            chain_id: "stellar:mainnet",
            source: f.envelope.source(),
            policy_digest: server.current_mainnet_policy().unwrap().digest(),
            signed_fee_cap: Some(500),
            profile_fee_cap: None,
            fee_choice: stellar_agent_network::fees::ClassicFeeChoice::ProfileDefault,
            memo: MemoFact::None,
        },
        IntentPayload::Pay {
            destination: f.envelope.destination().into(),
            asset: stellar_agent_core::approval::IntentAsset::Native,
            amount_stroops: 10,
        },
    )
    .unwrap();
    let original = intent_envelope(
        &intent,
        server.context.network_passphrase(),
        2,
        100,
        now / 1000 + 120,
    )
    .unwrap();
    let refreshed = intent_envelope(
        &intent,
        server.context.network_passphrase(),
        2,
        100,
        (now + 2000) / 1000 + 120,
    )
    .unwrap();
    assert_ne!(
        original, refreshed,
        "a whole-second boundary changes the envelope"
    );
    let id = BusinessId::parse("consumed-payment").unwrap();
    let mut operation = server
        .canonical_prepare_entry(
            id.clone(),
            stellar_agent_network::mainnet::MainnetConsumer::McpPay,
            f.envelope.source(),
            stellar_agent_network::fees::ClassicFeeChoice::ProfileDefault,
            &Memo::None,
            IdentityFacts::Intent(intent.payload().clone()),
        )
        .unwrap();
    server
        .stage_canonical(
            Some(&mut operation),
            intent.payload().clone(),
            &DispatchOutcome::Allow(super::super::common::AllowOutcome {
                value_effects: None,
                governing_ttl_ms: 600_000,
                now_ms: Some(now),
                decision: None,
                snapshot: None,
            }),
        )
        .unwrap();
    // Model the two lookup inputs after a canonical begin stores its refreshed envelope:
    // the durable binding is fresh, while the consumed preparation keeps its original proof.
    let handle = server
        .prepared_envelope(
            Some(&operation),
            OperationTool::StellarPay,
            OperationKind::Pay,
            refreshed,
        )
        .unwrap()
        .handle
        .unwrap();
    let nonce = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        [7_u8; 48],
    );
    let expires = now + 120_000;
    server.prepared_payments.lock().await.insert(
        nonce.clone(),
        PreparedPaymentNonce {
            handle: handle.clone(),
            subject: stellar_agent_core::approval::subject::approval_subject_classic(&original),
            expires,
            consumed: true,
        },
    );
    assert_eq!(
        super::super::common::assert_business_envelope(
            &server.canonical_envelope(&id, &original).unwrap_err()
        )
        .0,
        "operation.business_id_conflict",
        "the refreshed binding rejects the original bytes"
    );
    let refused = server
        .canonical_payment_envelope(&id, handle.id(), (&original, &nonce, expires))
        .await
        .unwrap_err();
    assert_eq!(
        super::super::common::assert_business_envelope(&refused).0,
        "nonce.replayed",
        "a consumed preparation refuses before the refreshed binding"
    );
    for &case in cases {
        let mut target = handle.id();
        let mut presented_nonce = nonce.clone();
        {
            let mut prepared = server.prepared_payments.lock().await;
            let entry = prepared.get_mut(&nonce).unwrap();
            entry.consumed = case != "unconsumed";
            entry.subject =
                stellar_agent_core::approval::subject::approval_subject_classic(&original);
            entry.expires = expires;
            match case {
                "target" => {
                    target = stellar_agent_network::policy_state::OperationId::from_bytes([0; 16])
                }
                "subject" => entry.subject = [0; 32],
                "expiry" => entry.expires += 1,
                "malformed" => presented_nonce = "invalid".into(),
                "unknown" => {
                    presented_nonce = base64::Engine::encode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        [8_u8; 48],
                    )
                }
                _ => {}
            }
        }
        let _wall = super::super::common::tests::mainnet::install_wall_clock(Arc::new(
            stellar_agent_core::timefmt::MockClock::new(move || match case {
                "expired" => Ok(expires),
                "clock" => Err(
                    stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                        detail: "test clock unavailable".into(),
                        source: None,
                    },
                ),
                _ => Ok(now),
            }),
        ));
        let window_before = std::fs::read(server.window_store.path()).unwrap();
        let inbox = server.resolve_approval_dir().unwrap().join("operator.toml");
        let inbox_before = std::fs::read(&inbox).ok();
        let refused = server
            .canonical_payment_envelope(&id, target, (&original, &presented_nonce, expires))
            .await
            .unwrap_err();
        assert_eq!(
            super::super::common::assert_business_envelope(&refused).0,
            if case == "clock" {
                "wallet.clock_error"
            } else {
                "operation.business_id_conflict"
            },
            "{case} keeps its refusal precedence"
        );
        assert_eq!(
            std::fs::read(server.window_store.path()).unwrap(),
            window_before
        );
        assert_eq!(std::fs::read(&inbox).ok(), inbox_before);
        assert_eq!(
            server.prepared_payments.lock().await[&nonce].consumed,
            case != "unconsumed",
            "the lookup leaves nonce consumption unchanged"
        );
    }
    server.prepared_payments.lock().await.clear();
    assert!(
        server
            .canonical_payment_envelope(
                &id,
                handle.id(),
                (handle.envelope_xdr().unwrap(), &nonce, expires)
            )
            .await
            .is_ok(),
        "a bound envelope proceeds to the existing commit checks"
    );
    assert_eq!(f.seed_reads.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(server.replay_window.lock().await.is_empty());
}
