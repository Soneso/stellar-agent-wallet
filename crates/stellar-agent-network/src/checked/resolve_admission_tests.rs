//! Admission evidence from checked profiles, signed policies and production probes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use super::final_tests::{checked, refused};
use super::{checks::*, *};
use crate::{CheckedEndpointFlags, NetworkContext};
use stellar_agent_core::{
    approval::protected_fixtures::{ENABLEMENT_NONCE, ProtectedConsentFixture},
    policy::{PolicyEngine, ToolValueKind},
    profile::{
        caip2::Caip2,
        name::{ProfileNameSource, ResolvedProfileName},
    },
    protected::enablement::verify_enablement,
};
use stellar_agent_test_support::webauthn::fixture_authenticator;

fn enabled(f: &ProtectedConsentFixture, policy: &VerifiedPolicy) -> EnablementRecord {
    verify_enablement(
        policy,
        f.name(),
        ProfileNameSource::Flag,
        f.profile(),
        &f.home().join("profiles"),
        &|_| Ok(ENABLEMENT_NONCE.into()),
    )
    .unwrap()
}

#[test]
#[serial_test::serial]
fn resolver_foreign_protected_policy_refuses_on_same_profile() {
    let f = ProtectedConsentFixture::on_chain("same", Caip2::Testnet);
    let context = checked(&f);
    let policy = f.current_policy();
    let enablement = enabled(&f, &policy);
    let foreign = ProtectedConsentFixture::on_chain("same", Caip2::Mainnet);
    refused(
        policy_body(&context, &foreign.current_policy(), &enablement),
        CheckedPrecondition::ChainMismatch,
    );
}

#[test]
#[serial_test::serial]
fn resolver_local_host_agreement_uses_the_checked_snapshot() {
    let f = ProtectedConsentFixture::on_chain("host", Caip2::Testnet);
    let context = checked(&f);
    let policy = f.current_policy();
    host_agreement(&context, &enabled(&f, &policy)).unwrap();
    let foreign = ProtectedConsentFixture::with_profile("host", |profile| {
        profile.rpc_url = "https://different.example.invalid/path".into();
        profile.providers.as_mut().unwrap().primary = Some(
            stellar_agent_core::profile::schema::PrimaryProviderRecord::new(
                "different",
                "different.example.invalid",
            ),
        );
    });
    foreign.write_signed(
        &foreign
            .policy_body(2, &[&fixture_authenticator()])
            .replace("rpc.example.invalid", "different.example.invalid"),
    );
    refused(
        host_agreement(&context, &enabled(&foreign, &foreign.current_policy())),
        CheckedPrecondition::EnablementHostMismatch,
    );
}

#[test]
#[serial_test::serial]
fn resolver_descriptor_and_policy_scope_follow_checked_chain() {
    use CheckedConsumer::*;
    use CheckedPrecondition as P;
    let f = ProtectedConsentFixture::on_chain("admission", Caip2::Testnet);
    let context = checked(&f);
    let policy = f.current_policy();
    let enablement = enabled(&f, &policy);
    assert!(std::ptr::eq(
        policy_body(&context, &policy, &enablement).unwrap(),
        policy.protections().unwrap()
    ));
    for (consumer, name) in [
        (CliPay, "stellar_pay"),
        (McpPay, "stellar_pay_commit"),
        (CliCreateAccount, "stellar_create_account"),
        (McpCreateAccount, "stellar_create_account_commit"),
        (CliClaim, "stellar_claim"),
        (McpClaim, "stellar_claim_commit"),
        (CliTrustline, "stellar_trustline"),
        (McpTrustline, "stellar_trustline_commit"),
    ] {
        let (_, tools) = OperationContext::classic(&context, consumer).unwrap();
        assert_eq!(tools.policy_tool, name);
        let tool = descriptor(&context, tools.policy_tool);
        assert_eq!(tool.name, name);
        assert_eq!(tool.chain_id, "stellar:testnet");
        assert!(tool.destructive_hint);
        assert!(!tool.read_only_hint);
        assert!(tool.chain_id_required);
        assert_eq!(tool.value_kind, ToolValueKind::MovesValue);
    }
    for name in [
        "stellar_x402_create_payment",
        "stellar_x402_authenticated_payment",
        "stellar_toolset_invoke",
    ] {
        let tool = descriptor(&context, name);
        assert_eq!(tool.name, name);
        assert_eq!(tool.chain_id, "stellar:testnet");
        assert!(tool.destructive_hint && !tool.read_only_hint && tool.chain_id_required);
        assert_eq!(tool.value_kind, ToolValueKind::MovesValue);
    }
    let args = serde_json::json!({"asset": "native", "amount_stroops": "10",
        "destination": stellar_agent_core::approval::protected_fixtures::ALLOWED_DESTINATION});
    let evaluation = policy
        .engine()
        .evaluate_full(
            &descriptor(&context, "stellar_pay"),
            &args,
            context.profile(),
            None,
            None,
            None,
            None,
            None,
            1000,
        )
        .unwrap();
    assert_eq!(evaluation.rule_ordinal, Some(0));
    let mut wrong_tool = descriptor(&context, "stellar_pay");
    wrong_tool.chain_id = "stellar:mainnet".into();
    assert_eq!(
        policy
            .engine()
            .evaluate_full(
                &wrong_tool,
                &args,
                context.profile(),
                None,
                None,
                None,
                None,
                None,
                1000
            )
            .unwrap()
            .rule_ordinal,
        None
    );

    let unbound = VerifiedPolicy::for_test(policy.digest(), policy.engine());
    refused(
        policy_body(&context, &unbound, &enablement),
        P::ProtectedPolicyMismatch,
    );
    let next_body = f.policy_body(2, &[&fixture_authenticator()]);
    f.write_signed(&next_body);
    let next_policy = f.current_policy();
    let next_enablement = enabled(&f, &next_policy);
    refused(
        policy_body(&context, &policy, &next_enablement),
        P::EnablementSequenceMismatch,
    );

    // Both profile operands refuse independently, including simultaneous sequence defects.
    let foreign = ProtectedConsentFixture::on_chain("foreign", Caip2::Testnet);
    let foreign_policy = foreign.current_policy();
    let foreign_enablement = enabled(&foreign, &foreign_policy);
    refused(
        policy_body(&context, &foreign_policy, &enablement),
        P::ProfileMismatch,
    );
    refused(
        policy_body(&context, &foreign_policy, &next_enablement),
        P::ProfileMismatch,
    );
    refused(
        policy_body(&context, &policy, &foreign_enablement),
        P::ProfileMismatch,
    );
    refused(
        policy_body(&context, &next_policy, &foreign_enablement),
        P::ProfileMismatch,
    );
    refused(
        policy_body(&context, &unbound, &foreign_enablement),
        P::ProtectedPolicyMismatch,
    );

    let mainnet = ProtectedConsentFixture::on_chain("admission", Caip2::Mainnet);
    let mainnet_policy = mainnet.current_policy();
    let mainnet_enablement = enabled(&mainnet, &mainnet_policy);
    assert_eq!(
        mainnet_policy.checked_requirements().unwrap().chain(),
        Caip2::Mainnet
    );
    refused(
        policy_body(&context, &mainnet_policy, &enablement),
        P::ChainMismatch,
    );
    refused(
        policy_body(&context, &mainnet_policy, &next_enablement),
        P::EnablementSequenceMismatch,
    );
    assert_eq!(mainnet_enablement.policy_sequence(), policy.sequence());
    for (tool, ordinal) in [
        (wrong_tool, Some(0)),
        (descriptor(&context, "stellar_pay"), None),
    ] {
        assert_eq!(
            mainnet_policy
                .engine()
                .evaluate_full(
                    &tool,
                    &args,
                    mainnet.profile(),
                    None,
                    None,
                    None,
                    None,
                    None,
                    1000,
                )
                .unwrap()
                .rule_ordinal,
            ordinal
        );
    }

    let standard = stellar_agent_core::profile::schema::Profile::builder_testnet_named(
        "standard", "s", "a", "n", "a",
    )
    .build();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("policy.toml");
    let owner = ed25519_dalek::SigningKey::from_bytes(&[71; 32]);
    let raw = "version = 1\nscope = \"profile:standard\"\n[[rules]]\nmatch = { tool = \"stellar_pay\", chain = \"stellar:testnet\" }\ncriteria = []\ndecision = \"allow\"\nallow_opaque_signing = false\n";
    let load = |raw: &str| {
        use stellar_agent_core::policy::v1::{
            PolicyStateStore,
            verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
        };
        std::fs::write(
            &path,
            stellar_agent_core::approval::protected_fixtures::signed_policy_text(raw, &owner),
        )
        .unwrap();
        load_verified_policy(
            &PolicyLoad {
                path: &path,
                profile: &standard,
                profile_name: "standard",
                owner_pubkey: &owner.verifying_key().to_bytes(),
                owner_source: OwnerKeySource::Keyring,
                window_path: &dir.path().join("window"),
            },
            PolicyStateStore::new(),
            PinMode::CompareOnly,
        )
    };
    let standard_policy = load(raw).unwrap();
    refused(
        policy_body(&context, &standard_policy, &foreign_enablement),
        P::ProtectedPolicyMismatch,
    );
    assert!(
        load(
            &mainnet
                .policy_body(1, &[&fixture_authenticator()])
                .replace("admission", "standard")
        )
        .is_err(),
        "standard profile refuses a protected policy body in its loader"
    );
}

#[tokio::test]
#[serial_test::serial]
async fn resolver_endpoint_matches_checked_chain_and_enabled_host() {
    use CheckedPrecondition as P;
    use stellar_agent_core::error::{NetworkError, WalletError};
    use stellar_agent_test_support::{EchoIdResponder, signed_envelope::get_network_result};
    use wiremock::{Mock, MockServer, Respond as _, ResponseTemplate, matchers::body_partial_json};
    let f = ProtectedConsentFixture::on_chain("endpoint", Caip2::Testnet);
    let policy = f.current_policy();
    let enablement = enabled(&f, &policy);
    let foreign = ProtectedConsentFixture::with_profile("host", |profile| {
        profile.rpc_url = "https://different.example.invalid/path".into();
        profile.providers.as_mut().unwrap().primary = Some(
            stellar_agent_core::profile::schema::PrimaryProviderRecord::new(
                "different",
                "different.example.invalid",
            ),
        );
    });
    foreign.write_signed(
        &foreign
            .policy_body(2, &[&fixture_authenticator()])
            .replace("rpc.example.invalid", "different.example.invalid"),
    );
    let foreign_enablement = enabled(&foreign, &foreign.current_policy());
    let server = MockServer::start().await;
    for case in [
        "valid",
        "mainnet",
        "unknown",
        "protocol",
        "auth",
        "transport",
        "deadline",
        "authority",
        "host",
        "chain-authority-host",
        "authority-host",
    ] {
        server.reset().await;
        let context = checked(&f).with_test_transport_routes(&[
            ("rpc.example.invalid", &server.uri()),
            ("foreign.example.invalid", &server.uri()),
        ]);
        let client = if case.contains("authority") {
            let mut network = context.network_context();
            network.rpc_url = "https://foreign.example.invalid/path?route=private".into();
            network.primary_client().unwrap()
        } else {
            context.primary_client().unwrap()
        };
        let mut network = get_network_result(match case {
            "mainnet" | "chain-authority-host" => Caip2::Mainnet.network_passphrase(),
            "unknown" => "unrecognized network",
            _ => Caip2::Testnet.network_passphrase(),
        });
        if case == "protocol" {
            network["protocolVersion"] = 0.into();
        }
        let answer = network.clone();
        let response = move |request: &wiremock::Request| match case {
            "auth" => ResponseTemplate::new(401),
            "transport" => ResponseTemplate::new(200).set_body_string("invalid"),
            _ => EchoIdResponder::new(answer.clone()).respond(request),
        };
        Mock::given(body_partial_json(
            serde_json::json!({"method": "getNetwork"}),
        ))
        .respond_with(response)
        .mount(&server)
        .await;
        let deadline = tokio::time::Instant::now()
            + if case == "deadline" {
                Duration::ZERO
            } else {
                Duration::from_secs(1)
            };
        let supplied = if case.contains("host") {
            &foreign_enablement
        } else {
            &enablement
        };
        let result = endpoint(&context, &client, deadline, supplied).await;
        match case {
            "valid" => {
                let identity = result.unwrap();
                assert_eq!(identity.chain_id(), Some(Caip2::Testnet));
                assert_eq!(identity.authority(), context.authority());
                assert_eq!(identity.client_id(), client.id());
                assert_eq!(
                    identity.protocol_version(),
                    network["protocolVersion"].as_u64().unwrap() as u32
                );
            }
            "mainnet" | "unknown" | "chain-authority-host" => {
                refused(result, P::EndpointNetworkMismatch)
            }
            "protocol" => refused(result, P::EndpointProtocolUnsupported),
            "authority" | "authority-host" => refused(result, P::EndpointAuthority),
            "host" => refused(result, P::EnablementHostMismatch),
            _ => refused(result, P::EndpointUnavailable),
        }
        if case == "mainnet" {
            assert!(matches!(
                client
                    .probe_endpoint(
                        context.profile().protection_requirements(),
                        tokio::time::Instant::now() + Duration::from_secs(1)
                    )
                    .await,
                Err(WalletError::Network(NetworkError::MainnetWriteForbidden))
            ));
        }
        for request in server.received_requests().await.unwrap() {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(
                body["method"], "getNetwork",
                "no account, policy, mint, sign or send stage"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
#[serial_test::serial]
async fn resolver_endpoint_enforces_deadline_before_and_after_probe() {
    use CheckedPrecondition as P;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    };
    use stellar_agent_test_support::{
        EchoIdResponder,
        signed_envelope::get_network_result,
        timing::{ClockHold, let_io_run, wait_until},
    };
    use wiremock::{Mock, MockServer, matchers::body_partial_json};

    struct GatedResponder {
        inner: EchoIdResponder,
        arrived: Arc<AtomicBool>,
        release: Mutex<Option<mpsc::Receiver<()>>>,
    }

    impl wiremock::Respond for GatedResponder {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            self.arrived.store(true, Ordering::SeqCst);
            if let Some(rx) = self.release.lock().unwrap().take() {
                let _ = rx.recv();
            }
            self.inner.respond(request)
        }
    }

    let _hold = ClockHold::new();
    let f = ProtectedConsentFixture::on_chain("endpoint-deadline", Caip2::Testnet);
    let policy = f.current_policy();
    let enablement = enabled(&f, &policy);
    let server = MockServer::start().await;
    let context = checked(&f).with_test_transport_routes(&[("rpc.example.invalid", &server.uri())]);
    let client = context.primary_client().unwrap();
    let valid_network = get_network_result(Caip2::Testnet.network_passphrase());

    // An already-ended deadline refuses before any getNetwork request starts.
    Mock::given(body_partial_json(
        serde_json::json!({"method": "getNetwork"}),
    ))
    .respond_with(EchoIdResponder::new(valid_network.clone()))
    .mount(&server)
    .await;
    refused(
        endpoint(&context, &client, tokio::time::Instant::now(), &enablement).await,
        P::EndpointUnavailable,
    );
    assert_eq!(
        client.identity_requests(),
        0,
        "already-expired endpoint admission must not start a probe"
    );
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "already-expired endpoint admission must send no request"
    );

    // An answer ready at the exact deadline tick refuses; 1 ms before succeeds;
    // an in-flight probe still pending at the deadline is cut and refuses.
    let span = Duration::from_millis(500);
    for (label, release_before_advance, step, expect_ok) in [
        ("at exact deadline", true, span, false),
        (
            "just before deadline",
            true,
            span - Duration::from_millis(1),
            true,
        ),
        ("in-flight cut at deadline", false, span, false),
    ] {
        server.reset().await;
        let arrived = Arc::new(AtomicBool::new(false));
        let (release_tx, release_rx) = mpsc::channel();
        Mock::given(body_partial_json(
            serde_json::json!({"method": "getNetwork"}),
        ))
        .respond_with(GatedResponder {
            inner: EchoIdResponder::new(valid_network.clone()),
            arrived: Arc::clone(&arrived),
            release: Mutex::new(Some(release_rx)),
        })
        .mount(&server)
        .await;
        let start = tokio::time::Instant::now();
        let deadline = start + span;
        let mut probe = std::pin::pin!(endpoint(&context, &client, deadline, &enablement));
        tokio::select! {
            biased;
            res = &mut probe => panic!("{label}: completed before gate release: {res:?}"),
            () = wait_until(label, || arrived.load(Ordering::SeqCst)) => {}
        }
        assert_eq!(tokio::time::Instant::now(), start, "{label}");
        if release_before_advance {
            release_tx.send(()).unwrap();
            let_io_run(Duration::from_millis(50)).await;
            assert_eq!(tokio::time::Instant::now(), start, "{label}");
        }
        tokio::time::advance(step).await;
        let result = probe.await;
        if !release_before_advance {
            let _ = release_tx.send(());
        }
        if expect_ok {
            let identity = result.unwrap();
            assert_eq!(identity.chain_id(), Some(Caip2::Testnet), "{label}");
        } else {
            refused(result, P::EndpointUnavailable);
        }
    }
}

#[test]
#[serial_test::serial]
fn resolver_authority_binds_captured_policy_interval() {
    use CheckedPrecondition as P;
    use stellar_agent_core::{
        policy::Decision,
        protected::decision::{AuthorityScope, ProtectedDecision},
    };
    let f = ProtectedConsentFixture::on_chain("captured", Caip2::Testnet);
    let context = checked(&f);
    let policy = f.current_policy();
    for (case, expected) in [
        ("valid", None),
        ("profile", Some(P::ProfileMismatch)),
        ("chain", Some(P::ChainMismatch)),
        ("digest", Some(P::PolicyDigest)),
        ("sequence", Some(P::PolicySequence)),
        ("future", Some(P::NotYetValid)),
        ("end", Some(P::Expired)),
        ("after-end", Some(P::Expired)),
    ] {
        let decision = ProtectedDecision::for_test(
            Decision::Allow,
            None,
            if case == "digest" {
                [77; 32]
            } else {
                policy.digest()
            },
            policy.sequence() + i64::from(case == "sequence"),
            0,
            if case == "profile" {
                "other"
            } else {
                context.profile_name()
            },
            if case == "chain" {
                "stellar:mainnet"
            } else {
                "stellar:testnet"
            },
            1000,
            1000,
            AuthorityScope::Classic,
        );
        let ProtectedAuthority::Policy(authority) =
            ProtectedAuthority::from_decision(&decision, None).unwrap()
        else {
            unreachable!()
        };
        let now = match case {
            "future" => 999,
            "end" => 2000,
            "after-end" => 2001,
            _ => 1000,
        };
        let result = check_policy_authority(&context, &policy, &authority, now);
        if let Some(expected) = expected {
            refused(result, expected);
        } else {
            result.unwrap();
            check_policy_authority(&context, &policy, &authority, 1001).unwrap();
            check_policy_authority(&context, &policy, &authority, 1999).unwrap();
        }
    }
}

#[test]
#[serial_test::serial]
fn resolver_policy_decisions_and_observed_floor_keep_their_refusals() {
    use base64::Engine as _;
    use stellar_agent_core::{
        approval::{
            ApprovalKind,
            subject::approval_subject_classic,
            witness::{ApprovalExpectation, ApprovedKind, verify_approval},
        },
        policy::{
            Decision, DenyReason, PolicyError,
            v1::{AccountReserveLookupError, AccountReservesView},
        },
        protected::decision::{EvaluationScope, ProtectedEvaluationRequest, evaluate_protected},
    };
    struct Unobserved;
    impl AccountReservesView for Unobserved {
        fn unspendable_native_stroops(&self, _: i64) -> Result<i128, AccountReserveLookupError> {
            Ok(0)
        }
        fn balance_stroops(&self) -> Result<i64, AccountReserveLookupError> {
            Ok(0)
        }
    }
    let f = ProtectedConsentFixture::on_chain("decisions", Caip2::Testnet);
    let context = checked(&f);
    let entry = f.payment(60_000);
    let ApprovalKind::PaymentSimulated {
        envelope_xdr_b64, ..
    } = &entry.kind
    else {
        unreachable!()
    };
    let (store, blob) = f.consent(&entry);
    let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(blob.unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let policy = f.current_policy();
    let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
    let proof = verify_approval(
        &store,
        f.profile(),
        f.name(),
        &entry.approval_nonce,
        &blob,
        &ApprovalExpectation {
            kind: ApprovedKind::Payment,
            subject: approval_subject_classic(envelope_xdr_b64),
        },
        &policy,
        now,
    )
    .unwrap();
    let tool = descriptor(&context, "stellar_pay");
    let args = serde_json::json!({"asset": "native", "amount_stroops": "10", "total_fee_stroops": 100, "destination": stellar_agent_core::approval::protected_fixtures::ALLOWED_DESTINATION});
    let decision = evaluate_protected(
        &policy,
        EvaluationScope::Classic,
        now,
        ProtectedEvaluationRequest {
            chain_id: "stellar:testnet",
            tool: &tool,
            args: &args,
            profile: f.profile(),
            value: None,
            account_view: None,
            identity_view: None,
            counterparty_cache: None,
            sep10_sessions: None,
            sep45_sessions: None,
        },
    )
    .unwrap();
    let approval = ProtectedAuthority::from_decision(&decision, Some(&proof)).unwrap();
    let raw = f
        .policy_body(2, &[&fixture_authenticator()])
        .replace("decision = \"require_approval\"", "decision = \"allow\"")
        .replace("ttl_secs = 3600", "");
    f.write_signed(&raw);
    let allow_policy = f.current_policy();
    let allow_decision = evaluate_protected(
        &allow_policy,
        EvaluationScope::Classic,
        now,
        ProtectedEvaluationRequest {
            chain_id: "stellar:testnet",
            tool: &tool,
            args: &args,
            profile: f.profile(),
            value: None,
            account_view: None,
            identity_view: None,
            counterparty_cache: None,
            sep10_sessions: None,
            sep45_sessions: None,
        },
    )
    .unwrap();
    let policy_authority = ProtectedAuthority::from_decision(&allow_decision, None).unwrap();
    for (policy, amount, verdict) in [
        (&policy, "10", "approval"),
        (&allow_policy, "10", "allow"),
        (&allow_policy, "101", "deny"),
    ] {
        let mut args = args.clone();
        args["amount_stroops"] = amount.into();
        let engine = policy.engine();
        let evaluation = engine
            .evaluate_full(&tool, &args, f.profile(), None, None, None, None, None, now)
            .unwrap();
        match verdict {
            "approval" => assert!(matches!(evaluation.decision, Decision::RequireApproval(_))),
            "allow" => assert_eq!(evaluation.decision, Decision::Allow),
            _ => assert!(matches!(evaluation.decision, Decision::Deny(_))),
        }
        for authority in [&approval, &policy_authority] {
            let result = check_evaluation(&engine, &evaluation, authority, &Unobserved);
            match (&evaluation.decision, authority) {
                (Decision::Deny(reason), ProtectedAuthority::Approval(_)) => assert!(
                    matches!(result, Err(CheckedAuthorizationError::PolicyDenied(actual)) if *actual == *reason)
                ),
                (
                    Decision::Deny(_) | Decision::RequireApproval(_),
                    ProtectedAuthority::Policy(_),
                ) => refused(result, CheckedPrecondition::FreshDecisionRequiresApproval),
                _ => assert_eq!(
                    result.unwrap(),
                    crate::checked::holds::value_class(&evaluation)
                ),
            }
        }
    }
    let floor_raw = raw.replace("sequence = 2", "sequence = 3").replace(
        "{ kind = \"rate_limit\", window = \"1d\", max_calls = 10 },",
        "{ kind = \"rate_limit\", window = \"1d\", max_calls = 10 },\n    { kind = \"balance_floor\", min_stroops = \"10\" },",
    );
    f.write_signed(&floor_raw);
    let floor_policy = f.current_policy();
    let engine = floor_policy.engine();
    let evaluation = engine
        .evaluate_full(
            &tool,
            &args,
            f.profile(),
            Some(&Unobserved),
            None,
            None,
            None,
            None,
            now,
        )
        .unwrap();
    assert_eq!(
        evaluation.decision,
        Decision::Deny(DenyReason::AccountUnread)
    );
    for authority in [&approval, &policy_authority] {
        assert!(
            matches!(check_evaluation(&engine, &evaluation, authority, &Unobserved), Err(CheckedAuthorizationError::PolicyDenied(reason)) if *reason == DenyReason::AccountUnread)
        );
    }
    let mut cap_args = args.clone();
    cap_args["amount_stroops"] = "101".into();
    let cap_denied = engine
        .evaluate_full(
            &tool,
            &cap_args,
            f.profile(),
            Some(&Unobserved),
            None,
            None,
            None,
            None,
            now,
        )
        .unwrap();
    assert!(matches!(
        cap_denied.decision,
        Decision::Deny(DenyReason::PerTxCapExceeded { .. })
    ));
    let denied = check_evaluation(&engine, &cap_denied, &approval, &Unobserved)
        .err()
        .unwrap();
    assert!(matches!(
        &denied,
        CheckedAuthorizationError::PolicyDenied(reason)
            if matches!(**reason, DenyReason::PerTxCapExceeded { .. })
    ));
    // The text names no network: this profile is a protected testnet profile.
    assert_eq!(denied.to_string(), "protected policy denied");
    refused(
        check_evaluation(&engine, &cap_denied, &policy_authority, &Unobserved),
        CheckedPrecondition::FreshDecisionRequiresApproval,
    );
    let unlisted_raw = raw.replace("sequence = 2", "sequence = 4").replace(
        &format!(
            "allowlist = [\"{}\"]",
            stellar_agent_core::approval::protected_fixtures::ALLOWED_DESTINATION
        ),
        "allowlist = [], unlisted = { mode = \"budget\", per_tx_stroops = 10, per_period_stroops = 50, asset = \"native\", window = \"1d\" }",
    );
    f.write_signed(&unlisted_raw);
    let unlisted = f.current_policy().engine();
    for amount in ["11", "101"] {
        let mut args = args.clone();
        args["amount_stroops"] = amount.into();
        let evaluation = unlisted
            .evaluate_full(&tool, &args, f.profile(), None, None, None, None, None, now)
            .unwrap();
        if amount == "11" {
            assert!(matches!(evaluation.decision, Decision::RequireApproval(_)));
            check_evaluation(&unlisted, &evaluation, &approval, &Unobserved).unwrap();
        } else {
            assert!(matches!(
                evaluation.decision,
                Decision::Deny(DenyReason::PerTxCapExceeded { .. })
            ));
            assert!(matches!(
                check_evaluation(&unlisted, &evaluation, &approval, &Unobserved),
                Err(CheckedAuthorizationError::PolicyDenied(_))
            ));
        }
        refused(
            check_evaluation(&unlisted, &evaluation, &policy_authority, &Unobserved),
            CheckedPrecondition::FreshDecisionRequiresApproval,
        );
    }
    for (error, expected) in [
        (
            PolicyError::AccountingOverflow,
            crate::checked::AccountingRefusal::Overflow,
        ),
        (
            PolicyError::AccountingInvalid,
            crate::checked::AccountingRefusal::Invalid,
        ),
    ] {
        assert!(
            matches!(engine_refusal(&error), CheckedAuthorizationError::Accounting(actual) if actual == expected)
        );
    }
    let engine = allow_policy.engine();
    engine
        .state_store()
        .append_pending(
            &stellar_agent_core::policy::v1::criteria::state_store::StateKey::new(
                f.name(),
                1,
                "rate_limit",
                86400,
            ),
            now + 60_000,
            1,
        )
        .unwrap();
    let error = engine
        .evaluate_full(&tool, &args, f.profile(), None, None, None, None, None, now)
        .unwrap_err();
    assert!(!matches!(
        error,
        PolicyError::AccountingOverflow | PolicyError::AccountingInvalid
    ));
    refused::<()>(
        Err(engine_refusal(&error)),
        CheckedPrecondition::PolicyEvaluationFailed,
    );
}

#[test]
#[serial_test::serial]
fn resolver_witness_thresholds_remain_required_on_protected_testnet() {
    use CheckedPrecondition as P;
    use stellar_agent_core::{asset_id::CanonicalAsset, cross_check::CrossCheckValue};
    let f = ProtectedConsentFixture::on_chain("thresholds", Caip2::Testnet);
    let policy = f.current_policy();
    let body = policy.protections().unwrap();
    let context = checked(&f);
    let value = |amount| CrossCheckValue::Amount {
        asset: &CanonicalAsset::Native,
        base_units: amount,
    };
    witness(
        &context,
        body,
        value(9_999_999_999),
        false,
        false,
        [1; 32],
        None,
    )
    .unwrap();
    for (value, memo) in [
        (value(10_000_000_000), false),
        (value(10_000_000_001), false),
        (value(1), true),
        (CrossCheckValue::Unvalued, false),
    ] {
        refused(
            witness(&context, body, value, memo, false, [1; 32], None),
            P::WitnessRequired,
        );
    }
    let missing = CanonicalAsset::classic(
        "USD",
        stellar_agent_core::approval::protected_fixtures::TRUSTLINE_ISSUER,
    )
    .unwrap();
    for memo in [false, true] {
        refused(
            witness(
                &context,
                body,
                CrossCheckValue::Amount {
                    asset: &missing,
                    base_units: 1,
                },
                memo,
                false,
                [1; 32],
                None,
            ),
            P::WitnessThresholdMissing,
        );
    }
    let mut profile = f.profile().clone();
    profile.oracle_provider_url = None;
    profile.providers.as_mut().unwrap().oracle = None;
    stellar_agent_core::profile::loader::save_to_dir(
        f.name(),
        &profile,
        &f.home().join("profiles"),
    )
    .unwrap();
    let context = NetworkContext::testnet_write(
        &profile,
        &ResolvedProfileName::from_flag(f.name()),
        &f.home().join("profiles"),
        CheckedEndpointFlags::default(),
    )
    .unwrap();
    refused(
        witness(
            &context,
            body,
            value(10_000_000_000),
            false,
            false,
            [1; 32],
            None,
        ),
        P::WitnessOracleMissing,
    );
    refused(
        witness(
            &context,
            body,
            CrossCheckValue::Amount {
                asset: &missing,
                base_units: 1,
            },
            true,
            false,
            [1; 32],
            None,
        ),
        P::WitnessThresholdMissing,
    );
}

#[tokio::test]
#[serial_test::serial]
async fn resolver_witness_requires_subject_and_signed_independent_oracle() {
    use crate::cross_check::{
        AccountObservation, CrossCheckOutcome, DestinationObservation, MemoObservation,
        PayWitnessInputs, obtain_classic_witness_bound,
    };
    use CheckedPrecondition as P;
    use stellar_agent_core::{
        asset_id::CanonicalAsset,
        cross_check::{CrossCheckValue, ThresholdSet},
    };
    use stellar_agent_test_support::{
        EchoIdResponder,
        signed_envelope::{SignedTestEnvelope, get_network_result},
    };
    use stellar_xdr::ReadXdr as _;
    use wiremock::{Mock, MockServer, matchers::body_partial_json};
    const AMOUNT: i64 = 15_000_000_000;
    const RESOLVING_THRESHOLD: u64 = 20_000_000_000;
    let f = ProtectedConsentFixture::on_chain("oracle", Caip2::Testnet);
    let mut profile = f.profile().clone();
    profile.cross_check_threshold_stroops = RESOLVING_THRESHOLD;
    stellar_agent_core::profile::loader::save_to_dir(
        f.name(),
        &profile,
        &f.home().join("profiles"),
    )
    .unwrap();
    let context = NetworkContext::testnet_write(
        &profile,
        &ResolvedProfileName::from_flag(f.name()),
        &f.home().join("profiles"),
        CheckedEndpointFlags::default(),
    )
    .unwrap();
    f.write_signed(&f.policy_body(2, &[&fixture_authenticator()]).replace(
        "native = \"10000000000\"",
        &format!("native = \"{RESOLVING_THRESHOLD}\""),
    ));
    let policy = f.current_policy();
    let body = policy.protections().unwrap();
    // The fixture ledger reports sequence one. A muxed destination needs no memo read.
    let source = SignedTestEnvelope::builder([31; 32])
        .sequence(2)
        .amount_stroops(AMOUNT)
        .muxed_destination_id(7)
        .unsigned()
        .build();
    let destination = stellar_strkey::ed25519::PublicKey(
        stellar_strkey::ed25519::MuxedAccount::from_string(source.destination())
            .unwrap()
            .ed25519,
    )
    .to_string();
    let data = source.ledger_entries_result();
    let stellar_xdr::LedgerEntryData::Account(account) =
        stellar_xdr::LedgerEntryData::from_xdr_base64(
            data["entries"][0]["xdr"].as_str().unwrap(),
            stellar_xdr::Limits::none(),
        )
        .unwrap()
    else {
        unreachable!()
    };
    let view = crate::account::project_account_entry(source.source(), &account).unwrap();
    let server = MockServer::start().await;
    let value = CrossCheckValue::Amount {
        asset: &CanonicalAsset::Native,
        base_units: i128::from(AMOUNT),
    };
    let envelope = stellar_xdr::TransactionEnvelope::from_xdr_base64(
        source.envelope_xdr(),
        stellar_xdr::Limits::none(),
    )
    .unwrap();
    let content = stellar_agent_core::hex::decode_hex32(
        &crate::submit::compute_local_tx_hash_hex(&envelope, context.network_passphrase()).unwrap(),
    )
    .unwrap();
    for (oracle_host, primary_host, chain) in [
        (
            "oracle.example.invalid",
            "rpc.example.invalid",
            Caip2::Testnet,
        ),
        (
            "rpc.example.invalid",
            "other.example.invalid",
            Caip2::Testnet,
        ),
        (
            "unsigned.example.invalid",
            "rpc.example.invalid",
            Caip2::Testnet,
        ),
        (
            "oracle.example.invalid",
            "rpc.example.invalid",
            Caip2::Mainnet,
        ),
    ] {
        if chain.is_mainnet() && !stellar_agent_core::build_info::MAINNET_WRITE {
            continue;
        }
        server.reset().await;
        Mock::given(body_partial_json(
            serde_json::json!({"method": "getNetwork"}),
        ))
        .respond_with(EchoIdResponder::new(get_network_result(
            chain.network_passphrase(),
        )))
        .mount(&server)
        .await;
        Mock::given(body_partial_json(
            serde_json::json!({"method": "getLedgerEntries"}),
        ))
        .respond_with(EchoIdResponder::new(data.clone()))
        .mount(&server)
        .await;
        let mut profile = context.profile().clone();
        profile.chain_id = chain;
        profile.network_passphrase = chain.network_passphrase().into();
        profile.rpc_url = format!("https://{primary_host}");
        profile.oracle_provider_url = Some(format!("https://{oracle_host}").parse().unwrap());
        profile.providers.as_mut().unwrap().primary = Some(
            stellar_agent_core::profile::schema::PrimaryProviderRecord::new(
                "primary",
                primary_host,
            ),
        );
        profile.providers.as_mut().unwrap().oracle = Some(
            stellar_agent_core::profile::schema::ProviderRecord::new("oracle", oracle_host, true),
        );
        // The source profile's native floor is stricter than the resolving policy.
        profile.cross_check_threshold_stroops = 0;
        let network = NetworkContext::from_profile(&profile)
            .with_test_transport_routes(&[(oracle_host, &server.uri())]);
        let inputs = PayWitnessInputs {
            source: AccountObservation::from_view(&view).unwrap(),
            destination: DestinationObservation::from_view(&destination, None),
            memo: MemoObservation::NotRead,
            trustline: None,
        };
        let outcome = obtain_classic_witness_bound(
            &profile,
            &network,
            value,
            inputs,
            source.envelope_xdr(),
            &ThresholdSet::from_profile(&profile),
            "stellar_pay",
        )
        .await
        .unwrap();
        let CrossCheckOutcome::Passed(proof) = outcome else {
            panic!("required bound witness")
        };
        refused(
            witness(&context, body, value, false, false, [99; 32], Some(&proof)),
            P::WitnessSubject,
        );
        if chain.is_mainnet() {
            refused(
                witness(&context, body, value, false, false, content, Some(&proof)),
                P::WitnessSubject,
            );
        } else if oracle_host == "rpc.example.invalid" {
            refused(
                witness(&context, body, value, false, false, content, Some(&proof)),
                P::WitnessSameHost,
            );
        } else if oracle_host == "unsigned.example.invalid" {
            refused(
                witness(&context, body, value, false, false, content, Some(&proof)),
                P::WitnessOracleUnbound,
            );
        } else {
            witness(&context, body, value, false, false, content, Some(&proof)).unwrap();
        }
    }
}

#[tokio::test]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn resolver_observed_floor_precedes_permitting_decisions() {
    use crate::policy_state::FloorSource;
    use stellar_agent_core::{
        policy::{
            Decision, DenyReason,
            v1::{AccountReserveLookupError, AccountReservesView},
        },
        protected::decision::{EvaluationScope, ProtectedEvaluationRequest, evaluate_protected},
    };
    use stellar_agent_test_support::{
        EchoIdResponder,
        signed_envelope::{SignedTestEnvelope, get_network_result},
    };
    use wiremock::{Mock, MockServer, matchers::body_partial_json};
    // These views remove evidence from a real read; neither fabricates observation or exposure.
    struct Missing<'a>(&'a FloorSource, bool);
    impl AccountReservesView for Missing<'_> {
        fn unspendable_native_stroops(&self, base: i64) -> Result<i128, AccountReserveLookupError> {
            self.0.unspendable_native_stroops(base)
        }
        fn balance_stroops(&self) -> Result<i64, AccountReserveLookupError> {
            self.0.balance_stroops()
        }
        fn observation(&self) -> Option<stellar_agent_core::policy::v1::AccountObservation> {
            self.1.then(|| self.0.observation()).flatten()
        }
    }
    let f = ProtectedConsentFixture::on_chain("observed", Caip2::Testnet);
    let raw = f
        .policy_body(2, &[&fixture_authenticator()])
        .replace("decision = \"require_approval\"", "decision = \"allow\"")
        .replace("ttl_secs = 3600", "")
        .replace(
            "criteria = [",
            "criteria = [{ kind = \"balance_floor\", min_stroops = \"1\" },",
        );
    f.write_signed(&raw);
    let policy = f.current_policy();
    let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
    // Coverage matures after 300 seconds; allow one more for ledger-second rounding.
    let clock = crate::clock::set_now_ms_for_test(now - 301_000);
    let store = PersistedWindowStore::for_profile(f.name());
    store.record_and_persist(f.profile(), &[]).unwrap();
    clock.set(now);
    let source = SignedTestEnvelope::builder([31; 32]).unsigned().build();
    let server = MockServer::start().await;
    for (method, result) in [
        (
            "getNetwork",
            get_network_result(Caip2::Testnet.network_passphrase()),
        ),
        ("getLedgerEntries", source.ledger_entries_result()),
        (
            "getHealth",
            serde_json::json!({"status": "healthy", "latestLedger": 100, "oldestLedger": 1,
            "ledgerRetentionWindow": 99, "oldestLedgerCloseTime": 1, "latestLedgerCloseTime": now / 1000}),
        ),
        (
            "getLedgers",
            serde_json::json!({"latestLedger": 100, "oldestLedger": 1,
            "latestLedgerCloseTime": (now / 1000).to_string(), "oldestLedgerCloseTime": 1, "cursor": "100", "ledgers": []}),
        ),
    ] {
        Mock::given(body_partial_json(serde_json::json!({"method": method})))
            .respond_with(EchoIdResponder::new(result))
            .mount(&server)
            .await;
    }
    let context = checked(&f).with_test_transport_routes(&[("rpc.example.invalid", &server.uri())]);
    let client = context.primary_client().unwrap();
    let floor = FloorSource::read(
        &client,
        source.source(),
        &store,
        f.profile(),
        tokio::time::Instant::now() + Duration::from_secs(1),
        false,
    )
    .await
    .unwrap();
    let at = stellar_agent_core::timefmt::now_unix_ms().unwrap();
    let tool = descriptor(&context, "stellar_pay");
    let args = serde_json::json!({"asset": "native", "amount_stroops": "10", "total_fee_stroops": 100, "destination": stellar_agent_core::approval::protected_fixtures::ALLOWED_DESTINATION});
    let decision = evaluate_protected(
        &policy,
        EvaluationScope::Classic,
        at,
        ProtectedEvaluationRequest {
            chain_id: "stellar:testnet",
            tool: &tool,
            args: &args,
            profile: f.profile(),
            value: None,
            account_view: Some(&floor),
            identity_view: None,
            counterparty_cache: None,
            sep10_sessions: None,
            sep45_sessions: None,
        },
    )
    .unwrap();
    let authority = ProtectedAuthority::from_decision(&decision, None).unwrap();
    let engine = policy.engine();
    let evaluation = engine
        .evaluate_full(
            &tool,
            &args,
            f.profile(),
            Some(&floor),
            None,
            None,
            None,
            None,
            at,
        )
        .unwrap();
    assert_eq!(evaluation.decision, Decision::Allow);
    check_evaluation(&engine, &evaluation, &authority, &floor).unwrap();
    for view in [Missing(&floor, false), Missing(&floor, true)] {
        assert!(
            matches!(check_evaluation(&engine, &evaluation, &authority, &view),
            Err(CheckedAuthorizationError::PolicyDenied(reason)) if *reason == DenyReason::AccountUnread)
        );
    }
    let stale = engine
        .evaluate_full(
            &tool,
            &args,
            f.profile(),
            Some(&floor),
            None,
            None,
            None,
            None,
            at + 1_000_000,
        )
        .unwrap();
    assert!(matches!(
        stale.decision,
        Decision::Deny(DenyReason::AccountStale { .. })
    ));
    assert!(
        matches!(check_evaluation(&engine, &stale, &authority, &floor),
        Err(CheckedAuthorizationError::PolicyDenied(reason)) if matches!(*reason, DenyReason::AccountStale { .. }))
    );
    f.write_signed(&raw.replace("sequence = 2", "sequence = 3").replace(
        "min_stroops = \"1\"",
        "min_stroops = \"9223372036854775807\"",
    ));
    let strict = f.current_policy().engine();
    let denied = strict
        .evaluate_full(
            &tool,
            &args,
            f.profile(),
            Some(&floor),
            None,
            None,
            None,
            None,
            at,
        )
        .unwrap();
    assert!(matches!(
        denied.decision,
        Decision::Deny(DenyReason::AccountFloorRefused { .. })
    ));
    assert!(
        matches!(check_evaluation(&strict, &denied, &authority, &floor),
        Err(CheckedAuthorizationError::PolicyDenied(reason)) if matches!(*reason, DenyReason::AccountFloorRefused { .. }))
    );
}

#[test]
#[serial_test::serial]
fn resolver_asset_thresholds_use_the_actual_network() {
    use CheckedPrecondition as P;
    use stellar_agent_core::{asset_id::CanonicalAsset, cross_check::CrossCheckValue};
    let f = ProtectedConsentFixture::on_chain("asset-thresholds", Caip2::Testnet);
    let issuer = stellar_agent_core::approval::protected_fixtures::TRUSTLINE_ISSUER;
    let credit = CanonicalAsset::classic("USD", issuer).unwrap();
    let token = CanonicalAsset::contract(&stellar_strkey::Contract([3; 32]).to_string()).unwrap();
    let raw = f.policy_body(2, &[&fixture_authenticator()]).replace(
        "native = \"10000000000\"",
        &format!(
            "native = \"10000000000\"\n\"USD:{issuer}\" = \"100\"\n\"{}\" = \"100\"",
            stellar_strkey::Contract([3; 32])
        ),
    );
    f.write_signed(&raw);
    let context = checked(&f);
    let policy = f.current_policy();
    let body = policy.protections().unwrap();
    for (asset, threshold) in [
        (&CanonicalAsset::Native, 10_000_000_000),
        (&credit, 100),
        (&token, 100),
    ] {
        for (amount, required) in [
            (threshold - 1, false),
            (threshold, true),
            (threshold + 1, true),
        ] {
            let result = witness(
                &context,
                body,
                CrossCheckValue::Amount {
                    asset,
                    base_units: amount,
                },
                false,
                false,
                [1; 32],
                None,
            );
            if required {
                refused(result, P::WitnessRequired);
            } else {
                result.unwrap();
            }
        }
    }
    for classic in [&CanonicalAsset::Native, &credit] {
        let own = CanonicalAsset::contract(
            &classic
                .sac_contract_id(context.network_passphrase())
                .unwrap(),
        )
        .unwrap();
        refused(
            witness(
                &context,
                body,
                CrossCheckValue::Amount {
                    asset: &own,
                    base_units: 10_000_000_000,
                },
                false,
                false,
                [1; 32],
                None,
            ),
            P::WitnessRequired,
        );
        let foreign = CanonicalAsset::contract(
            &classic
                .sac_contract_id(Caip2::Mainnet.network_passphrase())
                .unwrap(),
        )
        .unwrap();
        refused(
            witness(
                &context,
                body,
                CrossCheckValue::Amount {
                    asset: &foreign,
                    base_units: 10_000_000_000,
                },
                true,
                false,
                [1; 32],
                None,
            ),
            P::WitnessThresholdMissing,
        );
    }
}
