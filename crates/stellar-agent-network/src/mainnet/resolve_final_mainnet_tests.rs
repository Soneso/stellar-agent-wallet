#[test]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
fn message_foreign_chain_precedes_policy_kind_and_subject() {
    let foreign = stellar_agent_core::approval::mainnet_fixtures::MainnetConsentFixture::on_chain(
        "operator",
        stellar_agent_core::profile::caip2::Caip2::Testnet,
    );
    let (proof, _) = super::final_tests::consent(&foreign);
    let f = x402_fixture();
    let root = x402_root(&f);
    let intent = x402_intent(&root, MainnetConsumer::X402Authenticated);
    let message = message_facts([1; 32], EPHEMERAL);
    let authority = f.approval_authority(&proof);
    let before = f.wire();
    assert_refused(
        resolve_message_sign(f.message_request(&intent, &message, &authority)),
        P::ApprovalChainMismatch,
        &f,
        &before,
    );
}

#[test]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
fn message_final_agreement_preserves_audit_and_host_order() {
    for case in [
        "future",
        "far-future",
        "nonce",
        "oracle",
        "cap",
        "ttl-none",
        "ttl-value",
        "threshold-none",
        "threshold-value",
        "host",
        "body-host",
        "host-and-cap",
        "future-and-cap",
    ] {
        let f = x402_fixture();
        let root = x402_root(&f);
        let intent = x402_intent(&root, MainnetConsumer::X402Authenticated);
        let message = message_facts([1; 32], EPHEMERAL);
        let mut profile = f.profile.clone();
        if case.starts_with("host") || case == "body-host" {
            profile.rpc_url = "https://different.example.invalid/path".into();
            profile.providers.as_mut().unwrap().primary = Some(
                stellar_agent_core::profile::schema::PrimaryProviderRecord::new(
                    "different",
                    "different.example.invalid",
                ),
            );
        }
        if case == "oracle" {
            profile.oracle_provider_url =
                Some(url::Url::parse("https://other-oracle.example.invalid").unwrap());
            profile.providers.as_mut().unwrap().oracle =
                Some(stellar_agent_core::profile::schema::ProviderRecord::new(
                    "other",
                    "other-oracle.example.invalid",
                    true,
                ));
        }
        let nonce = if case == "nonce" {
            "other-installation"
        } else {
            "installation-nonce"
        };
        let changed = f.alternate_policy(
            |doc| {
                if case.starts_with("host") || case == "body-host" {
                    doc["mainnet"]["endpoint_host"] = toml_edit::value("different.example.invalid");
                }
                match case {
                    "nonce" => {
                        doc["mainnet"]["installation_nonce_sha256"] = toml_edit::value(
                            stellar_agent_core::hex::encode(&Sha256::digest(nonce.as_bytes())),
                        )
                    }
                    "oracle" => {
                        doc["mainnet"]["oracle_host"] =
                            toml_edit::value("other-oracle.example.invalid")
                    }
                    "cap" | "host-and-cap" | "future-and-cap" => {
                        doc["mainnet"]["classic_max_fee_per_op_stroops"] = toml_edit::value(501)
                    }
                    "ttl-none" => {
                        doc["mainnet"]
                            .as_table_mut()
                            .unwrap()
                            .remove("authorization_ttl_seconds");
                    }
                    "ttl-value" => {
                        doc["mainnet"]["authorization_ttl_seconds"] = toml_edit::value(61)
                    }
                    "threshold-none" => {
                        doc["mainnet"]
                            .as_table_mut()
                            .unwrap()
                            .remove("cross_check_thresholds");
                    }
                    "threshold-value" => {
                        doc["mainnet"]["cross_check_thresholds"]["native"] =
                            toml_edit::value("10000000001")
                    }
                    _ => {}
                }
            },
            &profile,
            "operator",
        );
        let profiles = f.dir.path().join("agreement-profiles");
        stellar_agent_core::profile::loader::save_to_dir("operator", &profile, &profiles).unwrap();
        let enabled = stellar_agent_core::mainnet::enablement::verify_enablement(
            &changed,
            "operator",
            stellar_agent_core::profile::name::ProfileNameSource::Flag,
            &profile,
            &profiles,
            &|_| Ok(nonce.into()),
        )
        .unwrap();
        let selected = if case == "host" || case == "body-host" {
            &changed
        } else {
            &f.policy
        };
        let decision = MainnetDecision::for_test(
            stellar_agent_core::policy::Decision::Allow,
            None,
            selected.digest(),
            selected.sequence(),
            0,
            "operator",
            "stellar:mainnet",
            f.now,
            600_000,
            AuthorityScope::X402Authenticated {
                home_domain: MESSAGE_HOME_DOMAIN.into(),
                tool: "stellar_x402_authenticated_payment".into(),
            },
        );
        let authority = MainnetAuthority::from_decision(&decision, None).unwrap();
        let mut req = f.message_request(&intent, &message, &authority);
        req.policy = selected;
        if case != "body-host" {
            req.enablement = &enabled;
        }
        if case.contains("future") {
            f.clock
                .set(f.now + if case == "far-future" { 3_600_000 } else { 1 });
            req.audit = f.audit();
            f.clock.set(f.now);
        }
        let before = f.wire();
        let expected = if case.contains("future") {
            P::AuditStale
        } else if case.starts_with("host") || case == "body-host" {
            P::EnablementHostMismatch
        } else {
            P::EnablementMismatch
        };
        assert_refused(resolve_message_sign(req), expected, &f, &before);
    }
}

#[tokio::test]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn resolver_shared_checks_preserve_routes_order_and_capability_barriers() {
    for future in [false, true] {
        let expected = if future {
            P::AuditStale
        } else {
            P::EnablementMismatch
        };
        for consumer in [
            MainnetConsumer::CliPay,
            MainnetConsumer::McpPay,
            MainnetConsumer::X402Create,
            MainnetConsumer::X402Authenticated,
        ] {
            let f = if let Some(tools) = classic_consumer_tools(consumer) {
                ResolverFixture::configured(
                    |_| {},
                    |raw| raw.replace("stellar_pay", tools.policy_tool),
                )
            } else {
                x402_fixture()
            };
            let server = f.server().await;
            let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
            let client = context.primary_client().unwrap();
            let enablement = changed_fee_enablement(&f);
            if matches!(consumer, MainnetConsumer::CliPay | MainnetConsumer::McpPay) {
                let proof = f.approval(&f.envelope, f.now, 600_000);
                let authority = f.approval_authority(&proof);
                let mut req = request(&f, &context, &client, &authority);
                req.consumer = consumer;
                req.enablement = &enablement;
                if future {
                    f.clock.set(f.now + 3_600_000);
                    req.audit = f.audit();
                    f.clock.set(f.now);
                }
                let before = f.wire();
                assert_refused(resolve_tx_sign(req).await, expected, &f, &before);
            } else {
                let root = x402_root(&f);
                let intent = x402_intent(&root, consumer);
                let proof = f.x402_approval(
                    &root,
                    (consumer == MainnetConsumer::X402Authenticated).then_some(MESSAGE_HOME_DOMAIN),
                    f.now,
                );
                let authority = f.approval_authority(&proof);
                let message = message_facts([1; 32], EPHEMERAL);
                let receipt = if consumer == MainnetConsumer::X402Authenticated {
                    let auth =
                        resolve_message_sign(f.message_request(&intent, &message, &authority))
                            .unwrap();
                    Some(consume_message_sign(&f.context, auth, &f.window).unwrap())
                } else {
                    None
                };
                let mut req = intent_request(&f, &context, &client, &intent, &authority);
                req.authenticated = receipt.as_ref();
                req.enablement = &enablement;
                if future {
                    f.clock.set(f.now + 1);
                    req.audit = f.audit();
                    f.clock.set(f.now);
                }
                let before = f.wire();
                assert_refused(resolve_soroban_intent(req).await, expected, &f, &before);
            }
        }
    }
}

fn changed_fee_enablement(f: &ResolverFixture) -> EnablementRecord {
    let changed = f.alternate_policy(
        |doc| {
            let cap = f.policy.mainnet().unwrap().classic_max_fee_per_op_stroops;
            doc["mainnet"]["classic_max_fee_per_op_stroops"] =
                toml_edit::value(i64::from(cap + 1));
        },
        &f.profile,
        "operator",
    );
    let profiles = f.dir.path().join("agreement-profiles");
    stellar_agent_core::profile::loader::save_to_dir("operator", &f.profile, &profiles).unwrap();
    stellar_agent_core::mainnet::enablement::verify_enablement(
        &changed,
        "operator",
        stellar_agent_core::profile::name::ProfileNameSource::Flag,
        &f.profile,
        &profiles,
        &|_| Ok("installation-nonce".into()),
    )
    .unwrap()
}

#[test]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
fn message_refuses_mixed_enablement_before_mint() {
    let f = x402_fixture();
    let root = x402_root(&f);
    let intent = x402_intent(&root, MainnetConsumer::X402Authenticated);
    let message = message_facts([1; 32], EPHEMERAL);
    let decision = MainnetDecision::for_test(
        stellar_agent_core::policy::Decision::Allow,
        None,
        f.policy.digest(),
        f.policy.sequence(),
        0,
        "operator",
        "stellar:mainnet",
        f.now,
        600_000,
        AuthorityScope::X402Authenticated {
            home_domain: MESSAGE_HOME_DOMAIN.into(),
            tool: "stellar_x402_authenticated_payment".into(),
        },
    );
    let authority = MainnetAuthority::from_decision(&decision, None).unwrap();
    let enablement = changed_fee_enablement(&f);
    let mut req = f.message_request(&intent, &message, &authority);
    req.enablement = &enablement;
    let before = f.wire();
    assert_refused(
        resolve_message_sign(req),
        P::EnablementMismatch,
        &f,
        &before,
    );
}
