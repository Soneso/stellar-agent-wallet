/// The original proof admits fresh bytes under the original short grant,
/// for policy and approval authority. The lease spans nonce verification,
/// resolution and submission, and is released exactly once.
#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn toolset_canonical_continuation_rebuilds_inside_original_grant() {
    use stellar_agent_core::approval::{ToolsetGrantStore, build_attested_grant};
    use stellar_agent_network::policy_state::{BusinessId, OperationStatus};
    for decision in ["allow", "require_approval"] {
        let mut run = Run::with_recording(
            "allow",
            decision,
            &["propose-transaction", "sign-payment"],
            |raw| raw,
            true,
        )
        .await;
        let args = Tool::Pay.prepare_args(&run.f);
        let id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
        let prepared = run.prepare_route(&args, true).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        let mut commit = run.commit_args(args, &prepared);
        if decision == "require_approval" {
            let entry = run.pending().pop().unwrap();
            commit["approval_nonce"] = entry.approval_nonce.clone().into();
            commit["approval_attestation"] = run.f.attest(&entry).into();
        }
        let now = now_unix_ms().unwrap();
        let _clock = stellar_agent_network::clock::set_now_ms_for_test(now);
        let _wall = install_wall_clock(Arc::new(stellar_agent_core::timefmt::MockClock::new(
            move || Ok(now),
        )));
        let key = super::common::load_attestation_key(run.f.server.security_profile()).unwrap();
        let grant = build_attested_grant(
            TOOLSET.into(),
            INSTALL.into(),
            "1.0.0".into(),
            "0".repeat(64),
            "sign-payment".into(),
            DESTINATIONS[0].0.into(),
            "XLM".into(),
            1,
            i64::MAX,
            process_uid_for_attestation().unwrap(),
            now,
            45_000,
            &key,
            &AttestationBinding::new("operator", "stellar:mainnet"),
        )
        .unwrap();
        let end = grant.expires_at_unix_ms;
        ToolsetGrantStore::open(run.grants.clone(), now)
            .unwrap()
            .insert(grant)
            .unwrap();
        let original = prepared["data"]["envelope_xdr"].as_str().unwrap();
        assert!(envelope_deadline(original) * 1000 > end);
        let releases = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let released = releases.clone();
        run.f
            .server
            .set_toolset_lease_release_probe_for_test(Arc::new(move || {
                released.fetch_add(1, Ordering::SeqCst);
            }));
        let held = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = held.clone();
        let root = run.root.path().to_owned();
        super::common::tests::mainnet::observe(&run.f.on_nonce_read, move || {
            assert!(stellar_agent_toolsets_install::lock_toolsets(&root).is_err());
            observed.fetch_add(1, Ordering::SeqCst);
        });
        let root = run.root.path().to_owned();
        let observed = held.clone();
        run.control.on_request(move |method| {
            if method == "sendTransaction" {
                assert!(stellar_agent_toolsets_install::lock_toolsets(&root).is_err());
                observed.fetch_add(1, Ordering::SeqCst);
            }
        });
        run.source_sequence(8);
        run.oracle_control.clear();
        let result = run.commit_route(commit, true).await;
        *run.f.on_nonce_read.lock().unwrap() = None;
        *run.control.on_request.lock().unwrap() = None;
        assert_eq!(result["ok"], true, "{decision}: {result}");
        let sent = run.control.sent();
        assert_eq!(sent.len(), 1);
        let decoded = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &sent[0],
            "stellar_pay_commit",
        )
        .unwrap();
        assert_eq!(decoded["sequence_number"], 9);
        assert_eq!(envelope_deadline(&sent[0]), (end - 1) / 1000);
        assert_ne!(
            stellar_agent_core::approval::subject::approval_subject_classic(&sent[0]),
            stellar_agent_core::approval::subject::approval_subject_classic(original)
        );
        assert_eq!(run.oracle_control.count("getLedgerEntries"), 1);
        for (account, expected) in [(run.f.envelope.source(), 4), (DESTINATIONS[0].0, 2)] {
            let key = stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr(account);
            let reads = run
                ._primary
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|request| {
                    let body: Value = serde_json::from_slice(&request.body).unwrap();
                    body["method"] == "getLedgerEntries"
                        && body["params"]["keys"]
                            .as_array()
                            .is_some_and(|keys| keys.contains(&Value::String(key.clone())))
                })
                .count();
            assert_eq!(reads, expected, "{decision}: {account}");
        }
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
        assert_eq!(authorizations(&run.f).len(), 1);
        assert_eq!(recorded_amount(&run, "native"), (10, 1));
        assert_eq!(
            OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile())
                .view(&id)
                .unwrap()
                .unwrap()
                .attempts,
            1
        );
        assert!(held.load(Ordering::SeqCst) >= 2);
        assert_eq!(releases.load(Ordering::SeqCst), 1);
        drop(stellar_agent_toolsets_install::lock_toolsets(run.root.path()).unwrap());
    }
}

/// Stored canonical facts changed during source reads cannot renew the
/// canonical operation or authorize a different payment.
#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn toolset_canonical_changed_stored_facts_refuse_without_renewal() {
    use stellar_agent_network::policy_state::{BusinessId, OperationStatus};
    for changed in ["amount", "memo", "mux-id", "policy", "grant"] {
        let run = Run::with_recording(
            "allow",
            "require_approval",
            &["propose-transaction", "sign-payment"],
            |raw| raw,
            true,
        )
        .await;
        let mut args = Tool::Pay.prepare_args(&run.f);
        args["destination"] = DESTINATIONS[1].0.into();
        let id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
        run.grant(DESTINATIONS[1].0);
        let prepared = run.prepare_route(&args, true).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        let entry = run.pending().pop().unwrap();
        let mut commit = run.commit_args(args, &prepared);
        commit["approval_nonce"] = entry.approval_nonce.clone().into();
        commit["approval_attestation"] = run.f.attest(&entry).into();
        let before =
            OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile())
                .view(&id)
                .unwrap()
                .unwrap();
        let path = run.f.server.window_store.path().to_owned();
        let original = std::fs::read(&path).unwrap();
        let grants = run.grants.clone();
        let policy = run.f.raw.replace("sequence = 7", "sequence = 8");
        let seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = seen.clone();
        let altered_image = Arc::new(std::sync::Mutex::new(None));
        let observed_image = altered_image.clone();
        run.control.on_request(move |method| {
            if method != "getLedgerEntries" || observed.swap(true, Ordering::SeqCst) {
                return;
            }
            if changed == "policy" {
                Fixture::write_policy(&policy);
            } else if changed == "grant" {
                stellar_agent_core::approval::ToolsetGrantStore::open(
                    grants.clone(),
                    now_unix_ms().unwrap(),
                )
                .unwrap()
                .revoke_toolset(TOOLSET)
                .unwrap();
            } else {
                let bytes = std::fs::read(&path).unwrap();
                let mut stored: Value = serde_json::from_slice(&bytes[32..]).unwrap();
                let intent =
                    &mut stored["operations"]["records"][0]["intent"]["canonical"]["intent"];
                assert!(intent.is_object());
                match changed {
                    "amount" => intent["payload"]["pay"]["amount_stroops"] = "11".into(),
                    "memo" => {
                        intent["base"]["memo"] =
                            serde_json::to_value(stellar_agent_core::approval::MemoFact::Id(901))
                                .unwrap()
                    }
                    "mux-id" => intent["payload"]["pay"]["destination"] = DESTINATIONS[2].0.into(),
                    _ => unreachable!(),
                }
                let mut altered = bytes[..32].to_vec();
                altered.extend(serde_json::to_vec(&stored).unwrap());
                *observed_image.lock().unwrap() = Some(altered.clone());
                std::fs::write(&path, altered).unwrap();
            }
        });
        let result = run.commit_route(commit, true).await;
        *run.control.on_request.lock().unwrap() = None;
        assert!(
            seen.load(Ordering::SeqCst),
            "{changed}: source read reached"
        );
        assert_eq!(result["ok"], false, "{changed}: {result}");
        match changed {
            "amount" | "memo" | "mux-id" => assert!(
                result["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("hmac_invalid"),
                "{changed}: {result}"
            ),
            // The gate's settlement check reloads the signed policy.
            "policy" => {
                assert_eq!(
                    result["error"]["code"], "network.mainnet_write_forbidden",
                    "{changed}: {result}"
                );
                assert_eq!(
                    result["error"]["message"], "enablement or policy changed, restart the server",
                    "{changed}: {result}"
                );
            }
            // The grant lease finds no verified grant for the invocation.
            "grant" => {
                assert_eq!(
                    result["error"]["code"], "toolset.grant_changed",
                    "{changed}: {result}"
                );
                assert_eq!(
                    result["error"]["message"],
                    "the verified grant or its installation changed; resolve the invocation again",
                    "{changed}: {result}"
                );
            }
            _ => unreachable!(),
        }
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0, "{changed}");
        assert!(run.control.sent().is_empty(), "{changed}");
        assert!(authorizations(&run.f).is_empty(), "{changed}");
        assert!(
            run.f.server.replay_window.lock().await.is_empty(),
            "{changed}"
        );
        // Restore only the deliberately unauthenticated image so inspection
        // can check that the refused read created no attempt or renewal.
        if matches!(changed, "amount" | "memo" | "mux-id") {
            assert_eq!(
                std::fs::read(run.f.server.window_store.path()).unwrap(),
                *altered_image.lock().unwrap().as_ref().unwrap(),
                "{changed}: refused tampering must not rewrite durable state"
            );
            let stored = super::common::tests::mainnet::ledger(&run.f).unwrap();
            assert!(
                stored["operations"]["records"][0]["attempts"]
                    .as_array()
                    .is_none_or(Vec::is_empty)
            );
            std::fs::write(run.f.server.window_store.path(), &original).unwrap();
        }
        let after =
            OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile())
                .view(&id)
                .unwrap()
                .unwrap();
        assert_eq!(after.attempts, 0, "{changed}");
        assert_eq!(
            after.waiting_expires_at_ms, before.waiting_expires_at_ms,
            "{changed}"
        );
        assert_eq!(
            after.execution_expires_at_ms, before.execution_expires_at_ms,
            "{changed}"
        );
    }
}

/// An endpoint failure at the last readiness check, before proof consumption,
/// leaves the nonce usable without minting an attempt or touching the signer:
/// of a toolset, which releases its grant once, and of a direct commit of an
/// envelope record.
#[tokio::test]
#[serial_test::serial(keyring, mainnet_clock)]
#[serial_test::serial]
async fn payment_late_failure_keeps_nonce_usable() {
    use stellar_agent_network::policy_state::{BusinessId, OperationStatus};
    for toolset in [true, false] {
        let mut run = Run::with_recording(
            "allow",
            "allow",
            &["propose-transaction", "sign-payment"],
            |raw| raw,
            true,
        )
        .await;
        run.grant(DESTINATIONS[0].0);
        let (args, prepared) = if toolset {
            let args = Tool::Pay.prepare_args(&run.f);
            let prepared = run.prepare_route(&args, true).await;
            run.source_sequence(8);
            (args, prepared)
        } else {
            retained_envelope_payment(&run, None).await
        };
        assert_eq!(prepared["ok"], true, "{prepared}");
        let id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
        let releases = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let released = releases.clone();
        run.f
            .server
            .set_toolset_lease_release_probe_for_test(Arc::new(move || {
                released.fetch_add(1, Ordering::SeqCst);
            }));
        // The entry reads the endpoint's health before, and so does the rebuild
        // of a stored intent.
        let last = 1 + usize::from(toolset);
        let control = run.control.clone();
        let checks = std::sync::atomic::AtomicUsize::new(0);
        run.control.on_request(move |method| {
            if method == "getHealth" && checks.fetch_add(1, Ordering::SeqCst) == last {
                control.unhealthy.store(true, Ordering::SeqCst);
            }
        });
        let commit = run.commit_args(args, &prepared);
        let result = run.commit_route(commit.clone(), toolset).await;
        assert_eq!(
            result["error"]["code"], "network.endpoint_not_ready",
            "{result}"
        );
        assert!(run.f.server.replay_window.lock().await.is_empty());
        assert!(
            !run.f.server.prepared_payments.lock().await
                [prepared["data"]["nonce"].as_str().unwrap()]
            .consumed
        );
        assert_eq!(releases.load(Ordering::SeqCst), usize::from(toolset));
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
        assert!(run.control.sent().is_empty());
        assert!(authorizations(&run.f).is_empty());
        assert_eq!(
            OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile())
                .view(&id)
                .unwrap()
                .unwrap()
                .attempts,
            0
        );
        drop(stellar_agent_toolsets_install::lock_toolsets(run.root.path()).unwrap());
        run.control.unhealthy.store(false, Ordering::SeqCst);
        let repeated = run.commit_route(commit, toolset).await;
        assert_eq!(repeated["ok"], true, "{repeated}");
        assert_eq!(run.control.sent().len(), 1);
        assert_eq!(authorizations(&run.f).len(), 1);
    }
}
