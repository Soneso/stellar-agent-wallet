#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn toolset_canonical_post_hook_mismatch_keeps_consumed_proof() {
    use stellar_xdr::{
        AccountId, AlphaNum4, Asset, AssetCode4, Hash, Limits, Memo, MuxedAccount, OperationBody,
        PublicKey, ReadXdr, Transaction, TransactionEnvelope, Uint256, WriteXdr,
    };
    type Edit = fn(&mut String);
    fn edit(text: &mut String, mutate: fn(&mut Transaction)) {
        let mut env = TransactionEnvelope::from_xdr_base64(&*text, Limits::none()).unwrap();
        let TransactionEnvelope::Tx(tx) = &mut env else {
            panic!("classic")
        };
        mutate(&mut tx.tx);
        *text = env.to_xdr_base64(Limits::none()).unwrap();
    }
    fn payment(tx: &mut Transaction, mutate: fn(&mut stellar_xdr::PaymentOp)) {
        let mut ops = tx.operations.to_vec();
        let OperationBody::Payment(pay) = &mut ops[0].body else {
            panic!("payment")
        };
        mutate(pay);
        tx.operations = ops.try_into().unwrap();
    }
    let edits: [(&str, Edit); 13] = [
        ("amount", |s| edit(s, |t| payment(t, |p| p.amount += 1))),
        ("destination", |s| {
            edit(s, |t| {
                payment(t, |p| {
                    p.destination = MuxedAccount::Ed25519(Uint256([9; 32]))
                })
            })
        }),
        ("mux-id", |s| {
            edit(s, |t| {
                payment(t, |p| {
                    let MuxedAccount::MuxedEd25519(destination) = &mut p.destination else {
                        panic!("muxed destination")
                    };
                    destination.id += 1;
                })
            })
        }),
        ("source", |s| {
            edit(s, |t| {
                t.source_account = MuxedAccount::Ed25519(Uint256([9; 32]))
            })
        }),
        ("issuer", |s| {
            edit(s, |t| {
                payment(t, |p| {
                    p.asset = Asset::CreditAlphanum4(AlphaNum4 {
                        asset_code: AssetCode4(*b"USD\0"),
                        issuer: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([8; 32]))),
                    })
                })
            })
        }),
        ("code", |s| {
            edit(s, |t| {
                payment(t, |p| {
                    p.asset = Asset::CreditAlphanum4(AlphaNum4 {
                        asset_code: AssetCode4(*b"EUR\0"),
                        issuer: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                            stellar_strkey::ed25519::PublicKey::from_string(
                                &stellar_agent_test_support::signed_envelope::account_id_for_seed(
                                    [7; 32],
                                ),
                            )
                            .unwrap()
                            .0,
                        ))),
                    })
                })
            })
        }),
        ("asset-kind", |s| {
            edit(s, |t| payment(t, |p| p.asset = Asset::Native))
        }),
        ("memo-none", |s| edit(s, |t| t.memo = Memo::None)),
        ("memo-text", |s| {
            edit(s, |t| {
                t.memo = Memo::Text(b"changed".to_vec().try_into().unwrap())
            })
        }),
        ("memo-id", |s| edit(s, |t| t.memo = Memo::Id(987))),
        ("memo-hash", |s| {
            edit(s, |t| t.memo = Memo::Hash(Hash([1; 32])))
        }),
        ("memo-return", |s| {
            edit(s, |t| t.memo = Memo::Return(Hash([2; 32])))
        }),
        ("fee", |s| edit(s, |t| t.fee = u32::MAX)),
    ];
    {
        let first = true;
        for (label, edit) in std::iter::once(("unchanged", None))
            .chain(edits.into_iter().map(|(label, edit)| (label, Some(edit))))
        {
            let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
            let asset = format!("USD:{issuer}");
            let mut run = Run::with_recording(
                "allow",
                "allow",
                &["propose-transaction", "sign-payment"],
                |raw| {
                    let mut doc = raw
                        .replace("\"native\"", &format!("\"{asset}\""))
                        .parse::<toml_edit::DocumentMut>()
                        .unwrap();
                    doc["mainnet"]["cross_check_thresholds"][&asset] = toml_edit::value("100");
                    doc.to_string()
                },
                true,
            )
            .await;
            run.issued_entries("USD", &issuer);
            let destination = DESTINATIONS[usize::from(label == "mux-id")].0;
            run.grant_asset(destination, &asset);
            let mut args = Tool::Pay.prepare_args(&run.f);
            args["destination"] = destination.into();
            args["memo_text"] = "approved".into();
            args["asset"] = asset.into();
            let prepared = run.prepare_route(&args, first).await;
            assert_eq!(prepared["ok"], true, "{prepared}");
            let releases = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let released = releases.clone();
            run.f
                .server
                .set_toolset_lease_release_probe_for_test(Arc::new(move || {
                    released.fetch_add(1, Ordering::SeqCst);
                }));
            let id = stellar_agent_network::policy_state::BusinessId::parse(
                args["business_id"].as_str().unwrap(),
            )
            .unwrap();
            run.source_sequence(8);
            if let Some(edit) = edit {
                *super::canonical_commit::candidate_hook::NEXT
                    .lock()
                    .unwrap() = Some(edit);
            }
            let (warnings, _capture) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
            let result = run
                .commit_route(run.commit_args(args, &prepared), true)
                .await;
            assert_eq!(releases.load(Ordering::SeqCst), 1, "{label}");
            if edit.is_some() {
                let (code, precondition) = match label {
                    "amount" | "destination" | "mux-id" | "issuer" | "code" | "asset-kind" => (
                        "network.protected_authorization_refused",
                        "toolset_restriction_mismatch",
                    ),
                    "source" => ("network.protected_authorization_refused", "source_account"),
                    "fee" => ("network.protected_authorization_refused", "fee_above_cap"),
                    _ => ("simulation.divergence", "intent_divergence"),
                };
                assert_eq!(result["error"]["code"], code, "{label}: {result}");
                assert!(
                    warnings.seen().iter().any(|row| row
                        .get("precondition")
                        .is_some_and(|value| value.trim_matches('"') == precondition)),
                    "{label}: {:?}",
                    warnings.seen()
                );
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
                assert!(run.control.sent().is_empty());
                assert!(authorizations(&run.f).is_empty());
                assert!(
                    !run.f.server.replay_window.lock().await.is_empty(),
                    "{label}"
                );
                assert!(
                    run.f.server.prepared_payments.lock().await
                        [prepared["data"]["nonce"].as_str().unwrap()]
                    .consumed,
                    "{label}"
                );
                assert_eq!(
                    stellar_agent_network::policy_state::OperationStatus::new(
                        &run.f.server.window_store,
                        run.f.server.security_profile()
                    )
                    .view(&id)
                    .unwrap()
                    .unwrap()
                    .attempts,
                    0,
                    "{label}"
                );
            } else {
                assert_eq!(result["ok"], true, "{result}");
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
                assert_eq!(run.control.sent().len(), 1);
            }
        }
    }
}
