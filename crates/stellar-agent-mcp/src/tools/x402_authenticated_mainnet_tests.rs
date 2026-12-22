//! The authenticated x402 payment on an enabled mainnet profile.
//!
//! The tool rows drive `stellar_x402_authenticated_payment` end to end on the
//! real startup path: the primary and oracle hosts route to RPC doubles, and
//! the stellar.toml fetch and the SEP-10 requests go to a SEP-10 double
//! through the identity transport of the server. The signing-boundary rows
//! call the SEP-10 prepare step, the message resolver, the message consume
//! and the authorized completion directly, with proofs from the public
//! producers over the same on-disk state, so each refusal of the completion
//! runs against a receipt of a durably used record.
//!
//! The SEP-10 double serves a challenge for the requested account under a
//! configurable passphrase and verifies the posted signature with its own
//! payload hash under the mainnet passphrase before it answers a JWT.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only fixture construction and assertions"
)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use stellar_agent_core::protocol_consts::MAX_TRANSACTION_OPERATIONS;

use ed25519_dalek::{Signer as _, SigningKey};
use rmcp::model::CallToolResult;
use sha2::Digest as _;
use stellar_agent_core::approval::witness::ApprovalWitness;
use stellar_agent_core::approval::{PendingApproval, process_uid_for_attestation};
use stellar_agent_core::policy::v1::ValueClass;
use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
use stellar_agent_network::mainnet::MainnetConsumer;
use stellar_agent_network::mainnet::message::{MessageFacts, MessageUseReceipt};
use stellar_agent_sep10::Sep10Client;
use stellar_agent_sep10::ephemeral::{
    PreparedEphemeralAuth, complete_ephemeral_auth_authorized, corrupt_next_signature_for_test,
    prepare_ephemeral_auth, take_authorized_signings_for_test,
};
use stellar_xdr::{
    BytesM, DataValue, DecoratedSignature, Hash, Limits, ManageDataOp, Memo, MuxedAccount,
    Operation, OperationBody, Preconditions, ReadXdr as _, SequenceNumber, SignatureHint, String64,
    StringM, TimeBounds, TimePoint, Transaction, TransactionEnvelope, TransactionExt,
    TransactionSignaturePayload, TransactionSignaturePayloadTaggedTransaction,
    TransactionV1Envelope, Uint256, VecM, WriteXdr as _,
};

use crate::server::{WalletServer, X402AuthenticatedPaymentArgs};
use crate::tools::common::tests::mainnet::{
    Fixture, RpcControl, assert_names_the_transmitted_ledger, authorizations, ledger, mount_rpc,
    observe, put, refusals, require_approval_rules, routed_fixture_with, stored_approval, wire,
    x402_authorized_rows,
};
#[cfg(unix)]
use crate::tools::common::tests::mainnet::{HookGuard, ReadOnlyDir};
use crate::tools::common::{GatedApprovalKind, verify_attestation_subject_gate, x402_value_leg};

const TOOL: &str = "stellar_x402_authenticated_payment";

fn muxed_payee(contract: bool, id: u64) -> (String, stellar_xdr::ScAddress) {
    if contract {
        (
            stellar_strkey::MuxedContract {
                contract_id: [6; 32],
                id,
            }
            .to_string()
            .as_str()
            .to_owned(),
            stellar_xdr::ScAddress::MuxedContract(stellar_xdr::MuxedContract {
                contract_id: stellar_xdr::ContractId(Hash([6; 32])),
                id,
            }),
        )
    } else {
        (
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: [6; 32],
                id,
            }
            .to_string()
            .as_str()
            .to_owned(),
            stellar_xdr::ScAddress::MuxedAccount(stellar_xdr::MuxedEd25519Account {
                ed25519: Uint256([6; 32]),
                id,
            }),
        )
    }
}

fn muxed_policy(raw: &str, payee: &str, contract: bool) -> String {
    let mut doc = authenticated_policy_with(raw, |_| {})
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
    for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
        if !rule["match"]["tool"]
            .as_str()
            .unwrap()
            .starts_with("stellar_x402_")
        {
            continue;
        }
        for criterion in rule["criteria"].as_array_mut().unwrap().iter_mut() {
            let criterion = criterion.as_inline_table_mut().unwrap();
            if criterion.get("kind").and_then(toml_edit::Value::as_str)
                == Some("counterparty_allowlist")
            {
                criterion.insert(
                    "kinds",
                    toml_edit::Value::Array(
                        [if contract { "C_ACCOUNT" } else { "G_ACCOUNT" }]
                            .into_iter()
                            .collect(),
                    ),
                );
                criterion.insert(
                    "allowlist",
                    toml_edit::Value::Array([payee].into_iter().collect()),
                );
            }
        }
    }
    require_approval_rules(
        &doc.to_string(),
        &[TOOL, "stellar_x402_create_payment"],
        600,
    )
}

pub(super) async fn call_muxed(
    run: &Run,
    authenticated: bool,
    args: X402AuthenticatedPaymentArgs,
) -> serde_json::Value {
    if authenticated {
        run.call(args).await
    } else {
        wire(
            &run.f
                .server
                .call_stellar_x402_create_payment(crate::server::X402CreatePaymentArgs {
                    payment_required: args.payment_required,
                    chain_id: args.chain_id,
                    address: args.address,
                    business_id: args.business_id,
                    approval_nonce: args.approval_nonce,
                    approval_attestation: args.approval_attestation,
                })
                .await
                .unwrap(),
        )
    }
}

fn assert_muxed_envelope(encoded: &str, expected: &stellar_xdr::ScAddress, signed: bool) {
    let TransactionEnvelope::Tx(tx) =
        TransactionEnvelope::from_xdr_base64(encoded, Limits::none()).unwrap()
    else {
        panic!("transaction");
    };
    let OperationBody::InvokeHostFunction(op) = &tx.tx.operations[0].body else {
        panic!("invocation");
    };
    let stellar_xdr::HostFunction::InvokeContract(call) = &op.host_function else {
        panic!("transfer");
    };
    assert_eq!(call.args[1], stellar_xdr::ScVal::Address(expected.clone()));
    assert_eq!(!op.auth.is_empty(), signed);
    if signed {
        let stellar_xdr::SorobanAuthorizedFunction::ContractFn(call) =
            &op.auth[0].root_invocation.function
        else {
            panic!("authorization");
        };
        assert_eq!(call.args[1], stellar_xdr::ScVal::Address(expected.clone()));
    }
}

pub(super) async fn assert_muxed_approval_path(authenticated: bool) {
    for contract in [false, true] {
        let (payee, expected) = muxed_payee(contract, 7);
        let run = Run::with(|raw| muxed_policy(&raw, &payee, contract)).await;
        run.control.protocol.store(30, Ordering::SeqCst);
        run.oracle_control.protocol.store(30, Ordering::SeqCst);
        let mut requirements = run.f.requirements();
        requirements.pay_to = payee.clone();
        let mut args = run.args(HOME, None);
        args.payment_required = serde_json::to_string(&requirements).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&args.payment_required).unwrap()["payTo"],
            payee
        );
        assert_eq!(
            x402_value_leg(&requirements, 10).destination.as_deref(),
            Some(payee.as_str())
        );
        let mut first_args = run.args(HOME, None);
        first_args.payment_required = args.payment_required.clone();
        first_args.business_id = args.business_id.clone();
        let first = call_muxed(&run, authenticated, first_args).await;
        assert_eq!(first["ok"], true, "{first}");
        assert_eq!(first["data"]["approval"]["summary"]["payTo"], payee);
        let nonce = first["data"]["approval"]["approval_nonce"]
            .as_str()
            .unwrap();
        let pending = stored_approval(&run.f, nonce).unwrap();
        let stellar_agent_core::approval::ApprovalKind::X402Payment {
            payee: stored,
            root_invocation_xdr,
            ..
        } = &pending.kind
        else {
            panic!("payment approval");
        };
        assert_eq!(stored, &payee);
        let root = stellar_xdr::SorobanAuthorizedInvocation::from_xdr_base64(
            root_invocation_xdr,
            Limits::none(),
        )
        .unwrap();
        let stellar_xdr::SorobanAuthorizedFunction::ContractFn(call) = root.function else {
            panic!("transfer");
        };
        assert_eq!(call.args[1], stellar_xdr::ScVal::Address(expected.clone()));
        let state = ledger(&run.f).unwrap();
        let operations = state["operations"]["records"].as_array().unwrap();
        assert_eq!(operations.len(), 1);
        assert_eq!(operations[0]["intent"]["x402"]["intent"]["pay_to"], payee);
        args.approval_nonce = Some(nonce.to_owned());
        args.approval_attestation = Some(run.f.attest(&pending));
        if contract {
            run.control.protocol.store(29, Ordering::SeqCst);
            for business_id in [None, args.business_id.clone()] {
                let mut retry = run.args(HOME, None);
                retry.payment_required = args.payment_required.clone();
                retry.business_id = business_id;
                retry.approval_nonce = args.approval_nonce.clone();
                retry.approval_attestation = args.approval_attestation.clone();
                let before = ledger(&run.f);
                let rows = audit_rows(&run.f);
                let result = call_muxed(&run, authenticated, retry).await;
                assert_eq!(
                    result["error"]["code"],
                    "x402.muxed_contract_protocol_unsupported"
                );
                assert_eq!(ledger(&run.f), before);
                assert_eq!(audit_rows(&run.f), rows);
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
                assert_eq!(run.control.count("simulateTransaction"), 0);
                assert!(run.double.control.served.lock().unwrap().is_empty());
                assert_eq!(stored_approval(&run.f, nonce).unwrap().kind, pending.kind);
            }
            run.control.protocol.store(30, Ordering::SeqCst);
        }
        let result = call_muxed(&run, authenticated, args).await;
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(result["data"]["payTo"], payee);
        if authenticated {
            assert_eq!(result["data"]["payto_anchored"], "unknown");
        }
        let simulations = run.control.simulations.lock().unwrap();
        assert_eq!(simulations.len(), 2);
        assert_muxed_envelope(&simulations[0], &expected, false);
        assert_muxed_envelope(&simulations[1], &expected, true);
        assert_muxed_envelope(&released_transaction(&result), &expected, true);
        let rows = x402_authorized_rows(&run.f);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0]["legs"][0]["destination_redacted"],
            stellar_agent_core::observability::redact_strkey_first5_last5(&payee)
        );
    }
    for contract in [false, true] {
        assert_muxed_approval_id_binding(authenticated, contract).await;
    }
}

/// A base allowlist entry lets both ids reach the approval and retry checks.
async fn assert_muxed_approval_id_binding(authenticated: bool, contract: bool) {
    let (payee, expected) = muxed_payee(contract, 7);
    let base = if contract {
        stellar_strkey::Contract([6; 32]).to_string().to_string()
    } else {
        stellar_strkey::ed25519::PublicKey([6; 32])
            .to_string()
            .to_string()
    };
    let run = Run::with(|raw| muxed_policy(&raw, &base, contract)).await;
    run.control.protocol.store(30, Ordering::SeqCst);
    run.oracle_control.protocol.store(30, Ordering::SeqCst);
    let mut requirements = run.f.requirements();
    requirements.pay_to = payee;
    let mut args = run.args(HOME, None);
    args.payment_required = serde_json::to_string(&requirements).unwrap();
    let mut first_args = run.args(HOME, None);
    first_args.payment_required = args.payment_required.clone();
    first_args.business_id = args.business_id.clone();
    let first = call_muxed(&run, authenticated, first_args).await;
    assert_eq!(first["ok"], true, "{first}");
    let nonce = first["data"]["approval"]["approval_nonce"]
        .as_str()
        .unwrap();
    let pending = stored_approval(&run.f, nonce).unwrap();
    args.approval_nonce = Some(nonce.to_owned());
    args.approval_attestation = Some(run.f.attest(&pending));
    for business_id in [None, args.business_id.clone()] {
        let mut changed = run.args(HOME, None);
        let mut altered = requirements.clone();
        altered.pay_to = muxed_payee(contract, 8).0;
        changed.payment_required = serde_json::to_string(&altered).unwrap();
        changed.business_id = business_id
            .clone()
            .or_else(|| run.args(HOME, None).business_id);
        changed.approval_nonce = args.approval_nonce.clone();
        changed.approval_attestation = args.approval_attestation.clone();
        let result = call_muxed(&run, authenticated, changed).await;
        assert_eq!(
            result["error"]["code"],
            if business_id.is_some() {
                "operation.business_id_conflict"
            } else {
                "policy.approval_required"
            },
            "{result}"
        );
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
        assert_eq!(run.control.count("simulateTransaction"), 0);
        assert!(run.double.control.served.lock().unwrap().is_empty());
    }
    let result = call_muxed(&run, authenticated, args).await;
    assert_eq!(result["ok"], true, "{result}");
    assert_muxed_envelope(&released_transaction(&result), &expected, true);
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn muxed_unlisted_budget_pays_unattended_and_requests_approval_beyond_it() {
    for authenticated in [false, true] {
        let (payee, expected) = muxed_payee(false, 7);
        let run = Run::build(|raw| {
            let mut doc = authenticated_policy(&raw).parse::<toml_edit::DocumentMut>().unwrap();
            for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                if !rule["match"]["tool"].as_str().unwrap().starts_with("stellar_x402_") {
                    continue;
                }
                for criterion in rule["criteria"].as_array_mut().unwrap().iter_mut() {
                    let criterion = criterion.as_inline_table_mut().unwrap();
                    if criterion.get("kind").and_then(toml_edit::Value::as_str) == Some("counterparty_allowlist") {
                        criterion.insert("unlisted", format!(
                            "{{ mode = \"budget\", asset = \"{}\", per_tx_stroops = 10, per_period_stroops = 10, window = \"1d\" }}",
                            stellar_strkey::Contract([3; 32])
                        ).parse::<toml_edit::Value>().unwrap());
                    }
                }
            }
            doc.to_string()
        }).await;
        let policy_path = stellar_agent_core::profile::schema::default_policy_dir()
            .unwrap()
            .join("operator.toml");
        let policy_bytes = std::fs::read(&policy_path).unwrap();
        let mut requirements = run.f.requirements();
        assert_ne!(requirements.pay_to, payee);
        requirements.pay_to = payee.clone();
        let mut args = run.args(HOME, None);
        args.payment_required = serde_json::to_string(&requirements).unwrap();
        let result = call_muxed(&run, authenticated, args).await;
        assert_eq!(result["ok"], true, "{result}");
        assert!(result["data"]["approval"].is_null(), "{result}");
        assert_eq!(result["data"]["payTo"], payee);
        assert_eq!(result["data"]["amount"], "10");
        assert_muxed_envelope(&released_transaction(&result), &expected, true);
        let rows = x402_authorized_rows(&run.f);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["policy_decision"], "allow");
        assert_eq!(rows[0]["legs"][0]["amount"], "10");
        assert_eq!(
            rows[0]["legs"][0]["destination_redacted"],
            stellar_agent_core::observability::redact_strkey_first5_last5(&payee)
        );
        let state = ledger(&run.f).unwrap();
        let records = authorizations(&run.f);
        assert_eq!(records.len(), if authenticated { 3 } else { 2 });
        for record in &records {
            assert!(record["approval_nonce"].is_null());
            assert!(record["policy_authority"].is_object());
        }
        let simulations = run.control.count("simulateTransaction");
        assert_eq!(simulations, 2);
        let mut next = run.args(HOME, None);
        next.payment_required = serde_json::to_string(&requirements).unwrap();
        // Beyond the spent budget a mainnet payment asks for a per-payment
        // approval and signs, simulates and records nothing.
        let queued = call_muxed(&run, authenticated, next).await;
        assert!(queued["error"].is_null(), "{queued}");
        assert!(
            queued["data"]["approval"]["approval_nonce"].is_string(),
            "{queued}"
        );
        assert_eq!(
            queued["data"]["approval"]["reason"],
            "counterparty_allowlist: an unlisted recipient requires approval",
            "{queued}"
        );
        assert_eq!(run.control.count("simulateTransaction"), simulations);
        assert_eq!(ledger(&run.f).unwrap()["entries"], state["entries"]);
        assert_eq!(ledger(&run.f).unwrap()["holds"], state["holds"]);
        assert_eq!(authorizations(&run.f), records);
        assert_eq!(x402_authorized_rows(&run.f), rows);
        assert_eq!(std::fs::read(&policy_path).unwrap(), policy_bytes);
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn muxed_approval_preserves_full_destination() {
    assert_muxed_approval_path(true).await;
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn muxed_protocol_refuses_before_mainnet_state() {
    for authenticated in [false, true] {
        for require_approval in [false, true] {
            for protocol in [28, 29, 31] {
                let (payee, _) = muxed_payee(true, 7);
                let run = Run::build(|raw| {
                    let policy = muxed_policy(&raw, &payee, true);
                    if require_approval {
                        policy
                    } else {
                        let mut doc = policy.parse::<toml_edit::DocumentMut>().unwrap();
                        for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                            if rule["match"]["tool"]
                                .as_str()
                                .unwrap()
                                .starts_with("stellar_x402_")
                            {
                                rule["decision"] = toml_edit::value("allow");
                                rule.remove("ttl_secs");
                                rule.remove("reason");
                            }
                        }
                        doc.to_string()
                    }
                })
                .await;
                run.control.protocol.store(protocol, Ordering::SeqCst);
                let mut args = run.args(HOME, None);
                let mut requirements = run.f.requirements();
                requirements.pay_to = payee;
                args.payment_required = serde_json::to_string(&requirements).unwrap();
                let before = ledger(&run.f);
                let rows = audit_rows(&run.f);
                let result = call_muxed(&run, authenticated, args).await;
                assert_eq!(
                    result["error"]["code"],
                    if protocol == 29 {
                        "x402.muxed_contract_protocol_unsupported"
                    } else {
                        "network.unsupported_protocol_version"
                    }
                );
                assert_eq!(ledger(&run.f), before);
                assert!(!approval_file_exists(&run.f));
                assert_eq!(audit_rows(&run.f), rows);
                assert_eq!(run.control.count("simulateTransaction"), 0);
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
                assert!(run.double.control.served.lock().unwrap().is_empty());
            }
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn muxed_protocol_library_mapping_preserves_code() {
    let (payee, _) = muxed_payee(true, 7);
    let run = Run::with(|raw| muxed_policy(&raw, &payee, true)).await;
    run.control.protocol.store(30, Ordering::SeqCst);
    let mut requirements = run.f.requirements();
    requirements.pay_to = payee;
    let mut args = run.args(HOME, None);
    args.payment_required = serde_json::to_string(&requirements).unwrap();
    let first = run.call(args).await;
    assert_eq!(first["ok"], true, "{first}");
    let nonce = first["data"]["approval"]["approval_nonce"]
        .as_str()
        .unwrap();
    let pending = stored_approval(&run.f, nonce).unwrap();
    let attestation = run.f.attest(&pending);
    let mut args = run.args(HOME, Some((nonce, &attestation)));
    args.payment_required = serde_json::to_string(&requirements).unwrap();
    run.control.clear();
    let control = Arc::clone(&run.control);
    let weak = Arc::downgrade(&control);
    *run.control.on_request.lock().unwrap() = Some(Arc::new(move |method| {
        if method == "getNetwork"
            && let Some(control) = weak.upgrade()
            && control.count("getNetwork") > 1
        {
            control.protocol.store(29, Ordering::SeqCst);
        }
    }));
    let result = run.call(args).await;
    assert_eq!(
        result["error"]["code"], "x402.muxed_contract_protocol_unsupported",
        "{result}"
    );
    assert_eq!(run.control.count("simulateTransaction"), 0);
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn muxed_id_substitutions_refuse_at_policy_and_simulations() {
    for authenticated in [false, true] {
        for contract in [false, true] {
            for boundary in ["policy", "first", "resimulation"] {
                let (payee, _) = muxed_payee(contract, 7);
                let listed = if boundary == "policy" {
                    muxed_payee(contract, 8).0
                } else {
                    payee.clone()
                };
                let run = Run::with(|raw| muxed_policy(&raw, &listed, contract)).await;
                run.control.protocol.store(30, Ordering::SeqCst);
                run.oracle_control.protocol.store(30, Ordering::SeqCst);
                let mut requirements = run.f.requirements();
                requirements.pay_to = payee;
                let mut args = run.args(HOME, None);
                args.payment_required = serde_json::to_string(&requirements).unwrap();
                let first = call_muxed(&run, authenticated, args).await;
                if boundary == "policy" {
                    assert_eq!(
                        first["error"]["code"], "policy.deny.counterparty_denied",
                        "{first}"
                    );
                    continue;
                }
                assert_eq!(first["ok"], true, "{first}");
                let nonce = first["data"]["approval"]["approval_nonce"]
                    .as_str()
                    .unwrap();
                let pending = stored_approval(&run.f, nonce).unwrap();
                let attestation = run.f.attest(&pending);
                let mut args = run.args(HOME, Some((nonce, &attestation)));
                args.payment_required = serde_json::to_string(&requirements).unwrap();
                run.control
                    .first_simulation_mux_id
                    .store(boundary == "first", Ordering::SeqCst);
                run.control
                    .resimulation_mux_id
                    .store(boundary == "resimulation", Ordering::SeqCst);
                let result = call_muxed(&run, authenticated, args).await;
                let code = if authenticated {
                    "x402.payment_build_failed"
                } else {
                    "x402.unexpected_auth_entries"
                };
                assert_eq!(result["error"]["code"], code, "{boundary}: {result}");
                assert!(result["data"].get("paymentSignature").is_none());
            }
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn muxed_contract_mainnet_payment_refuses_before_state() {
    let rpc = wiremock::MockServer::start().await;
    let f = crate::tools::common::tests::mainnet::routed_fixture(|raw| raw, &rpc);
    let control = mount_rpc(&f, &rpc).await;
    let mut requirements = f.requirements();
    requirements.pay_to =
        stellar_agent_test_support::xdr_fixtures::muxed_contract_address().to_string();
    let result = f
        .server
        .call_stellar_x402_authenticated_payment(X402AuthenticatedPaymentArgs {
            payment_required: serde_json::to_string(&requirements).unwrap(),
            chain_id: "stellar:mainnet".to_owned(),
            home_domain: String::new(),
            address: None,
            business_id: None,
            approval_nonce: None,
            approval_attestation: None,
        })
        .await
        .unwrap();
    let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
    assert_eq!(code, "x402.muxed_contract_protocol_unsupported");
    assert_eq!(
        message,
        "a W (muxed contract) payee requires Stellar protocol 30 or later; the network reports protocol 29"
    );
    assert_eq!(control.count("simulateTransaction"), 0);
    assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0);
    assert!(authorizations(&f).is_empty());
}
pub(super) const HOME: &str = "anchor.example.com";
/// The host of the web auth endpoint the identity transport points at.
const WEB_AUTH_DOMAIN: &str = "127.0.0.1";
const SEP10_REFUSAL: &str = "the mainnet authorization for this SEP-10 authentication was \
                             refused; no signed challenge was submitted";
const IDENTITY_GATE_REFUSAL: &str = "the authorization for this SEP-10 authentication was refused; \
                                     no signed challenge was submitted";

// ─────────────────────────────────────────────────────────────────────────────
// SEP-10 double
// ─────────────────────────────────────────────────────────────────────────────

fn server_key() -> SigningKey {
    SigningKey::from_bytes(&[0x11; 32])
}

fn strkey(key: [u8; 32]) -> String {
    stellar_strkey::ed25519::PublicKey(key)
        .to_string()
        .to_string()
}

/// The SHA-256 of the `TransactionSignaturePayload` XDR of `tx` under
/// `passphrase`.
fn transaction_payload_hash(tx: &Transaction, passphrase: &str) -> [u8; 32] {
    let payload = TransactionSignaturePayload {
        network_id: Hash(sha2::Sha256::digest(passphrase.as_bytes()).into()),
        tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone()),
    };
    sha2::Sha256::digest(payload.to_xdr(Limits::none()).unwrap()).into()
}

/// The payload hash of the V1 envelope `envelope` under `passphrase`,
/// computed without the SEP-10 crate.
fn envelope_payload_hash(envelope: &str, passphrase: &str) -> [u8; 32] {
    let TransactionEnvelope::Tx(v1) =
        TransactionEnvelope::from_xdr_base64(envelope, Limits::none()).unwrap()
    else {
        panic!("the challenge is a V1 envelope");
    };
    transaction_payload_hash(&v1.tx, passphrase)
}

/// A challenge for `client_key` under `passphrase`, signed by the server key
/// and by `extra_signatures` further keys with other hints.
fn challenge_xdr(client_key: [u8; 32], passphrase: &str, extra_signatures: usize) -> String {
    use base64::Engine as _;
    let server = server_key();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let name = |text: &str| -> String64 {
        StringM::<64>::try_from(text.as_bytes().to_vec())
            .unwrap()
            .into()
    };
    let value = |bytes: &[u8]| DataValue(BytesM::<64>::try_from(bytes.to_vec()).unwrap());
    let server_account = MuxedAccount::Ed25519(Uint256(server.verifying_key().to_bytes()));
    let nonce = base64::engine::general_purpose::STANDARD.encode([0x55u8; 48]);
    let operations: VecM<Operation, MAX_TRANSACTION_OPERATIONS> = vec![
        Operation {
            source_account: Some(MuxedAccount::Ed25519(Uint256(client_key))),
            body: OperationBody::ManageData(ManageDataOp {
                data_name: name(&format!("{HOME} auth")),
                data_value: Some(value(nonce.as_bytes())),
            }),
        },
        Operation {
            source_account: Some(server_account.clone()),
            body: OperationBody::ManageData(ManageDataOp {
                data_name: name("web_auth_domain"),
                data_value: Some(value(WEB_AUTH_DOMAIN.as_bytes())),
            }),
        },
    ]
    .try_into()
    .unwrap();
    let tx = Transaction {
        source_account: server_account,
        fee: 100,
        seq_num: SequenceNumber(0),
        cond: Preconditions::Time(TimeBounds {
            min_time: TimePoint(now - 60),
            max_time: TimePoint(now + 900),
        }),
        memo: Memo::None,
        operations,
        ext: TransactionExt::V0,
    };
    let hash = transaction_payload_hash(&tx, passphrase);
    let hint = |key: &SigningKey| {
        SignatureHint(key.verifying_key().to_bytes()[28..32].try_into().unwrap())
    };
    let mut signatures = vec![DecoratedSignature {
        hint: hint(&server),
        signature: server.sign(&hash).to_bytes().to_vec().try_into().unwrap(),
    }];
    for index in 0..extra_signatures {
        let other = SigningKey::from_bytes(&[u8::try_from(index).unwrap() + 0x60; 32]);
        signatures.push(DecoratedSignature {
            hint: hint(&other),
            signature: other.sign(&hash).to_bytes().to_vec().try_into().unwrap(),
        });
    }
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: signatures.try_into().unwrap(),
    })
    .to_xdr_base64(Limits::none())
    .unwrap()
}

/// One challenge the double served: the account the GET named and the
/// envelope it answered with.
#[derive(Clone)]
struct Served {
    account: String,
    envelope: String,
}

/// What the SEP-10 double answers, switched by a test, and what it saw.
#[derive(Default)]
struct Sep10Control {
    /// Challenges are built under the testnet passphrase.
    testnet: AtomicBool,
    /// Challenges name this account instead of the requested one.
    other_account: Mutex<Option<[u8; 32]>>,
    /// Further decorated signatures beside the server's.
    extra_signatures: AtomicUsize,
    /// The POST answers 400 whatever it carries.
    post_fails: AtomicBool,
    /// The JWT names an account other than the served one.
    other_sub: AtomicBool,
    /// Every challenge served, in order.
    served: Mutex<Vec<Served>>,
    /// The POSTs whose client signature verified.
    verified_posts: AtomicUsize,
    /// Every JWT answered.
    tokens: Mutex<Vec<String>>,
}

impl Sep10Control {
    fn passphrase(&self) -> &'static str {
        if self.testnet.load(Ordering::SeqCst) {
            TESTNET_PASSPHRASE
        } else {
            MAINNET_PASSPHRASE
        }
    }

    fn last_served(&self) -> Served {
        self.served.lock().unwrap().last().cloned().unwrap()
    }
}

struct ChallengeResponder(Arc<Sep10Control>);

impl wiremock::Respond for ChallengeResponder {
    fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
        let account = request
            .url
            .query_pairs()
            .find(|(name, _)| name == "account")
            .map(|(_, value)| value.into_owned())
            .unwrap();
        let requested = stellar_strkey::ed25519::PublicKey::from_string(&account)
            .unwrap()
            .0;
        let client = self.0.other_account.lock().unwrap().unwrap_or(requested);
        let passphrase = self.0.passphrase();
        let envelope = challenge_xdr(
            client,
            passphrase,
            self.0.extra_signatures.load(Ordering::SeqCst),
        );
        self.0.served.lock().unwrap().push(Served {
            account,
            envelope: envelope.clone(),
        });
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "transaction": envelope,
            "network_passphrase": passphrase,
        }))
    }
}

/// Verifies the client signature of a posted challenge against the served
/// account over the mainnet payload hash it computes itself, and answers a
/// JWT for that account, or 400.
struct JwtResponder(Arc<Sep10Control>);

impl wiremock::Respond for JwtResponder {
    fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
        use base64::Engine as _;
        if self.0.post_fails.load(Ordering::SeqCst) {
            return wiremock::ResponseTemplate::new(400);
        }
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        let signed = body["transaction"].as_str().unwrap();
        let served = self.0.last_served();
        let key = stellar_strkey::ed25519::PublicKey::from_string(&served.account)
            .unwrap()
            .0;
        let hash = envelope_payload_hash(signed, MAINNET_PASSPHRASE);
        let TransactionEnvelope::Tx(v1) =
            TransactionEnvelope::from_xdr_base64(signed, Limits::none()).unwrap()
        else {
            return wiremock::ResponseTemplate::new(400);
        };
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&key).unwrap();
        let verified = v1.signatures.iter().any(|signature| {
            <[u8; 64]>::try_from(signature.signature.as_slice()).is_ok_and(|bytes| {
                verifying
                    .verify_strict(&hash, &ed25519_dalek::Signature::from_bytes(&bytes))
                    .is_ok()
            })
        });
        if !verified {
            return wiremock::ResponseTemplate::new(400);
        }
        self.0.verified_posts.fetch_add(1, Ordering::SeqCst);
        let sub = if self.0.other_sub.load(Ordering::SeqCst) {
            strkey([0x78; 32])
        } else {
            served.account
        };
        let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::json!({
                "sub": sub,
                "iss": format!("https://{HOME}"),
                "iat": 0,
                "exp": 9_999_999_999_u64,
            })
            .to_string(),
        );
        let token = format!("header.{claims}.sig");
        self.0.tokens.lock().unwrap().push(token.clone());
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": token }))
    }
}

/// A SEP-10 server for `HOME`: its stellar.toml names a web auth endpoint on
/// `HOME`, and the identity transport sends the SEP-10 requests here.
pub(super) struct Sep10Double {
    server: wiremock::MockServer,
    control: Arc<Sep10Control>,
}

impl Sep10Double {
    async fn start() -> Self {
        use wiremock::Mock;
        use wiremock::matchers::{method, path};
        let server = wiremock::MockServer::start().await;
        let control = Arc::new(Sep10Control::default());
        Mock::given(method("GET"))
            .and(path("/.well-known/stellar.toml"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_string(format!(
                    "SIGNING_KEY = \"{}\"\nWEB_AUTH_ENDPOINT = \"https://{HOME}/auth\"\n",
                    strkey(server_key().verifying_key().to_bytes())
                )),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/auth"))
            .respond_with(ChallengeResponder(Arc::clone(&control)))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/auth"))
            .respond_with(JwtResponder(Arc::clone(&control)))
            .mount(&server)
            .await;
        Self { server, control }
    }

    fn endpoint(&self) -> String {
        format!("{}/auth", self.server.uri())
    }

    fn http() -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap()
    }

    /// Points the server's authorized identity gate at this double.
    fn install(&self, server: &mut WalletServer) {
        server.set_x402_identity_transport_for_test(
            self.server.uri(),
            Self::http(),
            Some(self.endpoint()),
        );
    }

    pub(super) async fn requests(&self) -> usize {
        self.server.received_requests().await.unwrap().len()
    }

    pub(super) async fn posts(&self) -> usize {
        self.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method == wiremock::http::Method::POST)
            .count()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Policy, ledger and audit helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Adds a rule for the authenticated tool, a copy of the x402 create rule,
/// edited by `edit`.
pub(super) fn authenticated_policy_with(
    raw: &str,
    edit: impl FnOnce(&mut toml_edit::Table),
) -> String {
    let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
    let rules = doc["rules"].as_array_of_tables_mut().unwrap();
    let mut rule = rules
        .iter()
        .find(|rule| rule["match"]["tool"].as_str() == Some("stellar_x402_create_payment"))
        .unwrap()
        .clone();
    rule["match"]["tool"] = toml_edit::value(TOOL);
    edit(&mut rule);
    rules.push(rule);
    doc.to_string()
}

pub(super) fn authenticated_policy(raw: &str) -> String {
    authenticated_policy_with(raw, |_| {})
}

/// The authenticated policy with the token's cross-check threshold below the
/// fixture's payment, so the payment requires the oracle witness.
fn witness_required_policy(raw: &str) -> String {
    let token = stellar_strkey::Contract([3; 32]).to_string().to_string();
    let lowered = raw.replace(
        &format!("\"{token}\" = \"10000000000\""),
        &format!("\"{token}\" = \"5\""),
    );
    assert_ne!(lowered, raw, "the token threshold is in the fixture policy");
    authenticated_policy(&lowered)
}

/// The ledger records of `domain`.
pub(super) fn records(f: &Fixture, domain: &str) -> Vec<serde_json::Value> {
    authorizations(f)
        .into_iter()
        .filter(|record| record["domain"] == domain)
        .collect()
}

/// The one Message record, which must be used.
fn used_message_record(f: &Fixture) -> serde_json::Value {
    let messages = records(f, "message");
    assert_eq!(messages.len(), 1, "{messages:?}");
    assert_eq!(messages[0]["state"], "used", "{messages:?}");
    messages[0].clone()
}

pub(super) fn signings() -> Vec<serde_json::Value> {
    take_authorized_signings_for_test()
        .into_iter()
        .map(|id| serde_json::to_value(id).unwrap())
        .collect()
}

fn audit_rows(f: &Fixture) -> Vec<serde_json::Value> {
    std::fs::read_to_string(&f.server.security_profile().audit_log_path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// The final envelope of a returned payment payload.
fn released_transaction(result: &serde_json::Value) -> String {
    use base64::Engine as _;
    let payload = base64::engine::general_purpose::STANDARD
        .decode(result["data"]["paymentSignature"].as_str().unwrap())
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    payload["payload"]["transaction"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn approval_file_exists(f: &Fixture) -> bool {
    f.server
        .resolve_approval_dir()
        .unwrap()
        .join("operator.toml")
        .exists()
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool runs
// ─────────────────────────────────────────────────────────────────────────────

/// A mainnet server whose primary and oracle hosts route to their own RPC
/// doubles and whose identity gate uses the SEP-10 double.
pub(super) struct Run {
    pub(super) f: Fixture,
    _primary: wiremock::MockServer,
    _oracle: wiremock::MockServer,
    pub(super) control: Arc<RpcControl>,
    pub(super) oracle_control: Arc<RpcControl>,
    pub(super) double: Sep10Double,
    /// Opt-outs that keep the legacy-attested run unenforced for every
    /// kind; a test's later enforcement guard overrides them.
    _unenforced: Vec<stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard>,
}

impl Run {
    pub(super) async fn new() -> Self {
        Self::with(|raw| authenticated_policy(&raw)).await
    }

    /// A run whose authenticated rule, which `policy` adds, requires approval
    /// for 600 seconds.
    pub(super) async fn with(policy: impl FnOnce(String) -> String) -> Self {
        Self::build(|raw| require_approval_rules(&policy(raw), &[TOOL], 600)).await
    }

    /// A run whose authenticated rule allows: a call without a proof pays.
    pub(super) async fn allowed() -> Self {
        Self::build(|raw| authenticated_policy(&raw)).await
    }

    /// A run whose rules `policy` edits. The run opts out of consent
    /// delivery for every kind.
    pub(super) async fn build(policy: impl FnOnce(String) -> String) -> Self {
        Self::build_scoped(policy, |_| {}, true).await
    }

    /// A run under the compiled kind capabilities, which installs no
    /// opt-out.
    pub(super) async fn production(policy: impl FnOnce(String) -> String) -> Self {
        Self::build_scoped(policy, |_| {}, false).await
    }

    /// A run whose policy and profile are both edited.
    pub(super) async fn with_profile(
        policy: impl FnOnce(String) -> String,
        profile: impl FnOnce(&mut stellar_agent_core::profile::schema::Profile),
    ) -> Self {
        Self::build_scoped(policy, profile, true).await
    }

    async fn build_scoped(
        policy: impl FnOnce(String) -> String,
        profile: impl FnOnce(&mut stellar_agent_core::profile::schema::Profile),
        unenforced: bool,
    ) -> Self {
        let primary = wiremock::MockServer::start().await;
        let oracle = wiremock::MockServer::start().await;
        let mut f = routed_fixture_with(policy, profile, &primary, &oracle);
        let control = mount_rpc(&f, &primary).await;
        let oracle_control = mount_rpc(&f, &oracle).await;
        let double = Sep10Double::start().await;
        double.install(&mut f.server);
        let _ = take_authorized_signings_for_test();
        Self {
            _unenforced: if unenforced {
                super::common::tests::mainnet::unenforced(&f)
            } else {
                Vec::new()
            },
            f,
            _primary: primary,
            _oracle: oracle,
            control,
            oracle_control,
            double,
        }
    }

    pub(super) fn args(
        &self,
        home: &str,
        approval: Option<(&str, &str)>,
    ) -> X402AuthenticatedPaymentArgs {
        X402AuthenticatedPaymentArgs {
            payment_required: serde_json::to_string(&self.f.requirements()).unwrap(),
            chain_id: "stellar:mainnet".to_owned(),
            home_domain: home.to_owned(),
            address: None,
            approval_nonce: approval.map(|(nonce, _)| nonce.to_owned()),
            approval_attestation: approval.map(|(_, attestation)| attestation.to_owned()),
            business_id: approval
                .and_then(|(nonce, _)| {
                    super::common::tests::mainnet::approval_business_id(&self.f, nonce)
                })
                .or_else(|| Some(crate::tools::common::tests::fresh_business_id())),
        }
    }

    async fn call_raw(&self, args: X402AuthenticatedPaymentArgs) -> CallToolResult {
        self.f
            .server
            .call_stellar_x402_authenticated_payment(args)
            .await
            .unwrap()
    }

    pub(super) async fn call(&self, args: X402AuthenticatedPaymentArgs) -> serde_json::Value {
        wire(&self.call_raw(args).await)
    }

    /// Runs call 1 for `HOME` and attests its pending approval.
    pub(super) async fn prepare(&self) -> (String, String) {
        let prepared = self.call(self.args(HOME, None)).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        let nonce = prepared["data"]["approval"]["approval_nonce"]
            .as_str()
            .unwrap()
            .to_owned();
        let entry = stored_approval(&self.f, &nonce).unwrap();
        (nonce.clone(), self.f.attest(&entry))
    }

    /// Runs call 2 for `home` with the approval; the RPC histories then hold
    /// this call's requests only.
    pub(super) async fn pay(&self, home: &str, approval: &(String, String)) -> serde_json::Value {
        self.control.clear();
        self.oracle_control.clear();
        self.call(self.args(home, Some((&approval.0, &approval.1))))
            .await
    }

    fn simulations(&self) -> usize {
        self.control.count("simulateTransaction")
    }

    /// Starts a new server on the current files and keyring, routed to the
    /// run's own primary and oracle servers and to its SEP-10 double, in
    /// place of the running one, as `ClassicRun::restart` does.
    ///
    /// # Errors
    ///
    /// The startup refusal of the new server; the running one stays.
    pub(super) fn restart(&mut self) -> Result<(), stellar_agent_core::policy::BuildRegistryError> {
        let mut server = WalletServer::new_with_selection_and_routes_for_test(
            (*self.f.server.profile).clone(),
            stellar_agent_core::profile::name::ProfileNameSource::Flag,
            &stellar_agent_core::profile::schema::default_profile_dir().unwrap(),
            &[
                ("rpc.example.invalid", self._primary.uri().as_str()),
                ("oracle.example.invalid", self._oracle.uri().as_str()),
            ],
        )?;
        self.double.install(&mut server);
        self.f.server = server;
        Ok(())
    }
}

/// Asserts the accepted payment of `run`: the response fields, the verified
/// SEP-10 POST, the signing under exactly the Message record, the three used
/// records of the chain, the `RequireApproval` audit row, the tombstone over
/// the final envelope, and a replay refused as consumed.
pub(super) async fn assert_accepted(
    run: &Run,
    approval: &(String, String),
    result: &serde_json::Value,
) {
    assert_eq!(result["ok"], true, "{result}");
    let data = &result["data"];
    assert!(data["paymentSignature"].is_string(), "{result}");
    let tokens = run.double.control.tokens.lock().unwrap().clone();
    assert_eq!(tokens.len(), 1);
    assert_eq!(data["authorization"], format!("Bearer {}", tokens[0]));
    assert_eq!(data["home_domain"], HOME);
    assert_eq!(run.double.control.verified_posts.load(Ordering::SeqCst), 1);
    let message = used_message_record(&run.f);
    assert_eq!(message["consumer"], "x402_authenticated", "{message}");
    assert_eq!(signings(), [message["id"].clone()]);
    let intents = records(&run.f, "soroban");
    assert_eq!(intents.len(), 1, "{intents:?}");
    assert_eq!(intents[0]["state"], "used");
    assert_eq!(intents[0]["parent"], message["id"], "{intents:?}");
    let submits = records(&run.f, "x402_submit");
    assert_eq!(submits.len(), 1, "{submits:?}");
    assert_eq!(submits[0]["state"], "used");
    assert_eq!(submits[0]["parent"], intents[0]["id"], "{submits:?}");
    assert_eq!(authorizations(&run.f).len(), 3);
    let rows: Vec<_> = audit_rows(&run.f)
        .into_iter()
        .filter(|row| row["kind"] == "x402_payment_authorized")
        .collect();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["policy_decision"], "require_approval", "{rows:?}");
    let stored = stored_approval(&run.f, &approval.0).unwrap();
    let stellar_agent_core::approval::ApprovalKind::Consumed { tx_hash, .. } = &stored.kind else {
        panic!("the approval is tombstoned")
    };
    assert_eq!(
        *tx_hash,
        stellar_agent_core::hex::encode(
            &stellar_agent_core::approval::subject::approval_subject_classic(
                &released_transaction(result)
            )
        )
    );
    // The ended payment released the record's consent payload, so the
    // durable verifier refuses the replayed proof as outside its execution
    // window; the inbox tombstone does not answer a mainnet proof.
    let replay = run.pay(HOME, approval).await;
    assert_eq!(
        replay["error"]["code"], "policy.approval_required",
        "{replay}"
    );
    assert_eq!(authorizations(&run.f).len(), 3, "the replay mints nothing");
}

/// Call 1 writes one pending approval for the intent and the home domain with
/// the governing TTL of the gate outcome, and sends no request.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn call_one_writes_the_pending_approval_without_a_request() {
    use stellar_agent_core::approval::ApprovalKind;
    let run = Run::new().await;
    let requirements = run.f.requirements();
    let clients = stellar_agent_network::client::constructions_on_this_thread();
    let args = run.args(HOME, None);
    let business_id = args.business_id.clone().unwrap();
    let result = run.call(args).await;
    assert_eq!(result["ok"], true, "{result}");
    let data = result["data"].as_object().unwrap();
    assert_eq!(
        data.keys().collect::<Vec<_>>(),
        ["approval", "business_id"],
        "{result}"
    );
    assert_eq!(result["data"]["business_id"], business_id.as_str());
    let approval = &result["data"]["approval"];
    assert_eq!(approval["profile"], "operator");
    assert_eq!(approval["chain_id"], "stellar:mainnet");
    let entry = stored_approval(&run.f, approval["approval_nonce"].as_str().unwrap()).unwrap();
    let ApprovalKind::X402Payment {
        intent_digest,
        home_domain,
        ..
    } = &entry.kind
    else {
        panic!("wrong pending kind")
    };
    assert_eq!(home_domain.as_deref(), Some(HOME));
    assert_eq!(
        *intent_digest,
        stellar_agent_x402::exact::intent_digest(&requirements, run.f.envelope.source()).unwrap()
    );
    let outcome = run
        .f
        .server
        .dispatch_preparation(
            TOOL,
            &serde_json::json!({"chain_id":"stellar:mainnet", "home_domain":HOME}),
            "stellar:mainnet",
            ValueClass::single(x402_value_leg(&requirements, 10)),
            None,
            stellar_agent_core::mainnet::decision::EvaluationScope::X402Authenticated {
                home_domain: HOME.to_owned(),
                tool: TOOL.to_owned(),
            },
        )
        .await
        .unwrap();
    assert!(
        matches!(
            outcome,
            crate::tools::common::DispatchOutcome::RequireApproval(_)
        ),
        "the run's rule requires approval"
    );
    assert_eq!(
        entry.expires_at_unix_ms - entry.created_at_unix_ms,
        outcome.governing_ttl_ms()
    );
    assert!(run.control.methods().is_empty());
    assert!(run.oracle_control.methods().is_empty());
    assert_eq!(run.double.requests().await, 0);
    assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
    assert_eq!(
        clients,
        stellar_agent_network::client::constructions_on_this_thread()
    );
    assert!(authorizations(&run.f).is_empty());
}

/// A `minimum_reserve` criterion on the authenticated tool's rule reads
/// the enrolled payer once at call 1. A funded payer proposes and writes
/// its approval; an underfunded one refuses with the reserve denial
/// before an approval is written or a message is signed.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn call_one_reads_the_payer_under_a_minimum_reserve_rule() {
    for (margin, code) in [
        (i64::MAX / 2, Some("policy.deny.minimum_reserve_breached")),
        (0, None),
    ] {
        let run = Run::with(|raw| {
            authenticated_policy_with(&raw, |rule| {
                let mut reserve = toml_edit::InlineTable::new();
                reserve.insert("kind", "minimum_reserve".into());
                reserve.insert("margin_stroops", margin.into());
                rule["criteria"].as_array_mut().unwrap().push(reserve);
            })
        })
        .await;
        let result = run.call_raw(run.args(HOME, None)).await;
        assert_eq!(run.control.count("getLedgerEntries"), 1, "one payer read");
        match code {
            Some(code) => {
                assert_eq!(
                    crate::tools::common::assert_business_envelope(&result).0,
                    code
                );
                assert!(!approval_file_exists(&run.f));
                assert!(authorizations(&run.f).is_empty(), "no message is signed");
            }
            None => {
                let body = crate::tools::common::tests::mainnet::wire(&result);
                assert_eq!(body["ok"], true, "{body}");
                assert!(approval_file_exists(&run.f));
            }
        }
    }
}

/// A `balance_floor` on the authenticated tool's rule reads the enrolled
/// payer at both calls. Call 1: an uncovered window refuses
/// `account.unread` and a balance below the floor `account.floor_refused`,
/// with no approval written and nothing signed; a funded payer proposes.
/// Call 2 after the payer's balance fell below the floor refuses
/// `account.floor_refused` and consumes nothing: the approval stays, and no
/// message or payment is minted or signed.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn authenticated_floor_reads_the_payer_at_both_calls() {
    const BALANCE: i64 = 100_000_000_000;
    let floored = |min: i64| {
        move |raw: String| {
            authenticated_policy_with(&raw, |rule| {
                let mut floor = toml_edit::InlineTable::new();
                floor.insert("kind", "balance_floor".into());
                floor.insert("min_stroops", min.to_string().into());
                rule["criteria"].as_array_mut().unwrap().push(floor);
            })
        }
    };
    for (min, covered, code) in [
        (1, false, "account.unread"),
        (BALANCE + 1, true, "account.floor_refused"),
    ] {
        let run = Run::with(floored(min)).await;
        if covered {
            crate::tools::common::tests::mainnet::cover_native_history(&run.f);
        }
        let result = run.call_raw(run.args(HOME, None)).await;
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            code
        );
        assert!(!approval_file_exists(&run.f), "{code}: no approval");
        assert!(authorizations(&run.f).is_empty(), "{code}: nothing minted");
        assert!(signings().is_empty(), "{code}: nothing signed");
    }
    let run = Run::with(floored(1_000)).await;
    crate::tools::common::tests::mainnet::cover_native_history(&run.f);
    let approval = run.prepare().await;
    // The payer's balance falls below the floor before call 2.
    let payer = run.f.server.profile.mcp_signer_default.account.clone();
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::body_partial_json(
            serde_json::json!({"method": "getLedgerEntries"}),
        ))
        .respond_with(stellar_agent_test_support::EchoIdResponder::new(
            serde_json::json!({
                "entries": [{
                    "key": stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr(&payer),
                    "xdr": stellar_agent_test_support::xdr_fixtures::account_entry_xdr_with_seq(
                        &payer, 500, 0, 1,
                    ),
                    "lastModifiedLedgerSeq": 100,
                }],
                "latestLedger": 100,
            }),
        ))
        .with_priority(1)
        .mount(&run._primary)
        .await;
    let result = run.pay(HOME, &approval).await;
    assert_eq!(result["error"]["code"], "account.floor_refused", "{result}");
    assert!(
        stored_approval(&run.f, &approval.0).is_some(),
        "the approval is not consumed"
    );
    assert!(authorizations(&run.f).is_empty(), "no message or payment");
    assert!(signings().is_empty(), "nothing signed");
}

/// Call 1 refuses a home domain that is not lowercase LDH before the approval
/// names it.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn call_one_refuses_an_invalid_home_domain() {
    let run = Run::new().await;
    let result = run.call_raw(run.args("Anchor.Example.com", None)).await;
    assert_eq!(
        crate::tools::common::assert_business_envelope(&result).0,
        "identity.home_domain_invalid"
    );
    assert!(!approval_file_exists(&run.f));
    assert!(run.control.methods().is_empty());
    assert!(run.oracle_control.methods().is_empty());
    assert_eq!(run.double.requests().await, 0);
}

/// A mismatching `address` refuses before the identity gate and spends no
/// approval, sending no RPC or SEP-10 request and reading no seed.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn call_one_refuses_a_mismatching_address() {
    let run = Run::new().await;
    let mut args = run.args(HOME, None);
    args.address = Some(run.f.envelope.destination().to_owned());
    let result = run.call_raw(args).await;
    let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
    assert_eq!(code, "x402.invalid_payment_required");
    assert!(
        message.contains("requested address does not match the enrolled signer"),
        "{message}"
    );
    assert!(!approval_file_exists(&run.f));
    assert!(run.control.methods().is_empty());
    assert!(run.oracle_control.methods().is_empty());
    assert_eq!(run.double.requests().await, 0);
    assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
    assert!(authorizations(&run.f).is_empty());
}

/// One approval argument without the other refuses before any request.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn a_partial_approval_pair_refuses_without_a_request() {
    let run = Run::new().await;
    for (nonce, attestation) in [(Some("partial"), None), (None, Some("partial"))] {
        let mut args = run.args(HOME, None);
        args.approval_nonce = nonce.map(str::to_owned);
        args.approval_attestation = attestation.map(str::to_owned);
        let result = run.call_raw(args).await;
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "policy.approval_required"
        );
    }
    assert!(!approval_file_exists(&run.f));
    assert!(run.control.methods().is_empty());
    assert_eq!(run.double.requests().await, 0);
}

/// Call 2 below the threshold signs the challenge under the Message record,
/// builds the payment as its Soroban child, and releases the payload after
/// the submission record is used and the approval is tombstoned. The oracle
/// answers its identity and its latest ledger, which bounds the ledger the
/// signature expiration derives from, and simulates nothing.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn call_two_accepts_below_the_threshold() {
    let run = Run::new().await;
    let approval = run.prepare().await;
    let result = run.pay(HOME, &approval).await;
    assert_eq!(
        result["data"]["cross_check"]["status"], "not_required",
        "{result}"
    );
    assert_eq!(
        run.oracle_control.methods(),
        ["getNetwork", "getLatestLedger"],
        "the oracle's identity request and its latest ledger below the threshold"
    );
    assert_accepted(&run, &approval, &result).await;
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn authenticated_x402_message_mint_consumes_for_its_operation() {
    use stellar_agent_network::policy_state::{ApprovalState, ApprovalStatus};
    let run = Run::new().await;
    let approval = run.prepare().await;
    let status = ApprovalStatus::new(&run.f.server.window_store, run.f.server.security_profile());
    let before = status.find_by_nonce(&approval.0).unwrap().unwrap().record;
    // Stop after message use, before an intent can consume the same approval.
    run.oracle_control
        .latest_ledger_behind
        .store(3, Ordering::SeqCst);
    let result = run.pay(HOME, &approval).await;
    assert_eq!(
        result["error"]["code"], "simulation.divergence",
        "the message mint passes the retained record check"
    );
    let after = status.find_by_nonce(&approval.0).unwrap().unwrap().record;
    assert_eq!(
        after.state,
        ApprovalState::Consumed,
        "the message mint consumes its call-one approval"
    );
    assert_eq!(after.operation_id, before.operation_id);
    let message = records(&run.f, "message");
    assert_eq!(message.len(), 1);
    assert!(
        message[0]["operation"].is_null(),
        "a message stores no operation link"
    );
    let state = ledger(&run.f).unwrap();
    assert_eq!(
        state["operations"]["records"][0]["state"],
        "awaiting_approval"
    );
    assert!(
        state["operations"]["records"][0]["attempts"].is_null(),
        "empty attempts are omitted from the operation"
    );
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn authenticated_x402_message_mint_refuses_another_operation_identity() {
    let run = Run::new().await;
    let approval = run.prepare().await;
    let mut args = run.args(HOME, Some((&approval.0, &approval.1)));
    args.business_id = Some(super::common::tests::fresh_business_id());
    let (capture, _guard) =
        stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
    let result = run.call(args).await;
    // The approval's durable record names the prepared operation, so the
    // approval gate refuses the call of another operation as spent before
    // the message resolver runs.
    assert_eq!(
        result["error"],
        wire(&super::common::approval_consumed_error())["error"],
        "another operation refuses at the approval gate"
    );
    assert!(refusals(&capture).is_empty(), "the resolver never runs");
    assert!(authorizations(&run.f).is_empty());
    assert!(signings().is_empty());
}

/// Call 2 below the threshold refuses when the oracle's latest ledger trails
/// the primary's simulation by three ledgers: the primary's ledger is not
/// shown current. No payment authorization is signed or minted, and the reply
/// names no transmitted authorization.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn call_two_refuses_a_lagging_oracle_below_the_threshold() {
    let run = Run::new().await;
    let approval = run.prepare().await;
    run.oracle_control
        .latest_ledger_behind
        .store(3, Ordering::SeqCst);
    let result = run.pay(HOME, &approval).await;
    assert_eq!(result["error"]["code"], "simulation.divergence", "{result}");
    let message = result["error"]["message"].as_str().unwrap();
    assert!(!message.contains("valid through ledger"), "{result}");
    assert!(
        result
            .get("data")
            .is_none_or(|data| data.get("paymentSignature").is_none())
    );
    assert_eq!(
        run.oracle_control.methods(),
        ["getNetwork", "getLatestLedger"]
    );
    assert_eq!(run.simulations(), 1, "no signed simulation");
    assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
    assert!(records(&run.f, "soroban").is_empty());
    assert!(
        audit_rows(&run.f)
            .iter()
            .all(|row| row["kind"] != "x402_payment_authorized")
    );
}

/// Call 2 below the threshold, with the oracle two ledgers behind the
/// primary, signs the entry under the expiration ledger of the primary's
/// simulation ledger: ledger 100 plus the 12 ledgers of the 60-second
/// timeout. The `x402_payment_authorized` row records the same ledger.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn call_two_derives_the_expiration_from_the_primary_ledger() {
    let run = Run::new().await;
    let approval = run.prepare().await;
    run.oracle_control
        .latest_ledger_behind
        .store(2, Ordering::SeqCst);
    let result = run.pay(HOME, &approval).await;
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(
        run.oracle_control.methods(),
        ["getNetwork", "getLatestLedger"]
    );
    assert_eq!(run.control.signed_expiration_ledgers(), [112]);
    let rows = x402_authorized_rows(&run.f);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["signature_expiration_ledger"], 112, "{rows:?}");
}

/// A re-simulation failure after the transmit gate passed withholds the
/// payment, and the reply and the `x402_payment_authorized` row name the
/// signature expiration ledger of the entry the primary received.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn a_resimulation_failure_names_the_transmitted_authorization() {
    let run = Run::new().await;
    let approval = run.prepare().await;
    run.control.resimulation_error.store(true, Ordering::SeqCst);
    let result = run.pay(HOME, &approval).await;
    assert_eq!(result["ok"], false, "{result}");
    assert_eq!(
        result["error"]["code"], "x402.payment_build_failed",
        "{result}"
    );
    let message = result["error"]["message"].as_str().unwrap();
    assert!(
        message.starts_with("RPC simulate failed: re-simulate returned error"),
        "{result}"
    );
    assert_names_the_transmitted_ledger(&run.f, &run.control, message);
    assert!(
        result
            .get("data")
            .is_none_or(|data| data.get("paymentSignature").is_none())
    );
    assert_eq!(run.simulations(), 2);
}

/// A pending approval that cannot be consumed after the release withholds
/// the payment at terminal approval, and the reply and the
/// `x402_payment_authorized` row name the signature expiration ledger of the
/// entry the primary received.
///
/// Unix only: the consume failure comes from [`ReadOnlyDir`], a Unix
/// directory mode.
#[cfg(unix)]
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn a_terminal_approval_failure_names_the_transmitted_authorization() {
    let run = Run::new().await;
    let approval = run.prepare().await;
    let guard = HookGuard::default();
    let hold = Arc::clone(&guard);
    let approvals = run.f.server.resolve_approval_dir().unwrap();
    run.control.on_request(move |method| {
        if method == "simulateTransaction" {
            let mut held = hold.lock().unwrap();
            if held.is_none() {
                *held = Some(ReadOnlyDir::new(&approvals));
            }
        }
    });
    let result = run.pay(HOME, &approval).await;
    drop(guard.lock().unwrap().take());
    assert_eq!(result["ok"], false, "{result}");
    let message = result["error"]["message"].as_str().unwrap();
    assert!(
        message.starts_with("payment withheld at terminal approval"),
        "{result}"
    );
    assert_names_the_transmitted_ledger(&run.f, &run.control, message);
    assert!(
        result
            .get("data")
            .is_none_or(|data| data.get("paymentSignature").is_none())
    );
}

/// Call 2 above the threshold obtains the oracle witness through the routed
/// oracle host and accepts as below it.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn call_two_accepts_a_witness_required_payment() {
    let run = Run::with(|raw| witness_required_policy(&raw)).await;
    let approval = run.prepare().await;
    let result = run.pay(HOME, &approval).await;
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(
        run.oracle_control.methods(),
        ["getNetwork", "simulateTransaction"],
        "the oracle's identity request and its simulation of the payment"
    );
    assert_eq!(
        result["data"]["cross_check"]["status"], "passed",
        "{result}"
    );
    assert_accepted(&run, &approval, &result).await;
}

/// A rotated installation between the calls refuses call 2 with the restart
/// message before any SEP-10 request.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn call_two_refuses_after_the_enablement_rotates() {
    use stellar_agent_core::profile::schema::mainnet_enablement_entry_ref;
    let run = Run::new().await;
    let approval = run.prepare().await;
    put(
        &mainnet_enablement_entry_ref(&run.f.server.profile.policy_window_state_key_id),
        "rotated-installation",
    );
    let result = run.pay(HOME, &approval).await;
    assert_eq!(
        result["error"]["code"], "network.mainnet_write_forbidden",
        "{result}"
    );
    assert!(
        result["error"]["message"]
            .as_str()
            .unwrap()
            .contains("enablement or policy changed, restart the server"),
        "{result}"
    );
    assert_eq!(run.double.requests().await, 0);
    assert!(authorizations(&run.f).is_empty());
}

/// Call 2 for another home domain fails the approval subject before any
/// SEP-10 request.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn call_two_refuses_another_home_domain() {
    let run = Run::new().await;
    let approval = run.prepare().await;
    let result = run.pay("other.example.com", &approval).await;
    assert_eq!(
        result["error"]["code"], "policy.approval_required",
        "{result}"
    );
    assert_eq!(run.double.requests().await, 0);
    assert!(authorizations(&run.f).is_empty());
}

/// A challenge for another client account refuses before the mint, so the
/// approval stays unspent and a following call 2 accepts.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn a_challenge_for_another_account_spends_no_approval() {
    let run = Run::new().await;
    let approval = run.prepare().await;
    *run.double.control.other_account.lock().unwrap() = Some([0x77; 32]);
    let result = run.pay(HOME, &approval).await;
    assert_eq!(
        result["error"]["code"], "network.mainnet_authorization_refused",
        "{result}"
    );
    assert_eq!(result["error"]["message"], SEP10_REFUSAL, "{result}");
    assert_eq!(run.double.posts().await, 0);
    assert!(authorizations(&run.f).is_empty());
    assert!(signings().is_empty());
    *run.double.control.other_account.lock().unwrap() = None;
    let accepted = run.pay(HOME, &approval).await;
    assert_eq!(accepted["ok"], true, "{accepted}");
    assert_eq!(used_message_record(&run.f)["state"], "used");
}

/// A SEP-10 failure after the Message consume keeps the record used, mints
/// no intent and releases nothing.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn post_consume_sep10_failures_keep_the_message_record_used() {
    for other_sub in [false, true] {
        let run = Run::new().await;
        let approval = run.prepare().await;
        if other_sub {
            run.double.control.other_sub.store(true, Ordering::SeqCst);
        } else {
            run.double.control.post_fails.store(true, Ordering::SeqCst);
        }
        let result = run.pay(HOME, &approval).await;
        assert_eq!(
            result["error"]["code"], "identity.sep10_auth_failed",
            "{other_sub}: {result}"
        );
        assert!(result["data"].get("paymentSignature").is_none());
        let message = used_message_record(&run.f);
        assert!(records(&run.f, "soroban").is_empty(), "{other_sub}");
        assert_eq!(signings(), [message["id"].clone()], "{other_sub}");
        assert_eq!(run.double.posts().await, 1, "{other_sub}");
    }
}

/// A replay of call 2 after a post-consume failure refuses at the Message
/// mint, because the approval nonce already minted a record.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn a_replay_after_a_post_consume_failure_refuses_the_reused_nonce() {
    let run = Run::new().await;
    let approval = run.prepare().await;
    run.double.control.post_fails.store(true, Ordering::SeqCst);
    let failed = run.pay(HOME, &approval).await;
    assert_eq!(
        failed["error"]["code"], "identity.sep10_auth_failed",
        "{failed}"
    );
    let _ = signings();
    run.double.control.post_fails.store(false, Ordering::SeqCst);
    let (capture, _guard) =
        stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
    let replay = run.pay(HOME, &approval).await;
    assert_eq!(
        replay["error"]["code"], "network.mainnet_authorization_refused",
        "{replay}"
    );
    assert_eq!(replay["error"]["message"], SEP10_REFUSAL, "{replay}");
    // The refusal is logged once, where it was refused, and nothing else
    // warns.
    let warnings = capture.seen();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(
        refusals(&capture),
        [(
            "resolve_message_sign".to_owned(),
            "approval_nonce_reused".to_owned()
        )]
    );
    assert_eq!(authorizations(&run.f).len(), 1);
    used_message_record(&run.f);
    assert!(signings().is_empty());
    assert_eq!(run.double.posts().await, 1, "only the failed call posted");
}

/// A fixed identity session refuses on a server with a mainnet context
/// before anything is decoded or requested.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn the_session_seam_refuses_on_a_server_with_a_context() {
    let mut run = Run::new().await;
    run.f.server.set_x402_identity_session_for_test(
        "header.payload.sig".to_owned(),
        strkey([0x22; 32]),
        Vec::new(),
    );
    let result = run.call_raw(run.args(HOME, None)).await;
    assert_eq!(
        crate::tools::common::assert_business_envelope(&result).0,
        "network.mainnet_write_forbidden"
    );
    assert!(run.control.methods().is_empty());
    assert_eq!(run.double.requests().await, 0);
    assert!(!approval_file_exists(&run.f));
}

/// An anchor that fails from the transmit row on refuses with the audit code
/// at the transmit gate. The intent remains claimed with its holds, the
/// Message record stays used, and no payment payload is released.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn an_unavailable_anchor_at_the_transmit_gate_withholds_the_payment() {
    use stellar_agent_test_support::keyring_mock;
    let run = Run::new().await;
    let approval = run.prepare().await;
    let profile = run.f.server.security_profile();
    let anchor = stellar_agent_network::keyring::KeyringTipAnchorStore::new(
        &profile.audit_log_hash_chain_key_id,
        &profile.audit_log_path,
    )
    .anchor_entry_ref()
    .clone();
    observe(&run.f.on_seed_read, move || {
        keyring_mock::inject_error(
            &anchor.service,
            &anchor.account,
            keyring_core::Error::NoStorageAccess(std::io::Error::other("locked").into()),
        )
        .unwrap();
    });
    let (capture, _subscriber) =
        stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
    let result = run.pay(HOME, &approval).await;
    *run.f.on_seed_read.lock().unwrap() = None;
    assert_eq!(
        result["error"]["code"], "audit.chain_key_unavailable",
        "{result}"
    );
    assert!(result["data"].get("paymentSignature").is_none());
    used_message_record(&run.f);
    let intents = records(&run.f, "soroban");
    assert_eq!(intents.len(), 1, "{intents:?}");
    assert_eq!(intents[0]["state"], "claimed");
    assert!(intents[0]["claimed_ms"].is_u64());
    assert!(intents[0]["invalidation"].is_null());
    let state = ledger(&run.f).unwrap();
    assert!(
        state["holds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|hold| hold["authorization_id"] == intents[0]["id"]),
        "{state}"
    );
    capture.assert_cleanup_warning("not_open", "IntentPreTransmitRefused");
    assert!(records(&run.f, "x402_submit").is_empty());
    assert_eq!(run.simulations(), 1, "no signed simulation");
    assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
}

// ─────────────────────────────────────────────────────────────────────────────
// Signing boundary
// ─────────────────────────────────────────────────────────────────────────────

/// A mainnet server, the SEP-10 double, and the fixture payment's intent.
struct Boundary {
    f: Fixture,
    decision: stellar_agent_core::mainnet::decision::MainnetDecision,
    double: Sep10Double,
    requirements: stellar_agent_x402::wire::PaymentRequirements,
    root: stellar_xdr::SorobanAuthorizedInvocation,
    network_id: [u8; 32],
    /// Opt-outs that keep the legacy-attested boundary unenforced for
    /// every kind.
    _unenforced: Vec<stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard>,
}

impl Boundary {
    /// The boundary under an authenticated rule that requires approval for
    /// 600 seconds.
    async fn new() -> Self {
        Self::with(|raw| require_approval_rules(&authenticated_policy(&raw), &[TOOL], 600)).await
    }

    /// The boundary under an allowing authenticated rule.
    async fn allowed() -> Self {
        Self::with(|raw| authenticated_policy(&raw)).await
    }

    /// The `Allow` decision of the authenticated rule for `HOME`, from the
    /// tool's gate.
    async fn allow_decision(&self) -> stellar_agent_core::mainnet::decision::MainnetDecision {
        let outcome = self
            .f
            .server
            .dispatch_preparation(
                TOOL,
                &serde_json::json!({"chain_id":"stellar:mainnet", "home_domain":HOME}),
                "stellar:mainnet",
                ValueClass::single(x402_value_leg(&self.requirements, 10)),
                None,
                stellar_agent_core::mainnet::decision::EvaluationScope::X402Authenticated {
                    home_domain: HOME.to_owned(),
                    tool: TOOL.to_owned(),
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            crate::tools::common::DispatchOutcome::Allow(_)
        ));
        outcome.mainnet_decision().unwrap().clone()
    }

    async fn with(policy: impl FnOnce(String) -> String) -> Self {
        let f = Fixture::new(policy);
        let double = Sep10Double::start().await;
        let requirements = f.requirements();
        let root =
            stellar_agent_x402::exact::payment_root(&requirements, f.envelope.source()).unwrap();
        let network_id = sha2::Sha256::digest(MAINNET_PASSPHRASE.as_bytes()).into();
        let _ = take_authorized_signings_for_test();
        let outcome = f
            .server
            .dispatch_preparation(
                TOOL,
                &serde_json::json!({"chain_id":"stellar:mainnet", "home_domain":HOME}),
                "stellar:mainnet",
                ValueClass::single(x402_value_leg(&requirements, 10)),
                None,
                stellar_agent_core::mainnet::decision::EvaluationScope::X402Authenticated {
                    home_domain: HOME.to_owned(),
                    tool: TOOL.to_owned(),
                },
            )
            .await
            .unwrap();
        Self {
            _unenforced: super::common::tests::mainnet::unenforced(&f),
            f,
            decision: outcome.mainnet_decision().unwrap().clone(),
            double,
            requirements,
            root,
            network_id,
        }
    }

    /// A fresh pending approval of the intent for `HOME`, attested by the
    /// operator and verified through the tool's gate.
    async fn approval(&self) -> (PendingApproval, ApprovalWitness) {
        let entry = PendingApproval::new_x402_pending(
            &self.network_id,
            &self.root,
            Some(HOME.to_owned()),
            process_uid_for_attestation().unwrap(),
            600_000,
        )
        .unwrap();
        // The producer opens the operation and the durable record the
        // attestation then consents.
        let link = self.f.x402_record(
            stellar_agent_network::policy_state::OperationTool::X402AuthenticatedPayment,
            stellar_agent_network::policy_state::OperationKind::X402AuthenticatedPayment,
            stellar_agent_x402::exact::intent_digest(&self.requirements, self.f.envelope.source())
                .unwrap(),
            stellar_agent_network::policy_state::X402Intent {
                network: self.requirements.network.clone(),
                asset: self.requirements.asset.clone(),
                payer: self.f.envelope.source().to_owned(),
                pay_to: self.requirements.pay_to.clone(),
                amount: self.requirements.amount.clone(),
            },
            &entry,
        );
        let blob = self.f.attest(&entry);
        let outcome = self
            .f
            .server
            .dispatch_preparation(
                TOOL,
                &serde_json::json!({"chain_id":"stellar:mainnet", "home_domain":HOME}),
                "stellar:mainnet",
                ValueClass::single(x402_value_leg(&self.requirements, 10)),
                None,
                stellar_agent_core::mainnet::decision::EvaluationScope::X402Authenticated {
                    home_domain: HOME.to_owned(),
                    tool: TOOL.to_owned(),
                },
            )
            .await
            .unwrap();
        let digest =
            stellar_agent_x402::exact::intent_digest(&self.requirements, self.f.envelope.source())
                .unwrap();
        let witness = verify_attestation_subject_gate(
            &self.f.server,
            &outcome,
            GatedApprovalKind::X402.expectation(
                stellar_agent_core::approval::subject::approval_subject_x402_authenticated(
                    &digest, HOME,
                ),
            ),
            None,
            Some(&entry.approval_nonce),
            Some(&blob),
            Some(link.operation_id),
            TOOL,
        )
        .await
        .unwrap()
        .unwrap();
        (entry, witness)
    }

    fn client(passphrase: &str) -> Sep10Client {
        Sep10Client::new_for_unit_test(passphrase).unwrap()
    }

    async fn prepare(&self, client: &Sep10Client) -> PreparedEphemeralAuth {
        prepare_ephemeral_auth(
            client,
            &self.double.endpoint(),
            HOME,
            &strkey(server_key().verifying_key().to_bytes()),
            WEB_AUTH_DOMAIN,
        )
        .await
        .unwrap()
    }

    fn intent(&self) -> stellar_agent_network::mainnet::resolve::SorobanIntent<'_> {
        stellar_agent_network::mainnet::resolve::SorobanIntent {
            consumer: MainnetConsumer::X402Authenticated,
            root_invocation: &self.root,
            network_id: self.network_id,
        }
    }

    fn store(&self) -> stellar_agent_network::policy_state::PersistedWindowStore {
        self.f.server.window_store.clone()
    }

    /// Mints and consumes the message authorization of `facts` under
    /// `approval`, through the public resolver and consume.
    fn receipt(&self, facts: &MessageFacts, approval: &ApprovalWitness) -> MessageUseReceipt {
        self.receipt_under(
            facts,
            &stellar_agent_network::mainnet::authority::MainnetAuthority::from_decision(
                &self.decision,
                Some(approval),
            )
            .unwrap(),
        )
    }

    /// Mints and consumes the message authorization of `facts` under
    /// `authority`, through the public resolver and consume.
    fn receipt_under(
        &self,
        facts: &MessageFacts,
        authority: &stellar_agent_network::mainnet::authority::MainnetAuthority<'_>,
    ) -> MessageUseReceipt {
        use stellar_agent_network::mainnet::resolve::{
            MessageSignRequest, consume_message_sign, resolve_message_sign,
        };
        let guard = self
            .f
            .server
            .mainnet_write_admission(MainnetConsumer::X402Authenticated)
            .unwrap();
        let store = self.store();
        let intent = self.intent();
        let audit = stellar_agent_network::mainnet::audit_readiness::audit_readiness(
            guard.context().profile(),
            "operator",
        )
        .unwrap();
        let authorization = resolve_message_sign(MessageSignRequest {
            approval_operation: self.approval_operation(authority),
            context: guard.context(),
            consumer: MainnetConsumer::X402Authenticated,
            intent: &intent,
            message: facts,
            policy: guard.policy,
            enablement: guard.enablement,
            authority,
            audit,
            store: &store,
        })
        .unwrap();
        consume_message_sign(guard.context(), authorization, &store).unwrap()
    }

    /// The operation of `authority`'s durable approval record, read from the
    /// window; `None` for a policy authority.
    fn approval_operation(
        &self,
        authority: &stellar_agent_network::mainnet::authority::MainnetAuthority<'_>,
    ) -> Option<stellar_agent_network::policy_state::OperationId> {
        let stellar_agent_network::mainnet::authority::MainnetAuthority::Approval(approval) =
            authority
        else {
            return None;
        };
        stellar_agent_network::policy_state::ApprovalStatus::new(
            &self.store(),
            self.f.server.security_profile(),
        )
        .find_by_nonce(approval.witness().nonce())
        .unwrap()
        .map(|view| view.record.operation_id)
    }

    /// Prepares on mainnet and returns the prepared value with the receipt of
    /// its facts.
    async fn prepared_with_receipt(&self) -> (PreparedEphemeralAuth, MessageUseReceipt) {
        let prepared = self.prepare(&Self::client(MAINNET_PASSPHRASE)).await;
        let (_, approval) = self.approval().await;
        let receipt = self.receipt(&prepared.message_facts(), &approval);
        (prepared, receipt)
    }

    async fn complete(
        &self,
        prepared: PreparedEphemeralAuth,
        receipt: &MessageUseReceipt,
    ) -> stellar_agent_sep10::Sep10Error {
        complete_ephemeral_auth_authorized(
            &Self::client(MAINNET_PASSPHRASE),
            prepared,
            MainnetConsumer::X402Authenticated,
            receipt,
        )
        .await
        .unwrap_err()
    }

    /// Asserts a completion refused at `precondition` before signing: the
    /// SEP-10 refusal, its one log line, no signing and no POST, and the
    /// Message record used.
    async fn assert_refused_before_signing(
        &self,
        error: &stellar_agent_sep10::Sep10Error,
        capture: &stellar_agent_test_support::WarningCapture,
        precondition: &str,
    ) {
        assert_eq!(
            error.wire_code(),
            "sep10.mainnet_authorization_refused",
            "{error:?}"
        );
        assert_eq!(
            refusals(capture),
            [(
                "complete_ephemeral_auth_authorized".to_owned(),
                precondition.to_owned()
            )]
        );
        assert!(signings().is_empty(), "{precondition}");
        assert_eq!(self.double.posts().await, 0, "{precondition}");
        used_message_record(&self.f);
    }
}

/// The completion refuses a receipt whose record expired before it signs,
/// under an approval and under policy authority.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn the_sibling_refuses_an_expired_authorization() {
    for policy in [false, true] {
        let (b, prepared, receipt) = if policy {
            let b = Boundary::allowed().await;
            let prepared = b.prepare(&Boundary::client(MAINNET_PASSPHRASE)).await;
            let decision = b.allow_decision().await;
            let authority =
                stellar_agent_network::mainnet::authority::MainnetAuthority::from_decision(
                    &decision, None,
                )
                .unwrap();
            let receipt = b.receipt_under(&prepared.message_facts(), &authority);
            assert!(
                used_message_record(&b.f)["policy_authority"].is_object(),
                "the record binds the policy authority"
            );
            (b, prepared, receipt)
        } else {
            let b = Boundary::new().await;
            let (prepared, receipt) = b.prepared_with_receipt().await;
            (b, prepared, receipt)
        };
        let expires = used_message_record(&b.f)["expires_ms"].as_u64().unwrap();
        let _clock = stellar_agent_network::clock::set_now_ms_for_test(expires + 1);
        let (capture, _guard) =
            stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
        let error = b.complete(prepared, &receipt).await;
        b.assert_refused_before_signing(&error, &capture, "expired")
            .await;
    }
}

/// The completion refuses a challenge that was validated under testnet, even
/// when the receipt binds the challenge's mainnet payload hash.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn the_sibling_refuses_a_challenge_validated_under_testnet() {
    let b = Boundary::new().await;
    b.double.control.testnet.store(true, Ordering::SeqCst);
    let prepared = b.prepare(&Boundary::client(TESTNET_PASSPHRASE)).await;
    let served = b.double.control.last_served();
    let facts = MessageFacts {
        domain: prepared.message_domain(),
        content_digest: envelope_payload_hash(&served.envelope, MAINNET_PASSPHRASE),
        ephemeral_public_key: prepared.ephemeral_public_key(),
    };
    let (_, approval) = b.approval().await;
    let receipt = b.receipt(&facts, &approval);
    let (capture, _guard) =
        stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
    let error = b.complete(prepared, &receipt).await;
    b.assert_refused_before_signing(&error, &capture, "chain_not_mainnet")
        .await;
}

/// The completion refuses the receipt of another preparation.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn the_sibling_refuses_the_receipt_of_another_preparation() {
    let b = Boundary::new().await;
    let client = Boundary::client(MAINNET_PASSPHRASE);
    let first = b.prepare(&client).await;
    let second = b.prepare(&client).await;
    let (first_entry, _) = b.approval().await;
    let (second_entry, second_approval) = b.approval().await;
    let receipt = b.receipt(&second.message_facts(), &second_approval);
    let (capture, _guard) =
        stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
    let error = b.complete(first, &receipt).await;
    b.assert_refused_before_signing(&error, &capture, "message_use_mismatch")
        .await;
    let all = authorizations(&b.f);
    assert_eq!(all.len(), 1, "{all:?}");
    assert_eq!(all[0]["approval_nonce"], second_entry.approval_nonce);
    assert_ne!(first_entry.approval_nonce, second_entry.approval_nonce);
}

/// The completion refuses a receipt whose content digest is not the prepared
/// challenge's, while its key and domains are the prepared ones.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn the_sibling_refuses_a_receipt_with_another_digest() {
    let b = Boundary::new().await;
    let prepared = b.prepare(&Boundary::client(MAINNET_PASSPHRASE)).await;
    let prepared_facts = prepared.message_facts();
    let mut content_digest = prepared_facts.content_digest;
    content_digest[0] ^= 0xff;
    let facts = MessageFacts {
        content_digest,
        ..prepared_facts
    };
    let (entry, approval) = b.approval().await;
    let receipt = b.receipt(&facts, &approval);
    assert_eq!(
        receipt.ephemeral_public_key(),
        prepared.ephemeral_public_key()
    );
    assert_eq!(receipt.home_domain(), HOME);
    assert_ne!(
        receipt.content_digest(),
        prepared.message_facts().content_digest
    );
    let (capture, _guard) =
        stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
    let error = b.complete(prepared, &receipt).await;
    b.assert_refused_before_signing(&error, &capture, "message_use_mismatch")
        .await;
    let all = authorizations(&b.f);
    assert_eq!(all.len(), 1, "{all:?}");
    assert_eq!(all[0]["approval_nonce"], entry.approval_nonce);
}

/// The completion refuses when the mainnet clock fails.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn the_sibling_refuses_a_failing_clock() {
    let b = Boundary::new().await;
    let (prepared, receipt) = b.prepared_with_receipt().await;
    let _clock = stellar_agent_network::clock::set_clock_error_for_test();
    let (capture, _guard) =
        stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
    let error = b.complete(prepared, &receipt).await;
    b.assert_refused_before_signing(&error, &capture, "clock_unavailable")
        .await;
}

/// A signature that fails its verification refuses after signing and before
/// the POST.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn the_sibling_refuses_a_corrupted_signature() {
    let b = Boundary::new().await;
    let (prepared, receipt) = b.prepared_with_receipt().await;
    corrupt_next_signature_for_test();
    let (capture, _guard) =
        stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
    let error = b.complete(prepared, &receipt).await;
    assert_eq!(error.wire_code(), "sep10.mainnet_authorization_refused");
    assert_eq!(
        refusals(&capture),
        [(
            "complete_ephemeral_auth_authorized".to_owned(),
            "signature_invalid".to_owned()
        )]
    );
    assert_eq!(signings(), [serde_json::to_value(receipt.id()).unwrap()]);
    assert_eq!(b.double.posts().await, 0);
    used_message_record(&b.f);
}

/// A challenge that already holds twenty signatures cannot take the client
/// signature: the completion fails after signing and before the POST.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn the_sibling_fails_to_attach_to_a_full_envelope() {
    let b = Boundary::new().await;
    b.double
        .control
        .extra_signatures
        .store(19, Ordering::SeqCst);
    let (prepared, receipt) = b.prepared_with_receipt().await;
    let error = b.complete(prepared, &receipt).await;
    assert!(
        matches!(
            &error,
            stellar_agent_sep10::Sep10Error::XdrDecodeError { detail }
                if detail.contains("VecM<20>")
        ),
        "{error:?}"
    );
    assert_eq!(signings(), [serde_json::to_value(receipt.id()).unwrap()]);
    assert_eq!(b.double.posts().await, 0);
    used_message_record(&b.f);
}

/// The identity gate refuses an approval created after the mainnet clock
/// before anything is minted or signed.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn the_identity_gate_refuses_a_future_created_approval() {
    let b = Boundary::new().await;
    let (entry, approval) = b.approval().await;
    let _clock = stellar_agent_network::clock::set_now_ms_for_test(
        entry.created_at_unix_ms - 8 * 24 * 60 * 60 * 1000,
    );
    let guard =
        b.f.server
            .mainnet_write_admission(MainnetConsumer::X402Authenticated)
            .unwrap();
    let store = b.store();
    let intent = b.intent();
    let audit = stellar_agent_network::mainnet::audit_readiness::audit_readiness(
        guard.context().profile(),
        "operator",
    )
    .unwrap();
    let error = stellar_agent_x402_identity::resolve_and_verify_counterparty_authorized_at(
        HOME,
        &b.double.server.uri(),
        &Sep10Double::http(),
        Some(&b.double.endpoint()),
        stellar_agent_x402_identity::MainnetIdentityInputs {
            approval_operation: None,
            context: guard.context(),
            intent: &intent,
            policy: guard.policy,
            enablement: guard.enablement,
            authority: &stellar_agent_network::mainnet::authority::MainnetAuthority::from_decision(
                &b.decision,
                Some(&approval),
            )
            .unwrap(),
            audit,
            store: &store,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(error.wire_code(), "identity.mainnet_authorization_refused");
    assert_eq!(error.to_string(), IDENTITY_GATE_REFUSAL);
    assert!(authorizations(&b.f).is_empty());
    assert!(signings().is_empty());
    assert_eq!(b.double.posts().await, 0);
}

/// The identity gate refuses policy authority whose governing end has passed
/// before anything is minted or signed.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn the_identity_gate_refuses_an_ended_policy_authority() {
    let b = Boundary::allowed().await;
    let decision = b.allow_decision().await;
    let authority =
        stellar_agent_network::mainnet::authority::MainnetAuthority::from_decision(&decision, None)
            .unwrap();
    let stellar_agent_network::mainnet::authority::MainnetAuthority::Policy(policy) = &authority
    else {
        panic!("an allowed decision without a witness is policy authority")
    };
    let _clock = stellar_agent_network::clock::set_now_ms_for_test(policy.governing_until_ms());
    let guard =
        b.f.server
            .mainnet_write_admission(MainnetConsumer::X402Authenticated)
            .unwrap();
    let store = b.store();
    let intent = b.intent();
    let audit = stellar_agent_network::mainnet::audit_readiness::audit_readiness(
        guard.context().profile(),
        "operator",
    )
    .unwrap();
    let error = stellar_agent_x402_identity::resolve_and_verify_counterparty_authorized_at(
        HOME,
        &b.double.server.uri(),
        &Sep10Double::http(),
        Some(&b.double.endpoint()),
        stellar_agent_x402_identity::MainnetIdentityInputs {
            approval_operation: None,
            context: guard.context(),
            intent: &intent,
            policy: guard.policy,
            enablement: guard.enablement,
            authority: &authority,
            audit,
            store: &store,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(error.wire_code(), "identity.mainnet_authorization_refused");
    assert_eq!(error.to_string(), IDENTITY_GATE_REFUSAL);
    assert!(authorizations(&b.f).is_empty());
    assert!(signings().is_empty());
    assert_eq!(b.double.posts().await, 0);
}

/// The identity inputs print the profile only: nothing of the approval, the
/// policy, the enablement, the audit or the store.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn the_identity_inputs_print_the_profile_only() {
    let b = Boundary::new().await;
    let (entry, approval) = b.approval().await;
    let guard =
        b.f.server
            .mainnet_write_admission(MainnetConsumer::X402Authenticated)
            .unwrap();
    let store = b.store();
    let intent = b.intent();
    let audit = stellar_agent_network::mainnet::audit_readiness::audit_readiness(
        guard.context().profile(),
        "operator",
    )
    .unwrap();
    let inputs = stellar_agent_x402_identity::MainnetIdentityInputs {
        approval_operation: None,
        context: guard.context(),
        intent: &intent,
        policy: guard.policy,
        enablement: guard.enablement,
        authority: &stellar_agent_network::mainnet::authority::MainnetAuthority::from_decision(
            &b.decision,
            Some(&approval),
        )
        .unwrap(),
        audit,
        store: &store,
    };
    let printed = format!("{inputs:?}");
    assert_eq!(
        printed,
        format!(
            "MainnetIdentityInputs {{ profile: {:?}, .. }}",
            guard.context().profile_name()
        )
    );
    assert!(!printed.contains(&entry.approval_nonce), "{printed}");

    // Policy authority prints nothing of its provenance either.
    let verified = b.f.server.verified_policy.as_deref().unwrap();
    let decision = stellar_agent_core::mainnet::decision::MainnetDecision::for_test(
        stellar_agent_core::policy::Decision::Allow,
        None,
        verified.digest(),
        verified.sequence(),
        0,
        "operator",
        "stellar:mainnet",
        stellar_agent_core::timefmt::now_unix_ms().unwrap(),
        600_000,
        stellar_agent_core::mainnet::decision::AuthorityScope::X402Authenticated {
            home_domain: HOME.to_owned(),
            tool: TOOL.to_owned(),
        },
    );
    let authority =
        stellar_agent_network::mainnet::authority::MainnetAuthority::from_decision(&decision, None)
            .unwrap();
    let audit = stellar_agent_network::mainnet::audit_readiness::audit_readiness(
        guard.context().profile(),
        "operator",
    )
    .unwrap();
    let inputs = stellar_agent_x402_identity::MainnetIdentityInputs {
        approval_operation: None,
        context: guard.context(),
        intent: &intent,
        policy: guard.policy,
        enablement: guard.enablement,
        authority: &authority,
        audit,
        store: &store,
    };
    let printed = format!("{inputs:?}");
    assert_eq!(
        printed,
        format!(
            "MainnetIdentityInputs {{ profile: {:?}, .. }}",
            guard.context().profile_name()
        )
    );
    assert!(
        !printed.contains(&stellar_agent_core::hex::encode(&decision.policy_digest())),
        "{printed}"
    );
}

/// The verified mainnet session prints the redacted session and the
/// receipt's redacted form: no JWT, no challenge envelope and no bound
/// digest.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn the_mainnet_session_prints_no_jwt_and_no_envelope() {
    let b = Boundary::new().await;
    let (entry, approval) = b.approval().await;
    let guard =
        b.f.server
            .mainnet_write_admission(MainnetConsumer::X402Authenticated)
            .unwrap();
    let store = b.store();
    let intent = b.intent();
    let audit = stellar_agent_network::mainnet::audit_readiness::audit_readiness(
        guard.context().profile(),
        "operator",
    )
    .unwrap();
    let authority = stellar_agent_network::mainnet::authority::MainnetAuthority::from_decision(
        &b.decision,
        Some(&approval),
    )
    .unwrap();
    let session = stellar_agent_x402_identity::resolve_and_verify_counterparty_authorized_at(
        HOME,
        &b.double.server.uri(),
        &Sep10Double::http(),
        Some(&b.double.endpoint()),
        stellar_agent_x402_identity::MainnetIdentityInputs {
            approval_operation: b.approval_operation(&authority),
            context: guard.context(),
            intent: &intent,
            policy: guard.policy,
            enablement: guard.enablement,
            authority: &authority,
            audit,
            store: &store,
        },
    )
    .await
    .unwrap();
    let printed = format!("{session:?}");
    let (verified, receipt) = session.into_parts();
    assert_eq!(verified.home_domain, HOME);
    assert_eq!(
        printed,
        format!("MainnetCounterpartySession {{ session: {verified:?}, receipt: {receipt:?} }}")
    );
    let jwt = b
        .double
        .control
        .tokens
        .lock()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    assert_eq!(verified.jwt, jwt);
    let envelope = b.double.control.last_served().envelope;
    let digest = stellar_agent_core::hex::encode(&receipt.content_digest());
    for hidden in [jwt, envelope, digest, entry.approval_nonce] {
        assert!(!printed.contains(&hidden), "{printed} holds {hidden}");
    }
}

/// The session verified under policy authority prints the redacted session
/// and receipt too, and its message record binds the home-domain scope.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn the_policy_session_prints_no_jwt_and_no_envelope() {
    let b = Boundary::allowed().await;
    let decision = b.allow_decision().await;
    let authority =
        stellar_agent_network::mainnet::authority::MainnetAuthority::from_decision(&decision, None)
            .unwrap();
    let guard =
        b.f.server
            .mainnet_write_admission(MainnetConsumer::X402Authenticated)
            .unwrap();
    let store = b.store();
    let intent = b.intent();
    let audit = stellar_agent_network::mainnet::audit_readiness::audit_readiness(
        guard.context().profile(),
        "operator",
    )
    .unwrap();
    let session = stellar_agent_x402_identity::resolve_and_verify_counterparty_authorized_at(
        HOME,
        &b.double.server.uri(),
        &Sep10Double::http(),
        Some(&b.double.endpoint()),
        stellar_agent_x402_identity::MainnetIdentityInputs {
            approval_operation: None,
            context: guard.context(),
            intent: &intent,
            policy: guard.policy,
            enablement: guard.enablement,
            authority: &authority,
            audit,
            store: &store,
        },
    )
    .await
    .unwrap();
    let printed = format!("{session:?}");
    let (verified, receipt) = session.into_parts();
    assert_eq!(verified.home_domain, HOME);
    assert_eq!(
        printed,
        format!("MainnetCounterpartySession {{ session: {verified:?}, receipt: {receipt:?} }}")
    );
    let envelope = b.double.control.last_served().envelope;
    for hidden in [verified.jwt.clone(), envelope] {
        assert!(!printed.contains(&hidden), "{printed} holds {hidden}");
    }
    assert_eq!(
        used_message_record(&b.f)["policy_authority"]["scope"],
        serde_json::json!({"kind":"x402_authenticated", "home_domain": HOME, "tool": TOOL})
    );
}

/// On a mainnet profile in a build with mainnet writes, a server that lacks
/// one input of its mainnet admission refuses the authenticated tool at
/// entry with `network.mainnet_write_forbidden`. It sends no RPC or SEP-10
/// request, reads no key, writes no approval and no authorization, and
/// returns no payment signature. The same run with every input writes its
/// pending approval.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn a_mainnet_server_without_admission_refuses_at_entry() {
    let control = Run::new().await;
    let admitted = control.call(control.args(HOME, None)).await;
    assert_eq!(
        admitted["ok"], true,
        "the admitted control proposes: {admitted}"
    );
    drop(control);
    for missing in ["engine", "policy", "enablement", "context", "profiles"] {
        let mut run = Run::new().await;
        match missing {
            "engine" => {
                let mut profile = (*run.f.server.profile).clone();
                profile.policy.engine = stellar_agent_core::profile::schema::PolicyEngineKind::Noop;
                run.f.server.profile = Arc::new(profile);
            }
            "policy" => run.f.server.verified_policy = None,
            "enablement" => run.f.server.enablement = None,
            "context" => run.f.server.write_context = None,
            _ => run.f.server.profiles_dir = None,
        }
        let result = run.call_raw(run.args(HOME, None)).await;
        let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "network.mainnet_write_forbidden", "{missing}: {text}");
        assert!(
            message.contains("network.mainnet_write_forbidden"),
            "{missing}"
        );
        assert!(!text.contains("\"paymentSignature\""), "{missing}: {text}");
        assert!(run.control.methods().is_empty(), "{missing}");
        assert!(run.oracle_control.methods().is_empty(), "{missing}");
        assert_eq!(run.double.requests().await, 0, "{missing}");
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0, "{missing}");
        assert!(!approval_file_exists(&run.f), "{missing}");
        assert!(authorizations(&run.f).is_empty(), "{missing}");
    }
}

fn with_x402_minimum_reserve(raw: &str) -> String {
    let mut doc = authenticated_policy(raw)
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
    for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
        if rule["match"]["tool"]
            .as_str()
            .is_some_and(|tool| tool.starts_with("stellar_x402_"))
        {
            let mut criterion = toml_edit::InlineTable::new();
            criterion.insert("kind", toml_edit::Value::from("minimum_reserve"));
            criterion.insert("margin_stroops", toml_edit::Value::from(0_i64));
            rule["criteria"].as_array_mut().unwrap().push(criterion);
        }
    }
    doc.to_string()
}

fn assert_no_live_effects(f: &Fixture, before_audit_len: usize) {
    assert!(
        authorizations(f).is_empty(),
        "no live authorization reservation may be created: {:?}",
        authorizations(f)
    );
    if let Some(state) = ledger(f) {
        assert_eq!(
            state["entries"].as_array().map(Vec::len).unwrap_or(0),
            0,
            "no window-spend entry may be created: {state}"
        );
        if let Some(records) = state["operations"]["records"].as_array() {
            for record in records {
                assert_eq!(
                    record["state"], "prepared",
                    "only a legitimate prepared operation record may exist: {record}"
                );
                let attempts = record
                    .get("attempts")
                    .and_then(|value| value.as_array())
                    .map(Vec::len)
                    .unwrap_or(0);
                assert_eq!(attempts, 0, "no attempt may be started: {record}");
            }
        }
    }
    let rows = audit_rows(f);
    assert!(rows.len() >= before_audit_len);
    for row in &rows[before_audit_len..] {
        let kind = row["kind"].as_str().unwrap_or("");
        let step = row.get("step").and_then(serde_json::Value::as_str);
        let allowed = kind == "audit_entry_tags_started"
            || (kind == "operation_transition" && step == Some("prepared"));
        assert!(
            allowed,
            "unexpected post-preparation audit row on refusal: {row}"
        );
    }
}

/// On both x402 tools and both no-floor policy branches (no preliminary payer
/// read and reserve-only), a healthy primary whose latest ledger close time is
/// stale refuses with `network.endpoint_not_ready` before payer reads, SEP-10,
/// resolver, payment signing, transmission or payload/JWT release. A ready
/// control proves fixture authority and oracle acceptance.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn x402_mainnet_healthy_stale_primary_counterexample() {
    for authenticated in [false, true] {
        for reserve_only in [false, true] {
            for stale in [true, false] {
                let run = Run::build(move |raw| {
                    if reserve_only {
                        with_x402_minimum_reserve(&raw)
                    } else {
                        authenticated_policy(&raw)
                    }
                })
                .await;
                if stale {
                    run.control
                        .stale_close_age_secs
                        .store(120, Ordering::SeqCst);
                }
                let before_audit = audit_rows(&run.f);
                let result = call_muxed(&run, authenticated, run.args(HOME, None)).await;
                if !stale {
                    assert_eq!(
                        result["ok"], true,
                        "auth={authenticated} reserve={reserve_only} ready control: {result}"
                    );
                    assert!(result["data"]["paymentSignature"].is_string());
                    continue;
                }
                assert_eq!(
                    result["ok"], false,
                    "auth={authenticated} reserve={reserve_only} stale: {result}"
                );
                assert_eq!(
                    result["error"]["code"], "network.endpoint_not_ready",
                    "auth={authenticated} reserve={reserve_only} stale: {result}"
                );
                let methods = run.control.methods();
                assert!(
                    methods.iter().any(|m| m == "getHealth")
                        && methods.iter().any(|m| m == "getLedgers"),
                    "auth={authenticated} reserve={reserve_only}: expected readiness check: {methods:?}"
                );
                assert_eq!(
                    run.control.count("getLedgerEntries"),
                    0,
                    "auth={authenticated} reserve={reserve_only}: no payer read after stale refusal: {methods:?}"
                );
                assert_eq!(
                    run.control.count("simulateTransaction"),
                    0,
                    "auth={authenticated} reserve={reserve_only}: no simulation: {methods:?}"
                );
                assert_eq!(
                    run.double.requests().await,
                    0,
                    "auth={authenticated} reserve={reserve_only}: no SEP-10 request"
                );
                assert_eq!(
                    run.f.seed_reads.load(Ordering::SeqCst),
                    0,
                    "auth={authenticated} reserve={reserve_only}: zero signer calls"
                );
                assert!(
                    signings().is_empty(),
                    "auth={authenticated} reserve={reserve_only}: zero SEP-10 signings"
                );
                assert!(result["data"].get("paymentSignature").is_none());
                assert!(result["data"].get("authToken").is_none());
                assert_no_live_effects(&run.f, before_audit.len());
            }
        }
    }
}

/// Counterexample for Rule 3 on x402: a 1-second submit timeout must not cut
/// short a 2-second preparation/identity probe inside the 30-second budget on
/// either public tool; an at/over-budget preparation probe refuses before
/// signing or state effects.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn x402_short_submit_timeout_does_not_cut_preparation_counterexample() {
    for authenticated in [false, true] {
        // 1 s submit timeout, 1.5 s identity response inside the 30 s readiness budget: must succeed.
        let run = Run::with_profile(
            |raw| authenticated_policy(&raw),
            |profile| {
                profile.submit_timeout_seconds = Some(1);
            },
        )
        .await;
        let control = Arc::clone(&run.control);
        let delayed_once = Arc::new(AtomicBool::new(false));
        control.network_delay_ms.store(1_500, Ordering::SeqCst);
        let c2 = Arc::clone(&control);
        let d2 = Arc::clone(&delayed_once);
        control.on_request(move |method| {
            if method == "getNetwork" && d2.swap(true, Ordering::SeqCst) {
                c2.network_delay_ms.store(0, Ordering::SeqCst);
            }
        });
        let result = call_muxed(&run, authenticated, run.args(HOME, None)).await;
        assert_eq!(
            result["ok"], true,
            "auth={authenticated}: 1.5s identity probe under 1s submit_timeout must succeed: {result}"
        );
        assert!(result["data"]["paymentSignature"].is_string());

        // Over-budget preparation probe under shortened readiness budget refuses before signing.
        let run_over = Run::with_profile(
            |raw| authenticated_policy(&raw),
            |profile| {
                profile.submit_timeout_seconds = Some(10);
            },
        )
        .await;
        let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
            std::time::Duration::from_millis(200),
        );
        run_over
            .control
            .network_delay_ms
            .store(600, Ordering::SeqCst);
        let before_audit = audit_rows(&run_over.f);
        let refused = call_muxed(&run_over, authenticated, run_over.args(HOME, None)).await;
        assert_eq!(
            refused["ok"], false,
            "auth={authenticated} over budget: {refused}"
        );
        assert_eq!(
            refused["error"]["code"], "network.endpoint_identity_unavailable",
            "auth={authenticated} over budget: {refused}"
        );
        assert_eq!(run_over.control.count("simulateTransaction"), 0);
        assert_eq!(run_over.f.seed_reads.load(Ordering::SeqCst), 0);
        assert_no_live_effects(&run_over.f, before_audit.len());
    }
}

/// W (muxed contract) payee protocol probing uses the 30-second readiness
/// budget rather than `submit_timeout`. With a 1-second submit timeout and a
/// 1.5-second W identity response, the check passes; when the response exceeds
/// the readiness budget, it refuses before effects.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn x402_w_payee_uses_readiness_budget() {
    let (payee, _) = muxed_payee(true, 7);
    for authenticated in [false, true] {
        let run = Run::with_profile(
            |raw| {
                let mut doc = muxed_policy(&raw, &payee, true)
                    .parse::<toml_edit::DocumentMut>()
                    .unwrap();
                for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                    if rule["match"]["tool"]
                        .as_str()
                        .is_some_and(|t| t.starts_with("stellar_x402_"))
                    {
                        rule["decision"] = toml_edit::value("allow");
                        rule.remove("ttl_secs");
                        rule.remove("reason");
                    }
                }
                doc.to_string()
            },
            |profile| {
                profile.submit_timeout_seconds = Some(1);
            },
        )
        .await;
        run.control.protocol.store(30, Ordering::SeqCst);
        run.oracle_control.protocol.store(30, Ordering::SeqCst);
        run.control.network_delay_ms.store(1_500, Ordering::SeqCst);
        let c2 = Arc::clone(&run.control);
        let first = Arc::new(AtomicBool::new(false));
        run.control.on_request(move |method| {
            if method == "getNetwork" && first.swap(true, Ordering::SeqCst) {
                c2.network_delay_ms.store(0, Ordering::SeqCst);
            }
        });
        let mut req = run.f.requirements();
        req.pay_to = payee.clone();
        let mut args = run.args(HOME, None);
        args.payment_required = serde_json::to_string(&req).unwrap();
        let ok = call_muxed(&run, authenticated, args).await;
        assert_eq!(
            ok["ok"], true,
            "auth={authenticated}: 1.5s W probe under 1s submit_timeout must succeed: {ok}"
        );

        // Over-budget W probe refuses before simulation or signing.
        let run_over = Run::with_profile(
            |raw| {
                let mut doc = muxed_policy(&raw, &payee, true)
                    .parse::<toml_edit::DocumentMut>()
                    .unwrap();
                for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                    if rule["match"]["tool"]
                        .as_str()
                        .is_some_and(|t| t.starts_with("stellar_x402_"))
                    {
                        rule["decision"] = toml_edit::value("allow");
                        rule.remove("ttl_secs");
                        rule.remove("reason");
                    }
                }
                doc.to_string()
            },
            |profile| {
                profile.submit_timeout_seconds = Some(10);
            },
        )
        .await;
        run_over.control.protocol.store(30, Ordering::SeqCst);
        run_over.oracle_control.protocol.store(30, Ordering::SeqCst);
        let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
            std::time::Duration::from_millis(200),
        );
        run_over
            .control
            .network_delay_ms
            .store(600, Ordering::SeqCst);
        let mut req = run_over.f.requirements();
        req.pay_to = payee.clone();
        let mut args = run_over.args(HOME, None);
        args.payment_required = serde_json::to_string(&req).unwrap();
        let before = ledger(&run_over.f);
        let refused = call_muxed(&run_over, authenticated, args).await;
        assert_eq!(
            refused["ok"], false,
            "auth={authenticated} W over budget: {refused}"
        );
        assert_eq!(
            refused["error"]["code"], "network.endpoint_identity_unavailable",
            "auth={authenticated} W over budget: {refused}"
        );
        assert_eq!(run_over.control.count("simulateTransaction"), 0);
        assert_eq!(run_over.f.seed_reads.load(Ordering::SeqCst), 0);
        assert_eq!(ledger(&run_over.f), before);
    }
}

fn with_x402_balance_floor(raw: &str) -> String {
    let mut doc = authenticated_policy(raw)
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
    for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
        if rule["match"]["tool"]
            .as_str()
            .is_some_and(|tool| tool.starts_with("stellar_x402_"))
        {
            let mut criterion = toml_edit::InlineTable::new();
            criterion.insert("kind", toml_edit::Value::from("balance_floor"));
            criterion.insert("min_stroops", toml_edit::Value::from("1000"));
            rule["criteria"].as_array_mut().unwrap().push(criterion);
        }
    }
    doc.to_string()
}

/// Rule 1 x402 matrix: both x402 tools across all three policy branches
/// (no criterion, reserve-only, balance-floor) refuse healthy-but-stale,
/// unhealthy, future-close, and invalid-close primaries with
/// `network.endpoint_not_ready` before payer reads, SEP-10, resolver, signing,
/// simulation, or payload/JWT release, while ready controls succeed.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn x402_public_stale_primary_refuses_before_effects() {
    for authenticated in [false, true] {
        for branch in ["none", "reserve", "floor"] {
            for mode in ["stale", "unhealthy", "future", "invalid", "ready"] {
                let run = Run::build(move |raw| match branch {
                    "reserve" => with_x402_minimum_reserve(&raw),
                    "floor" => with_x402_balance_floor(&raw),
                    _ => authenticated_policy(&raw),
                })
                .await;
                if branch == "floor" {
                    super::common::tests::mainnet::cover_native_history(&run.f);
                }
                match mode {
                    "stale" => run
                        .control
                        .stale_close_age_secs
                        .store(120, Ordering::SeqCst),
                    "unhealthy" => run.control.unhealthy.store(true, Ordering::SeqCst),
                    "future" => run.control.future_close_secs.store(120, Ordering::SeqCst),
                    "invalid" => run.control.invalid_close_time.store(true, Ordering::SeqCst),
                    _ => {}
                }
                let before_audit = audit_rows(&run.f);
                let result = call_muxed(&run, authenticated, run.args(HOME, None)).await;
                if mode == "ready" {
                    assert_eq!(
                        result["ok"], true,
                        "auth={authenticated} branch={branch} ready: {result}"
                    );
                    assert!(result["data"]["paymentSignature"].is_string());
                    continue;
                }
                assert_eq!(
                    result["ok"], false,
                    "auth={authenticated} branch={branch} {mode}: {result}"
                );
                assert_eq!(
                    result["error"]["code"], "network.endpoint_not_ready",
                    "auth={authenticated} branch={branch} {mode}: {result}"
                );
                let methods = run.control.methods();
                assert!(
                    methods.iter().any(|m| m == "getHealth"),
                    "auth={authenticated} branch={branch} {mode}: {methods:?}"
                );
                if mode != "unhealthy" {
                    assert!(
                        methods.iter().any(|m| m == "getLedgers"),
                        "auth={authenticated} branch={branch} {mode}: {methods:?}"
                    );
                }
                assert_eq!(
                    run.control.count("getLedgerEntries"),
                    0,
                    "auth={authenticated} branch={branch} {mode}: zero payer reads: {methods:?}"
                );
                assert_eq!(run.control.count("simulateTransaction"), 0);
                assert_eq!(run.double.requests().await, 0);
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
                assert!(signings().is_empty());
                assert!(result["data"].get("paymentSignature").is_none());
                assert!(result["data"].get("authToken").is_none());
                assert_no_live_effects(&run.f, before_audit.len());
            }
        }
    }
}

/// Rule 2 x402 matrix: both x402 tools pass entry readiness and unsigned
/// simulation, then fail the later library operational readiness check before
/// signing -> refuses with `network.endpoint_not_ready`, zero payer signatures,
/// zero signed re-simulation, and zero live authorizations/holds.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn x402_later_readiness_failure_blocks_signing() {
    for authenticated in [false, true] {
        for mode in ["unhealthy", "stale"] {
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let control = Arc::clone(&run.control);
            run.control.on_request(move |method| {
                // Flip primary unready right when unsigned simulation runs so
                // library later readiness (step 5, after witness) catches it.
                if method == "simulateTransaction" {
                    match mode {
                        "unhealthy" => control.unhealthy.store(true, Ordering::SeqCst),
                        "stale" => control.stale_close_age_secs.store(120, Ordering::SeqCst),
                        _ => {}
                    }
                }
            });
            let result = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            assert_eq!(result["ok"], false, "auth={authenticated} {mode}: {result}");
            assert_eq!(
                result["error"]["code"], "network.endpoint_not_ready",
                "auth={authenticated} {mode}: {result}"
            );
            assert_eq!(
                run.control.count("simulateTransaction"),
                1,
                "auth={authenticated} {mode}: unsigned sim only, no signed resim"
            );
            assert_eq!(
                run.f.seed_reads.load(Ordering::SeqCst),
                0,
                "auth={authenticated} {mode}: zero payer signer reads"
            );
            assert!(
                records(&run.f, "soroban").is_empty(),
                "auth={authenticated} {mode}: zero soroban authorizations minted"
            );
            assert!(result["data"].get("paymentSignature").is_none());
        }
    }
}

/// Rule 3 x402 matrix: both tools keep preparation independent of the
/// submit timeout, bound unsigned simulation to the preparation budget (refusing
/// before signing with zero live holds), and bound signed re-simulation to
/// `submit_timeout` after exposure (retaining exposed state and writing a
/// withheld audit row).
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn x402_public_pre_send_budget_and_rpc_deadlines() {
    for authenticated in [false, true] {
        // 1. Bounded unsigned simulation crossing preparation budget refuses before signing.
        {
            let run = Run::with_profile(
                |raw| authenticated_policy(&raw),
                |profile| {
                    profile.submit_timeout_seconds = Some(10);
                },
            )
            .await;
            let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
                std::time::Duration::from_millis(250),
            );
            run.control.simulate_delay_ms.store(600, Ordering::SeqCst);
            let result = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            assert_eq!(
                result["ok"], false,
                "auth={authenticated} unsigned sim timeout: {result}"
            );
            assert_eq!(
                result["error"]["code"], "network.mainnet_authorization_refused",
                "auth={authenticated} unsigned sim timeout: {result}"
            );
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
            assert!(records(&run.f, "soroban").is_empty());
            assert!(result["data"].get("paymentSignature").is_none());
        }

        // 2. Bounded signed re-simulation crossing submit_timeout=5s after exposure
        // refuses and retains the exposed intent + authorization + withheld audit row.
        {
            let run = Run::with_profile(
                |raw| authenticated_policy(&raw),
                |profile| {
                    profile.submit_timeout_seconds = Some(5);
                },
            )
            .await;
            let control = Arc::clone(&run.control);
            let sims = Arc::new(AtomicUsize::new(0));
            let sims_hook = Arc::clone(&sims);
            run.control.on_request(move |method| {
                if method == "simulateTransaction" {
                    let n = sims_hook.fetch_add(1, Ordering::SeqCst) + 1;
                    // Delay only the 2nd (signed) simulation past submit_timeout=5s.
                    if n == 2 {
                        control.simulate_delay_ms.store(6_000, Ordering::SeqCst);
                    }
                }
            });
            let result = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            assert_eq!(
                result["ok"], false,
                "auth={authenticated} signed sim timeout: {result}"
            );
            assert_eq!(
                result["error"]["code"], "network.mainnet_authorization_refused",
                "auth={authenticated} signed sim timeout: {result}"
            );
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
            assert_eq!(run.control.count("simulateTransaction"), 2);
            let soroban = records(&run.f, "soroban");
            assert_eq!(
                soroban.len(),
                1,
                "auth={authenticated}: exposed soroban authorization retained"
            );
            assert_eq!(soroban[0]["state"], "used");
            assert!(
                audit_rows(&run.f)
                    .iter()
                    .any(|row| row["kind"] == "x402_authorization_withheld"),
                "auth={authenticated}: withheld row emitted"
            );
            assert!(result["data"].get("paymentSignature").is_none());
        }
    }
}

/// Rule 4 x402 matrix: both tools enforce protected ledger headroom (5 ledgers
/// refuses with Margin, 6 ledgers passes headroom predicate but refuses before
/// mint at send-by equality with zero authorization/hold, 7 ledgers succeeds),
/// enforce ledger advance from 7 -> 6 paired with reaching original persisted
/// send-by after signing, accept 60-second legal close lag, and cap send-by at
/// authority expiry.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn x402_public_signature_margin_matrix() {
    for authenticated in [false, true] {
        // 1. 5 ledgers (maxTimeoutSeconds=25) -> Margin refusal before mint/sign.
        // 2. 6 ledgers (maxTimeoutSeconds=30) -> send_by == observed_at -> refuses before mint/sign.
        // 3. 7 ledgers (maxTimeoutSeconds=35) -> succeeds when wall-clock permits.
        for (timeout_secs, expect_ok) in [(25_u32, false), (30_u32, false), (35_u32, true)] {
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let mut req = run.f.requirements();
            req.max_timeout_seconds = timeout_secs;
            let mut args = run.args(HOME, None);
            args.payment_required = serde_json::to_string(&req).unwrap();
            let result = call_muxed(&run, authenticated, args).await;
            if expect_ok {
                assert_eq!(
                    result["ok"], true,
                    "auth={authenticated} timeout={timeout_secs}s (7 ledgers) must pass: {result}"
                );
                assert!(result["data"]["paymentSignature"].is_string());
            } else {
                assert_eq!(
                    result["ok"], false,
                    "auth={authenticated} timeout={timeout_secs}s must refuse: {result}"
                );
                assert_eq!(
                    result["error"]["code"], "network.mainnet_authorization_refused",
                    "auth={authenticated} timeout={timeout_secs}s: {result}"
                );
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
                assert!(records(&run.f, "soroban").is_empty());
            }
        }

        // 4. Signed at 7 ledgers (107 - 100 = 7); after signing advance ledger to 101
        // (leaving 6 ledgers) AND advance clock to original persisted send-by -> refuses
        // before transmit without extending send-by.
        {
            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap() + 5_000;
            let clock = Arc::new(stellar_agent_network::clock::set_now_ms_for_test(base_ms));
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let mut req = run.f.requirements();
            req.max_timeout_seconds = 35; // 7 ledgers -> send_by_ms = base_ms + 5_000
            let mut args = run.args(HOME, None);
            args.payment_required = serde_json::to_string(&req).unwrap();
            let control = Arc::clone(&run.control);
            let latest_reads = Arc::new(AtomicUsize::new(0));
            let reads_hook = Arc::clone(&latest_reads);
            let clock_hook = Arc::downgrade(&clock);
            run.control.on_request(move |method| {
                if method == "getLatestLedger" {
                    let n = reads_hook.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 2 {
                        // Post-sign headroom read: advance ledger 100 -> 101 (6 remaining)
                        // and move clock to the persisted send_by_ms (base_ms + 5_000).
                        control.latest_ledger_override.store(101, Ordering::SeqCst);
                        if let Some(c) = clock_hook.upgrade() {
                            c.set(base_ms + 5_000);
                        }
                    }
                }
            });
            let result = call_muxed(&run, authenticated, args).await;
            assert_eq!(
                result["ok"], false,
                "auth={authenticated} 7->6 + send_by reached must refuse: {result}"
            );
            assert_eq!(
                result["error"]["code"], "network.mainnet_authorization_refused",
                "auth={authenticated} 7->6 + send_by reached: {result}"
            );
            assert_eq!(
                run.control.count("simulateTransaction"),
                1,
                "auth={authenticated}: refused before signed re-simulation"
            );
            let soroban = records(&run.f, "soroban");
            assert_eq!(soroban.len(), 1);
            assert_eq!(soroban[0]["state"], "claimed");
            assert_eq!(soroban[0]["native_release"]["class"], "proved_unspent");
        }

        // 5. 60-second legal close lag passes readiness and signs.
        {
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            run.control.stale_close_age_secs.store(60, Ordering::SeqCst);
            let result = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            assert_eq!(
                result["ok"], true,
                "auth={authenticated} 60s close lag control must succeed: {result}"
            );
        }

        // 6. Authority cap shortens persisted attempt send_by_ms below ledger-derived bound.
        {
            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap() + 5_000;
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(base_ms);
            let run = Run::build(|raw| {
                authenticated_policy(&raw).replace(
                    "authorization_ttl_seconds = 60",
                    "authorization_ttl_seconds = 10",
                )
            })
            .await;
            let bid = super::common::tests::fresh_business_id();
            let mut args = run.args(HOME, None);
            args.business_id = Some(bid.clone());
            let result = call_muxed(&run, authenticated, args).await;
            assert_eq!(
                result["ok"], true,
                "auth={authenticated} authority cap: {result}"
            );
            let state = ledger(&run.f).unwrap();
            let op = state["operations"]["records"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["business_id"] == bid)
                .unwrap();
            let persisted_send_by = op["attempts"][0]["send_by_ms"].as_u64().unwrap();
            // Ledger-derived send_by for 60s timeout (12 ledgers) is base_ms + 30_000;
            // authority TTL=10s caps it to base_ms + 10_000.
            assert_eq!(
                persisted_send_by,
                base_ms + 10_000,
                "auth={authenticated}: authority expiry must cap persisted attempt send_by_ms"
            );
        }
    }
}

/// Both tools count protected headroom from the highest ledger the payment
/// observed before the `getLatestLedger` read: the simulation ledger (100 in
/// the double) or the later readiness ledger. After the simulation the readiness
/// reads report `readiness` and every `getLatestLedger` read reports `read`,
/// which trails both. Each refused window leaves 6 ledgers after that floor,
/// so the pre-mint check refuses before the seed is read. A window one
/// ledger longer signs, with the post-sign read still trailing.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn a_lagging_headroom_read_counts_from_the_simulation_and_readiness_ledgers() {
    for authenticated in [false, true] {
        // (readiness, read, maxTimeoutSeconds, signs)
        for (readiness, read, timeout_secs, signs) in [
            // Readiness 3 ahead of the simulation; window 9 leaves 6 after 103.
            (103_u32, 99_u32, 45_u32, false),
            // Readiness 1 behind the simulation; window 6 leaves 6 after 100.
            (99, 98, 30, false),
            // Window 7 leaves 7 after 100 before mint and after signing.
            (99, 98, 35, true),
        ] {
            let case = format!(
                "auth={authenticated} readiness={readiness} read={read} timeout={timeout_secs}s"
            );
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let control = Arc::clone(&run.control);
            let simulated = Arc::new(AtomicBool::new(false));
            run.control.on_request(move |method| match method {
                "simulateTransaction" => simulated.store(true, Ordering::SeqCst),
                "getHealth" | "getLedgers" if simulated.load(Ordering::SeqCst) => control
                    .latest_ledger_override
                    .store(readiness, Ordering::SeqCst),
                "getLatestLedger" if simulated.load(Ordering::SeqCst) => {
                    control.latest_ledger_override.store(read, Ordering::SeqCst);
                }
                _ => {}
            });
            let mut req = run.f.requirements();
            req.max_timeout_seconds = timeout_secs;
            let mut args = run.args(HOME, None);
            args.payment_required = serde_json::to_string(&req).unwrap();
            let result = call_muxed(&run, authenticated, args).await;
            if signs {
                assert_eq!(result["ok"], true, "{case}: {result}");
                assert!(result["data"]["paymentSignature"].is_string(), "{case}");
                assert_eq!(
                    run.control.count("getLatestLedger"),
                    2,
                    "{case}: one read before mint, one after signing"
                );
            } else {
                assert_eq!(result["ok"], false, "{case}: {result}");
                assert_eq!(
                    result["error"]["code"], "network.mainnet_authorization_refused",
                    "{case}: {result}"
                );
                assert_eq!(
                    run.control.count("getLatestLedger"),
                    1,
                    "{case}: refused at the pre-mint read"
                );
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0, "{case}");
                assert!(records(&run.f, "soroban").is_empty(), "{case}");
            }
        }
    }
}

/// Both tools count protected headroom from the library's entry readiness
/// ledger when it leads every later report. Before the simulation the readiness reads
/// report `entry` and every other read reports 100; the simulation reports
/// 100, the later readiness reads `later`, and every `getLatestLedger` read
/// `read`. A window of 10 leaves 6 ledgers after 104, so the pre-mint check
/// refuses before the seed is read; a window of 11 signs.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn a_lagging_headroom_read_counts_from_the_entry_readiness_ledger() {
    for authenticated in [false, true] {
        // (entry, later, read, maxTimeoutSeconds, signs)
        for (entry, later, read, timeout_secs, signs) in [
            (104_u32, 101_u32, 99_u32, 50_u32, false),
            (104, 101, 99, 55, true),
        ] {
            let case = format!(
                "auth={authenticated} entry={entry} later={later} read={read} timeout={timeout_secs}s"
            );
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let control = Arc::clone(&run.control);
            let simulated = Arc::new(AtomicBool::new(false));
            run.control.on_request(move |method| {
                let after = simulated.load(Ordering::SeqCst);
                let ledger = match method {
                    "simulateTransaction" => {
                        simulated.store(true, Ordering::SeqCst);
                        if after { later } else { 100 }
                    }
                    "getHealth" | "getLedgers" if after => later,
                    "getHealth" | "getLedgers" => entry,
                    "getLatestLedger" if after => read,
                    _ if after => later,
                    _ => 100,
                };
                control
                    .latest_ledger_override
                    .store(ledger, Ordering::SeqCst);
            });
            let mut req = run.f.requirements();
            req.max_timeout_seconds = timeout_secs;
            let mut args = run.args(HOME, None);
            args.payment_required = serde_json::to_string(&req).unwrap();
            let result = call_muxed(&run, authenticated, args).await;
            if signs {
                assert_eq!(result["ok"], true, "{case}: {result}");
                assert!(result["data"]["paymentSignature"].is_string(), "{case}");
                assert_eq!(
                    run.control.count("getLatestLedger"),
                    2,
                    "{case}: one read before mint, one after signing"
                );
            } else {
                assert_eq!(result["ok"], false, "{case}: {result}");
                assert_eq!(
                    result["error"]["code"], "network.mainnet_authorization_refused",
                    "{case}: {result}"
                );
                assert_eq!(
                    run.control.count("getLatestLedger"),
                    1,
                    "{case}: refused at the pre-mint read"
                );
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0, "{case}");
                assert!(records(&run.f, "soroban").is_empty(), "{case}");
            }
        }
    }
}

/// The pre-SEP-10 readiness ledger bounds MCP authenticated mainnet headroom.
/// When the pre-SEP-10 `getHealth` reports 107 while every post-SEP-10 read
/// (library entry health, simulation, oracle, later health, and
/// `getLatestLedger`) lags at 100, a 60-second timeout (`expiration = 112`)
/// leaves only 5 ledgers after 107 and refuses with `Margin`
/// (`network.mainnet_authorization_refused`) before mint or signing; a
/// 70-second timeout (`expiration = 114`, 7 ledgers) signs.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn pre_sep10_readiness_ledger_refuses_margin_when_later_reads_lag() {
    for (timeout_secs, signs) in [(60_u32, false), (70_u32, true)] {
        let case = format!("pre_sep10=107 later=100 timeout={timeout_secs}s");
        let run = Run::build(|raw| authenticated_policy(&raw)).await;
        let control = Arc::clone(&run.control);
        let health_calls = Arc::new(AtomicUsize::new(0));
        // The first `getHealth` + `getLedgers` pair is the pre-SEP-10 gate
        // (`check_x402_entry_ready`); every subsequent primary read lags at 100.
        run.control.on_request(move |method| match method {
            "getHealth" => {
                let n = health_calls.fetch_add(1, Ordering::SeqCst) + 1;
                control
                    .latest_ledger_override
                    .store(if n == 1 { 107 } else { 100 }, Ordering::SeqCst);
            }
            "getLedgers" => {
                let n = health_calls.load(Ordering::SeqCst);
                control
                    .latest_ledger_override
                    .store(if n == 1 { 107 } else { 100 }, Ordering::SeqCst);
            }
            _ => {
                control.latest_ledger_override.store(100, Ordering::SeqCst);
            }
        });
        let mut req = run.f.requirements();
        req.max_timeout_seconds = timeout_secs;
        let mut args = run.args(HOME, None);
        args.payment_required = serde_json::to_string(&req).unwrap();
        let result = run.call(args).await;
        if signs {
            assert_eq!(result["ok"], true, "{case}: {result}");
            assert!(result["data"]["paymentSignature"].is_string(), "{case}");
        } else {
            assert_eq!(result["ok"], false, "{case}: {result}");
            assert_eq!(
                result["error"]["code"], "network.mainnet_authorization_refused",
                "{case}: {result}"
            );
            assert!(
                result["error"]["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("required send margin"),
                "{case}: expected Margin refusal, got {result}"
            );
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0, "{case}");
            assert!(records(&run.f, "soroban").is_empty(), "{case}");
            assert_eq!(run.control.count("simulateTransaction"), 1, "{case}");
        }
    }
}

/// Rule 5 x402 matrix: both tools persist the exact authorization-capped
/// `AttemptRequest.send_by_ms` (unchanged across storage reopen), forbid signed
/// transmission when crossing `send_by_ms` between signing/recording and signed
/// simulation (unexposed `invalidate_unconsumed` cleanup), and withhold payload
/// when crossing `send_by_ms` between signed simulation and release (exposed
/// state retained, zero ledger RPC after exposure).
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn x402_public_attempt_send_by_matrix() {
    use stellar_agent_network::policy_state::{BusinessId, OperationStatus, PersistedWindowStore};

    for authenticated in [false, true] {
        // 1. Persist send_by_ms and verify unchanged across storage reopen.
        {
            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap() + 5_000;
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(base_ms);
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let bid = super::common::tests::fresh_business_id();
            let mut args = run.args(HOME, None);
            args.business_id = Some(bid.clone());
            let result = call_muxed(&run, authenticated, args).await;
            assert_eq!(result["ok"], true, "auth={authenticated} ok: {result}");
            let expected_send_by = base_ms + 30_000; // 12 ledgers - 6 headroom = 6 * 5s = 30s
            let read_send_by = || {
                ledger(&run.f).unwrap()["operations"]["records"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| r["business_id"] == bid)
                    .unwrap()["attempts"][0]["send_by_ms"]
                    .as_u64()
            };
            assert_eq!(read_send_by(), Some(expected_send_by));
            let reopened = PersistedWindowStore::for_profile("operator");
            let view = OperationStatus::new(&reopened, run.f.server.security_profile())
                .view(&BusinessId::parse(&bid).unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(view.attempts, 1);
            assert_eq!(read_send_by(), Some(expected_send_by));
        }

        // 2. Cross send_by_ms between signing/recording and signed simulation:
        // zero signed simulation, unexposed invalidate_unconsumed cleanup.
        {
            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap() + 5_000;
            let clock = Arc::new(stellar_agent_network::clock::set_now_ms_for_test(base_ms));
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let bid = super::common::tests::fresh_business_id();
            let mut args = run.args(HOME, None);
            args.business_id = Some(bid.clone());
            let reads = Arc::new(AtomicUsize::new(0));
            let reads_hook = Arc::clone(&reads);
            let clock_hook = Arc::downgrade(&clock);
            run.control.on_request(move |method| {
                if method == "getLatestLedger" {
                    let n = reads_hook.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 2
                        && let Some(c) = clock_hook.upgrade()
                    {
                        c.set(base_ms + 30_000);
                    }
                }
            });
            let result = call_muxed(&run, authenticated, args).await;
            assert_eq!(
                result["ok"], false,
                "auth={authenticated} pre-resim: {result}"
            );
            assert_eq!(
                result["error"]["code"], "network.mainnet_authorization_refused",
                "auth={authenticated} pre-resim: {result}"
            );
            assert_eq!(
                run.control.count("simulateTransaction"),
                1,
                "auth={authenticated}: zero signed simulation"
            );
            let soroban = records(&run.f, "soroban");
            assert_eq!(soroban.len(), 1);
            assert_eq!(soroban[0]["state"], "claimed");
            assert_eq!(soroban[0]["native_release"]["class"], "proved_unspent");
            assert!(result["data"].get("paymentSignature").is_none());
        }

        // 3. Cross send_by_ms between signed simulation and payload release:
        // withholds payload/JWT, retains exposed obligation, zero ledger reads after exposure.
        {
            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap() + 5_000;
            let clock = Arc::new(stellar_agent_network::clock::set_now_ms_for_test(base_ms));
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let sims = Arc::new(AtomicUsize::new(0));
            let sims_hook = Arc::clone(&sims);
            let clock_hook = Arc::downgrade(&clock);
            run.control.on_request(move |method| {
                if method == "simulateTransaction" {
                    let n = sims_hook.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 2
                        && let Some(c) = clock_hook.upgrade()
                    {
                        c.set(base_ms + 30_000);
                    }
                }
            });
            let result = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            assert_eq!(
                result["ok"], false,
                "auth={authenticated} release: {result}"
            );
            assert_eq!(
                result["error"]["code"], "network.mainnet_authorization_refused",
                "auth={authenticated} release: {result}"
            );
            assert!(result["data"].get("paymentSignature").is_none());
            assert!(result["data"].get("authToken").is_none());
            // Zero getLatestLedger after signed simulateTransaction (exact 2 total: pre-mint + post-sign).
            assert_eq!(run.control.count("getLatestLedger"), 2);
            let soroban = records(&run.f, "soroban");
            assert_eq!(soroban.len(), 1);
            assert_eq!(
                soroban[0]["state"], "used",
                "exposed authorization retained"
            );
        }
    }
}

/// Rule 7 x402 matrix: both `stellar_x402_create_payment` and
/// `stellar_x402_authenticated_payment` preserve distinct wire codes for
/// readiness (`network.endpoint_not_ready`), deadline and margin
/// (`network.mainnet_authorization_refused`), clock error (`wallet.clock_error`),
/// and real unsigned simulation error (`x402.rpc_simulate_failed`), never
/// collapsing typed readiness/deadline/margin/clock refusals to
/// `x402.payment_build_failed` or `x402.rpc_simulate_failed`.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn x402_readiness_deadline_margin_codes_survive_authenticated_route() {
    for authenticated in [false, true] {
        // 1. Readiness failure -> network.endpoint_not_ready.
        {
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            run.control.unhealthy.store(true, Ordering::SeqCst);
            let res = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            assert_eq!(res["error"]["code"], "network.endpoint_not_ready");
        }
        // 2. Margin failure (5 ledgers) -> network.mainnet_authorization_refused.
        {
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let mut req = run.f.requirements();
            req.max_timeout_seconds = 25;
            let mut args = run.args(HOME, None);
            args.payment_required = serde_json::to_string(&req).unwrap();
            let res = call_muxed(&run, authenticated, args).await;
            assert_eq!(
                res["error"]["code"],
                "network.mainnet_authorization_refused"
            );
        }
        // 3. Deadline failure (budget exhausted during unsigned sim) -> network.mainnet_authorization_refused.
        {
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
                std::time::Duration::from_millis(200),
            );
            run.control.simulate_delay_ms.store(500, Ordering::SeqCst);
            let res = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            assert_eq!(
                res["error"]["code"],
                "network.mainnet_authorization_refused"
            );
        }
        // 4. Clock failure -> wallet.clock_error.
        {
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let fail = Arc::new(AtomicBool::new(false));
            let arm = Arc::clone(&fail);
            run.control.on_request(move |m| {
                if m == "getLedgers" {
                    arm.store(true, Ordering::SeqCst);
                }
            });
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let flag = Arc::clone(&fail);
            let _clock = stellar_agent_core::timefmt::test_clock::install(Arc::new(
                stellar_agent_core::timefmt::MockClock::new(move || {
                    if flag.load(Ordering::SeqCst) {
                        Err(
                            stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                                detail: "clock broken".into(),
                                source: None,
                            },
                        )
                    } else {
                        Ok(now)
                    }
                }),
            ));
            let res = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            assert_eq!(res["error"]["code"], "wallet.clock_error");
        }
        // 5. Real unsigned simulation error keeps `x402.rpc_simulate_failed` on
        // create_payment and `x402.payment_build_failed` on authenticated_payment.
        {
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            run.control
                .first_simulation_error
                .store(true, Ordering::SeqCst);
            let res = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            let expected = if authenticated {
                "x402.payment_build_failed"
            } else {
                "x402.rpc_simulate_failed"
            };
            assert_eq!(res["error"]["code"], expected);
        }
    }
}

/// Rules 1, 6, 8 x402 client-reuse matrix: executing x402 payments build
/// exactly one primary `StellarRpcClient` (excluding independent oracle clients)
/// across G, C, M, and W payees and across no-criterion, reserve-only, and
/// balance-floor policy branches, while no-read approval preparation builds zero
/// clients.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn x402_one_primary_client_per_payment() {
    // 1. No-read approval preparation (Call 1 without reserve/floor criterion): built == 0.
    for authenticated in [false, true] {
        let run = Run::with(|raw| {
            require_approval_rules(
                &authenticated_policy(&raw),
                &[TOOL, "stellar_x402_create_payment"],
                600,
            )
        })
        .await;
        let before = stellar_agent_network::client::constructions_on_this_thread();
        let res = call_muxed(&run, authenticated, run.args(HOME, None)).await;
        let built = stellar_agent_network::client::constructions_on_this_thread() - before;
        assert_eq!(res["ok"], true, "call 1 auth={authenticated}: {res}");
        assert!(res["data"]["approval"].is_object());
        assert_eq!(
            built, 0,
            "no-read approval preparation must build zero RPC clients (auth={authenticated})"
        );
    }

    // 2. Executing payments across G, M, C, W payees and none/reserve/floor branches:
    // total constructions == 2 (1 primary + 1 oracle for witness), so primary_built == 1.
    let m_payee = stellar_strkey::ed25519::MuxedAccount {
        ed25519: [6; 32],
        id: 42,
    }
    .to_string()
    .as_str()
    .to_owned();
    let c_payee = stellar_strkey::Contract([6; 32])
        .to_string()
        .as_str()
        .to_owned();
    let (w_payee, _) = muxed_payee(true, 7);

    for (label, custom_payee) in [
        ("G", None),
        ("M", Some(m_payee)),
        ("C", Some(c_payee)),
        ("W", Some(w_payee)),
    ] {
        for authenticated in [false, true] {
            for branch in ["none", "reserve", "floor"] {
                // Only run reserve/floor on G and W to keep runtime crisp while covering all combinations.
                if (label == "M" || label == "C") && branch != "none" {
                    continue;
                }
                let payee_for_policy = custom_payee.clone();
                let run = Run::build(move |raw| {
                    let base = if let Some(ref payee_str) = payee_for_policy {
                        let mut doc = muxed_policy(&raw, payee_str, label == "W" || label == "C")
                            .parse::<toml_edit::DocumentMut>()
                            .unwrap();
                        for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                            if rule["match"]["tool"]
                                .as_str()
                                .is_some_and(|t| t.starts_with("stellar_x402_"))
                            {
                                rule["decision"] = toml_edit::value("allow");
                                rule.remove("ttl_secs");
                                rule.remove("reason");
                            }
                        }
                        doc.to_string()
                    } else {
                        authenticated_policy(&raw)
                    };
                    match branch {
                        "reserve" => with_x402_minimum_reserve(&base),
                        "floor" => with_x402_balance_floor(&base),
                        _ => base,
                    }
                })
                .await;
                if branch == "floor" {
                    super::common::tests::mainnet::cover_native_history(&run.f);
                }
                if label == "W" {
                    run.control.protocol.store(30, Ordering::SeqCst);
                    run.oracle_control.protocol.store(30, Ordering::SeqCst);
                }
                let mut req = run.f.requirements();
                if let Some(ref payee_str) = custom_payee {
                    req.pay_to = payee_str.clone();
                }
                let mut args = run.args(HOME, None);
                args.payment_required = serde_json::to_string(&req).unwrap();

                let before = stellar_agent_network::client::constructions_on_this_thread();
                let res = call_muxed(&run, authenticated, args).await;
                let total_built =
                    stellar_agent_network::client::constructions_on_this_thread() - before;
                // Oracle client is built once by obtain_soroban_witness_bound (1) plus once
                // if balance_floor oracle? Floor reads primary only; witness builds 1 oracle client.
                let oracle_clients = usize::from(!run.oracle_control.methods().is_empty());
                let primary_built = total_built - oracle_clients;
                assert_eq!(
                    res["ok"], true,
                    "payee={label} auth={authenticated} branch={branch}: {res}"
                );
                assert_eq!(
                    primary_built, 1,
                    "payee={label} auth={authenticated} branch={branch}: must construct exactly 1 primary client (total={total_built}, oracle={oracle_clients})"
                );
            }
        }
    }
}

/// Rules 3, 5, 7 x402 resolver-boundary matrix:
/// 1. Preparation budget already ended before resolver entry -> zero resolver
///    calls, zero mint/hold/attempt/signature, refuses with Deadline wire code.
/// 2. Resolver entered in time and returning at/past budget end (including
///    sim + floor-read overrun) -> resolver is NOT cancelled mid-write, minted
///    authorization is immediately guarded and invalidated unconsumed, leaving
///    zero live holds/attempts/signatures after storage reopen.
/// 3. Cleanup error handling: if invalidation fails (read-only store dir),
///    invalidation returns an explicit error instead of falsely reporting empty.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn x402_resolver_budget_expiry_invalidates_returned_authorization() {
    use stellar_agent_network::policy_state::PersistedWindowStore;

    for authenticated in [false, true] {
        // 1. Budget expires during pre-mint getLatestLedger (before resolver entry):
        // zero soroban authorization minted, zero signing, Deadline wire code.
        {
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
                std::time::Duration::from_millis(250),
            );
            run.control
                .latest_ledger_delay_ms
                .store(350, Ordering::SeqCst);
            let res = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            assert_eq!(res["ok"], false, "auth={authenticated} pre-resolver: {res}");
            assert_eq!(
                res["error"]["code"], "network.mainnet_authorization_refused",
                "auth={authenticated} pre-resolver: {res}"
            );
            assert!(
                records(&run.f, "soroban").is_empty(),
                "auth={authenticated}: resolver must never be entered once budget ended"
            );
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
            assert_eq!(run.control.count("simulateTransaction"), 1);
        }

        // 2. Resolver entered in time (sim takes 180ms of 350ms budget), then
        // resolver's internal floor-read/identity takes 260ms (total 440ms > 350ms,
        // scaled analogue of 15s sim + 25s floor-read > 30s): resolver runs to
        // completion without cancellation, mints authorization, and the post-return
        // guard immediately invalidates it unconsumed before before_sign or signing.
        {
            let run = Run::build(|raw| with_x402_balance_floor(&raw)).await;
            super::common::tests::mainnet::cover_native_history(&run.f);
            let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
                std::time::Duration::from_millis(350),
            );
            let control = Arc::clone(&run.control);
            let latest_seen = Arc::new(AtomicUsize::new(0));
            let seen_hook = Arc::clone(&latest_seen);
            run.control.simulate_delay_ms.store(180, Ordering::SeqCst);
            run.control.on_request(move |method| {
                if method == "getLatestLedger" && seen_hook.fetch_add(1, Ordering::SeqCst) == 0 {
                    // Arm delay on `getHealth` right after pre-mint `getLatestLedger`
                    // completes so resolver enters strictly inside the 350ms budget,
                    // its bounded `getNetwork` succeeds, and its internal `FloorSource::read`
                    // `operational_check` finishes past the cumulative 350ms budget.
                    control.health_delay_ms.store(260, Ordering::SeqCst);
                }
            });
            let res = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            assert_eq!(
                res["ok"], false,
                "auth={authenticated} post-resolver: {res}"
            );
            assert_eq!(
                res["error"]["code"], "network.mainnet_authorization_refused",
                "auth={authenticated} post-resolver: {res}"
            );
            assert_eq!(
                run.f.seed_reads.load(Ordering::SeqCst),
                0,
                "auth={authenticated}: zero signing after post-resolver expiry"
            );
            assert_eq!(
                run.control.count("simulateTransaction"),
                1,
                "auth={authenticated}: zero signed re-simulation"
            );
            // Prove resolver was NOT cancelled: it minted one soroban authorization,
            // and the immediate guard invalidated that exact record unconsumed.
            let soroban = records(&run.f, "soroban");
            assert_eq!(
                soroban.len(),
                1,
                "auth={authenticated}: resolver ran to completion and minted 1 record"
            );
            let minted_id = soroban[0]["id"].as_str().unwrap_or_default();
            assert!(
                !minted_id.is_empty(),
                "auth={authenticated}: real minted authorization id recorded: {soroban:?}"
            );
            assert_eq!(
                soroban[0]["state"], "invalidated",
                "auth={authenticated}: returned authorization {minted_id} must be invalidated unconsumed: {soroban:?}"
            );
            assert_eq!(
                soroban[0]["invalidation"], "sign_refused",
                "auth={authenticated}: invalidated before signing: {soroban:?}"
            );
            // Reopen storage and verify zero live window holds or attempts.
            let reopened = PersistedWindowStore::for_profile("operator");
            assert!(
                reopened
                    .pending_reservations(run.f.server.security_profile())
                    .unwrap()
                    .is_empty()
            );
            let state = ledger(&run.f).unwrap();
            assert_eq!(state["entries"].as_array().map(Vec::len).unwrap_or(0), 0);
        }
    }

    // 3. Cleanup error handling: exercise `OpenAuthorization::drop` cleanup
    // failure on the ACTUAL minted authorization returned after post-resolver
    // budget expiry. Arm a read-only window directory right when cleanup reads
    // the window key after the minted record is on disk: cleanup fails without
    // claiming success, leaving that real authorization ID live (`minted`) with
    // its reservation retained until the directory becomes writable again.
    #[cfg(unix)]
    {
        let run = Run::build(|raw| with_x402_balance_floor(&raw)).await;
        super::common::tests::mainnet::cover_native_history(&run.f);
        let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
            std::time::Duration::from_millis(350),
        );
        let control = Arc::clone(&run.control);
        let latest_seen = Arc::new(AtomicUsize::new(0));
        let seen_hook = Arc::clone(&latest_seen);
        run.control.simulate_delay_ms.store(180, Ordering::SeqCst);
        run.control.on_request(move |method| {
            if method == "getLatestLedger" && seen_hook.fetch_add(1, Ordering::SeqCst) == 0 {
                control.health_delay_ms.store(260, Ordering::SeqCst);
            }
        });
        let state_path = run.f.server.window_store.path().to_path_buf();
        let window_dir = state_path.parent().unwrap().to_path_buf();
        let ro_guard: super::common::tests::mainnet::HookGuard =
            Arc::new(std::sync::Mutex::new(None));
        let ro_hook = Arc::clone(&ro_guard);
        let win_key = run.f.server.profile.policy_window_state_key_id.clone();
        let _key_hook = install_keyring_after_get_hook(
            &win_key.service,
            &win_key.account,
            Arc::new(move || {
                let mut slot = ro_hook.lock().unwrap();
                if slot.is_some() {
                    return;
                }
                let has_minted = std::fs::read(&state_path)
                    .ok()
                    .filter(|bytes| bytes.len() > 32)
                    .and_then(|bytes| {
                        serde_json::from_slice::<serde_json::Value>(&bytes[32..]).ok()
                    })
                    .and_then(|v| v["authorizations"].as_array().cloned())
                    .is_some_and(|recs| {
                        recs.iter()
                            .any(|r| r["domain"] == "soroban" && r["state"] == "open")
                    });
                if has_minted {
                    *slot = Some(super::common::tests::mainnet::ReadOnlyDir::new(&window_dir));
                }
            }),
        );
        let res = call_muxed(&run, false, run.args(HOME, None)).await;
        drop(_key_hook);
        assert_eq!(res["ok"], false, "cleanup failure case: {res}");
        assert_eq!(
            res["error"]["code"], "network.mainnet_authorization_refused",
            "cleanup failure case: {res}"
        );
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
        assert_eq!(run.control.count("simulateTransaction"), 1);
        assert!(
            ro_guard.lock().unwrap().is_some(),
            "read-only fault must have triggered during OpenAuthorization::drop cleanup"
        );
        let soroban = records(&run.f, "soroban");
        assert_eq!(
            soroban.len(),
            1,
            "one real minted authorization: {soroban:?}"
        );
        let real_id_hex = soroban[0]["id"].as_str().unwrap().to_owned();
        assert_eq!(
            soroban[0]["state"], "open",
            "failed guard cleanup must leave real authorization {real_id_hex} open (not invalidated): {soroban:?}"
        );
        let state_before = ledger(&run.f).unwrap();
        assert!(
            !state_before["holds"].as_array().unwrap().is_empty(),
            "failed cleanup retains the live hold on disk: {state_before}"
        );
        let id_bytes: [u8; 32] = (0..32)
            .map(|i| u8::from_str_radix(&real_id_hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let real_id = stellar_agent_network::mainnet::AuthorizationId::from_bytes(id_bytes);
        let crate::server::WriteContext::Mainnet(context) =
            run.f.server.write_context.as_deref().unwrap()
        else {
            unreachable!()
        };
        let cleanup_err = stellar_agent_network::mainnet::resolve::invalidate_unconsumed(
            &run.f.server.window_store,
            context,
            real_id,
            stellar_agent_network::mainnet::resolve::InvalidationStage::SignRefused,
        );
        assert!(
            cleanup_err.is_err(),
            "failed cleanup in read-only store must report Err for real id {real_id_hex}"
        );
        // Once the directory is writable again, invalidation of that exact ID succeeds.
        ro_guard.lock().unwrap().take();
        stellar_agent_network::mainnet::resolve::invalidate_unconsumed(
            &run.f.server.window_store,
            context,
            real_id,
            stellar_agent_network::mainnet::resolve::InvalidationStage::SignRefused,
        )
        .expect("cleanup succeeds once writable");
        let after = records(&run.f, "soroban");
        assert_eq!(after.len(), 1);
        assert_eq!(after[0]["id"], real_id_hex);
        assert_eq!(after[0]["state"], "invalidated");
        let state_after = ledger(&run.f).unwrap();
        assert!(
            state_after["holds"].as_array().is_none_or(Vec::is_empty),
            "writable cleanup releases the live hold: {state_after}"
        );
    }
}

/// Rules 3, 4, 5, 7 x402 post-sign headroom matrix:
/// Verifies exactly one `getLatestLedger` pre-mint and one post-sign immediately
/// before `before_transmit`, zero extra health/close/identity requests from
/// `latest_ledger_within`, zero ledger reads after exposure, and exercises:
/// - in-budget read error -> `network.endpoint_not_ready` (Readiness), unexposed;
/// - equality/timeout -> `network.mainnet_authorization_refused` (Deadline), unexposed;
/// - below-six headroom -> `network.mainnet_authorization_refused` (Margin), unexposed;
/// - exact 6-ledger post-sign control when wall-clock permits -> succeeds!
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn x402_post_sign_headroom_refusal_is_unexposed() {
    for authenticated in [false, true] {
        // 1. Exact request-count & 6-ledger post-sign control (sig_exp = 112, advance to 106 -> 6 remaining).
        {
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let control = Arc::clone(&run.control);
            let reads = Arc::new(AtomicUsize::new(0));
            let reads_hook = Arc::clone(&reads);
            run.control.on_request(move |method| {
                if method == "getLatestLedger" {
                    let n = reads_hook.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 2 {
                        // sig_exp is 100 + 12 = 112; current = 106 leaves exact 6 ledgers.
                        control.latest_ledger_override.store(106, Ordering::SeqCst);
                    }
                }
            });
            let res = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            assert_eq!(
                res["ok"], true,
                "auth={authenticated} exact 6-ledger post-sign control must pass: {res}"
            );
            let methods = run.control.methods();
            assert_eq!(
                run.control.count("getLatestLedger"),
                2,
                "auth={authenticated}: exact 1 pre-mint + 1 post-sign getLatestLedger: {methods:?}"
            );
            let last_sim = methods
                .iter()
                .rposition(|m| m == "simulateTransaction")
                .unwrap();
            let last_latest = methods
                .iter()
                .rposition(|m| m == "getLatestLedger")
                .unwrap();
            assert!(
                last_latest < last_sim,
                "auth={authenticated}: zero getLatestLedger after signed simulateTransaction: {methods:?}"
            );
            // Between the 2nd getLatestLedger and signed simulateTransaction, zero getHealth/getLedgers/getNetwork.
            assert!(
                !methods[last_latest..last_sim]
                    .iter()
                    .any(|m| matches!(m.as_str(), "getHealth" | "getLedgers" | "getNetwork")),
                "auth={authenticated}: latest_ledger_within adds no health/close/identity reads: {methods:?}"
            );
        }

        // 2. Post-sign in-budget RPC error -> Readiness (`network.endpoint_not_ready`), unexposed.
        // 3. Post-sign timeout -> Deadline (`network.mainnet_authorization_refused`), unexposed.
        // 4. Post-sign <6 ledgers (current=107, sig_exp=112 -> 5 < 6) -> Margin (`network.mainnet_authorization_refused`), unexposed.
        for (case, expected_code) in [
            ("rpc_error", "network.endpoint_not_ready"),
            ("timeout", "network.mainnet_authorization_refused"),
            ("margin_5", "network.mainnet_authorization_refused"),
        ] {
            let run = Run::with_profile(
                |raw| authenticated_policy(&raw),
                |profile| {
                    profile.submit_timeout_seconds = Some(if case == "timeout" { 1 } else { 60 });
                },
            )
            .await;
            let control = Arc::clone(&run.control);
            let reads = Arc::new(AtomicUsize::new(0));
            let reads_hook = Arc::clone(&reads);
            run.control.on_request(move |method| {
                if method == "getLatestLedger" {
                    let n = reads_hook.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 2 {
                        match case {
                            "rpc_error" => {
                                control.latest_ledger_error.store(true, Ordering::SeqCst)
                            }
                            "timeout" => control
                                .latest_ledger_delay_ms
                                .store(1_500, Ordering::SeqCst),
                            "margin_5" => {
                                control.latest_ledger_override.store(107, Ordering::SeqCst)
                            }
                            _ => {}
                        }
                    }
                }
            });
            let res = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            assert_eq!(
                res["ok"], false,
                "auth={authenticated} post-sign {case}: {res}"
            );
            assert_eq!(
                res["error"]["code"], expected_code,
                "auth={authenticated} post-sign {case}: {res}"
            );
            assert_eq!(
                run.control.count("simulateTransaction"),
                1,
                "auth={authenticated} post-sign {case}: zero signed simulation (unexposed)"
            );
            let soroban = records(&run.f, "soroban");
            assert_eq!(soroban.len(), 1);
            assert_eq!(
                soroban[0]["state"], "claimed",
                "auth={authenticated} post-sign {case}: invalidated unconsumed: {soroban:?}"
            );
            assert_eq!(
                soroban[0]["native_release"]["class"], "proved_unspent",
                "auth={authenticated} post-sign {case}: proved unspent: {soroban:?}"
            );
            assert!(result_has_no_payload(&res));
        }
    }
}

fn result_has_no_payload(res: &serde_json::Value) -> bool {
    res["data"].get("paymentSignature").is_none() && res["data"].get("authToken").is_none()
}

/// Rules 3, 4, 5, 7 x402 release-bound matrix:
/// On both x402 tools:
/// 1. Crossing `send_by_ms` before child consumption withholds payload/JWT with
///    `network.mainnet_authorization_refused`, runs `PayloadReleaseRefused`
///    cleanup, retains the exposed obligation, and makes zero ledger RPCs after
///    exposure.
/// 2. Crossing `send_by_ms` at final handoff AFTER child consumption / terminal
///    approval withholds payload/JWT with `network.mainnet_authorization_refused`,
///    leaves consumed/used records intact (no child invalidation), retains the
///    exposed obligation, and makes zero ledger RPCs after exposure.
/// 3. A wall-clock failure at release preserves `wallet.clock_error`.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn x402_release_send_by_withholds_payload() {
    for authenticated in [false, true] {
        // 1. Before child consumption: advance the clock to `send_by_ms` strictly on
        //    MCP release check #1 (clock call #2 after `x402_submit` is persisted
        //    `open` on disk: call #1 is `exact.rs`'s pre-return check which succeeds,
        //    call #2 is MCP's `enforce_x402_release_send_by` before child consumption).
        //    Deleting MCP's pre-consume check causes child consumption to proceed and fails this case.
        {
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let state_path = run.f.server.window_store.path().to_path_buf();
            let calls_after_child = Arc::new(AtomicUsize::new(0));
            let calls_hook = Arc::clone(&calls_after_child);
            let _clock = stellar_agent_core::timefmt::test_clock::install(Arc::new(
                stellar_agent_core::timefmt::MockClock::new(move || {
                    let child_open = std::fs::read(&state_path)
                        .ok()
                        .filter(|b| b.len() > 32)
                        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b[32..]).ok())
                        .and_then(|s| s["authorizations"].as_array().cloned())
                        .is_some_and(|rows| {
                            rows.iter()
                                .any(|r| r["domain"] == "x402_submit" && r["state"] == "open")
                        });
                    if child_open && calls_hook.fetch_add(1, Ordering::SeqCst) + 1 >= 2 {
                        Ok(base_ms + 30_000)
                    } else {
                        Ok(base_ms)
                    }
                }),
            ));
            let res = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            drop(_clock);
            assert_eq!(res["ok"], false, "auth={authenticated} pre-consume: {res}");
            assert_eq!(
                res["error"]["code"], "network.mainnet_authorization_refused",
                "auth={authenticated} pre-consume: {res}"
            );
            assert!(
                res["error"]["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("at payload release"),
                "auth={authenticated}: must trip MCP pre-consume release check, not exact.rs: {res}"
            );
            assert!(
                calls_after_child.load(Ordering::SeqCst) >= 2,
                "auth={authenticated}: MCP release check #1 clock read must have executed"
            );
            assert!(result_has_no_payload(&res));
            assert_eq!(
                run.control.count("getLatestLedger"),
                2,
                "zero ledger RPC after exposure"
            );
            assert!(
                audit_rows(&run.f)
                    .iter()
                    .any(|row| row["kind"] == "x402_authorization_withheld"),
                "withheld audit row recorded"
            );
            let soroban = records(&run.f, "soroban");
            assert_eq!(soroban.len(), 1);
            let soroban_id = soroban[0]["id"].as_str().unwrap();
            assert!(!soroban_id.is_empty());
            assert_eq!(
                soroban[0]["state"], "used",
                "exposed obligation {soroban_id} retained"
            );
            let child = records(&run.f, "x402_submit");
            assert_eq!(child.len(), 1);
            let child_id = child[0]["id"].as_str().unwrap();
            assert!(!child_id.is_empty() && child_id != soroban_id);
            assert_eq!(
                child[0]["state"], "invalidated",
                "auth={authenticated}: child {child_id} invalidated unconsumed before consume"
            );
            assert_eq!(
                child[0]["invalidation"], "payload_release_refused",
                "auth={authenticated}: child {child_id} invalidated at payload_release_refused: {child:?}"
            );
        }

        // 2. Final handoff after terminal approval work: approve under RequireApproval,
        // advance clock past send_by_ms right after child consumption commits,
        // proving final handoff withholds without invalidating consumed records
        // and with zero ledger RPC after exposure.
        {
            let run = Run::with(|raw| {
                require_approval_rules(
                    &authenticated_policy(&raw),
                    &[TOOL, "stellar_x402_create_payment"],
                    600,
                )
            })
            .await;
            let prepared = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            assert_eq!(prepared["ok"], true, "{prepared}");
            let nonce = prepared["data"]["approval"]["approval_nonce"]
                .as_str()
                .unwrap()
                .to_owned();
            let entry = stored_approval(&run.f, &nonce).unwrap();
            let approval = (nonce, run.f.attest(&entry));
            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap() + 5_000;
            let clock = Arc::new(stellar_agent_network::clock::set_now_ms_for_test(base_ms));
            let signed_sim_seen = Arc::new(AtomicBool::new(false));
            let sim_count = Arc::new(AtomicUsize::new(0));
            let sim_count_hook = Arc::clone(&sim_count);
            let sim_seen_hook = Arc::clone(&signed_sim_seen);
            run.control.on_request(move |method| {
                if method == "simulateTransaction"
                    && sim_count_hook.fetch_add(1, Ordering::SeqCst) + 1 == 2
                {
                    sim_seen_hook.store(true, Ordering::SeqCst);
                }
            });
            // Hook `get_secret` on the policy window HMAC key so the clock advances inside
            // `consume_soroban_submit` (3rd window-key read after signed sim; reads 1-2
            // belong to `mint_soroban_submit`'s load+save), AFTER release check #1
            // already passed. Because `base_ms + 30_000 < authorization.expires_at_ms()`
            // (`base_ms + 60_000`), child consumption and terminal approval tombstone both
            // commit, and release check #2 at final handoff then withholds the payload.
            let win_key = run.f.server.profile.policy_window_state_key_id.clone();
            let after_sim = Arc::clone(&signed_sim_seen);
            let reads_after_sim = Arc::new(AtomicUsize::new(0));
            let clock_hook = Arc::downgrade(&clock);
            let _read_hook = install_keyring_after_get_hook(
                &win_key.service,
                &win_key.account,
                Arc::new(move || {
                    if after_sim.load(Ordering::SeqCst)
                        && reads_after_sim.fetch_add(1, Ordering::SeqCst) + 1 == 3
                        && let Some(c) = clock_hook.upgrade()
                    {
                        c.set(base_ms + 30_000);
                    }
                }),
            );
            let res = call_muxed(
                &run,
                authenticated,
                run.args(HOME, Some((&approval.0, &approval.1))),
            )
            .await;
            assert_eq!(
                res["ok"], false,
                "auth={authenticated} final handoff: {res}"
            );
            assert_eq!(
                res["error"]["code"], "network.mainnet_authorization_refused",
                "auth={authenticated} final handoff: {res}"
            );
            assert!(result_has_no_payload(&res));
            assert!(
                res["error"]["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("at payload release"),
                "auth={authenticated}: final handoff renders payload release stage: {res}"
            );
            assert_eq!(run.control.count("getLatestLedger"), 2);
            let soroban = records(&run.f, "soroban");
            assert_eq!(soroban.len(), 1);
            let soroban_id = soroban[0]["id"].as_str().unwrap();
            assert!(!soroban_id.is_empty());
            assert_eq!(
                soroban[0]["state"], "used",
                "auth={authenticated}: final handoff must retain used soroban record {soroban_id}"
            );
            let child = records(&run.f, "x402_submit");
            assert_eq!(child.len(), 1);
            let child_id = child[0]["id"].as_str().unwrap();
            assert!(!child_id.is_empty() && child_id != soroban_id);
            assert_eq!(
                child[0]["state"], "used",
                "auth={authenticated}: final handoff must retain consumed child record {child_id}"
            );
            assert!(
                audit_rows(&run.f)
                    .iter()
                    .any(|row| row["kind"] == "x402_authorization_withheld"),
                "withheld audit row recorded"
            );
        }

        // 3. Wall-clock error at MCP release check #1 preserves `wallet.clock_error`.
        {
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let state_path = run.f.server.window_store.path().to_path_buf();
            // After `x402_submit` is persisted `open` on disk:
            //   1) `exact.rs` pre-return release check (succeeds),
            //   2) MCP release check #1 before child consumption (fails clock).
            // Failing strictly on call #2 exercises MCP release check #1 while
            // letting withheld audit/operation cleanup succeed cleanly.
            let calls_after_child = Arc::new(AtomicUsize::new(0));
            let _clock = stellar_agent_core::timefmt::test_clock::install(Arc::new(
                stellar_agent_core::timefmt::MockClock::new(move || {
                    let child_open = std::fs::read(&state_path)
                        .ok()
                        .filter(|b| b.len() > 32)
                        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b[32..]).ok())
                        .and_then(|s| s["authorizations"].as_array().cloned())
                        .is_some_and(|rows| {
                            rows.iter()
                                .any(|r| r["domain"] == "x402_submit" && r["state"] == "open")
                        });
                    if child_open && calls_after_child.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
                        Err(
                            stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                                detail: "release clock unavailable".into(),
                                source: None,
                            },
                        )
                    } else {
                        Ok(base_ms)
                    }
                }),
            ));
            let res = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            drop(_clock);
            assert_eq!(
                res["ok"], false,
                "auth={authenticated} release clock: {res}"
            );
            assert_eq!(
                res["error"]["code"], "wallet.clock_error",
                "auth={authenticated} release clock: {res}"
            );
            assert!(
                res["error"]["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("at payload release"),
                "auth={authenticated} release clock: {res}"
            );
            assert!(result_has_no_payload(&res));
            let soroban = records(&run.f, "soroban");
            assert_eq!(soroban.len(), 1);
            let soroban_id = soroban[0]["id"].as_str().unwrap();
            assert!(!soroban_id.is_empty());
            assert_eq!(soroban[0]["state"], "used");
            let child = records(&run.f, "x402_submit");
            assert_eq!(child.len(), 1);
            let child_id = child[0]["id"].as_str().unwrap();
            assert!(!child_id.is_empty() && child_id != soroban_id);
            assert_eq!(child[0]["state"], "invalidated");
            assert_eq!(child[0]["invalidation"], "payload_release_refused");
        }
    }
}

fn install_keyring_after_get_hook(
    service: &str,
    account: &str,
    hook: Arc<dyn Fn() + Send + Sync>,
) -> stellar_agent_test_support::keyring_mock::DefaultStoreGuard {
    struct AfterGetStore {
        inner: Arc<keyring_core::CredentialStore>,
        service: String,
        account: String,
        hook: Arc<dyn Fn() + Send + Sync>,
    }

    impl std::fmt::Debug for AfterGetStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("AfterGetStore").finish_non_exhaustive()
        }
    }

    impl keyring_core::api::CredentialStoreApi for AfterGetStore {
        fn vendor(&self) -> String {
            self.inner.vendor()
        }

        fn id(&self) -> String {
            self.inner.id()
        }

        fn build(
            &self,
            service: &str,
            user: &str,
            modifiers: Option<&std::collections::HashMap<&str, &str>>,
        ) -> keyring_core::Result<keyring_core::Entry> {
            let entry = self.inner.build(service, user, modifiers)?;
            if service != self.service || user != self.account {
                return Ok(entry);
            }
            Ok(keyring_core::Entry::new_with_credential(Arc::new(
                AfterGetCred {
                    entry,
                    hook: Arc::clone(&self.hook),
                },
            )))
        }

        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    struct AfterGetCred {
        entry: keyring_core::Entry,
        hook: Arc<dyn Fn() + Send + Sync>,
    }

    impl std::fmt::Debug for AfterGetCred {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("AfterGetCred").finish_non_exhaustive()
        }
    }

    impl keyring_core::api::CredentialApi for AfterGetCred {
        fn set_secret(&self, secret: &[u8]) -> keyring_core::Result<()> {
            self.entry.set_secret(secret)
        }

        fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
            let secret = self.entry.get_secret()?;
            (self.hook)();
            Ok(secret)
        }

        fn delete_credential(&self) -> keyring_core::Result<()> {
            self.entry.delete_credential()
        }

        fn get_credential(
            &self,
        ) -> keyring_core::Result<Option<Arc<keyring_core::api::Credential>>> {
            Ok(None)
        }

        fn get_specifiers(&self) -> Option<(String, String)> {
            self.entry.get_specifiers()
        }

        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    stellar_agent_test_support::keyring_mock::DefaultStoreGuard::install(Arc::new(AfterGetStore {
        inner: keyring_core::get_default_store().expect("fixture store installed"),
        service: service.to_owned(),
        account: account.to_owned(),
        hook,
    }))
}

/// When the first signed `simulateTransaction` returns busy (`-32004`) and the
/// wall clock crosses the unchanged persisted `send_by_ms` during the busy
/// response/backoff while the monotonic submit timeout remains open, no second
/// signed request is sent, the tool refuses with
/// `network.mainnet_authorization_refused`, and all exposed obligations stay
/// retained (used `soroban` record, `sent_outcome_unknown` operation attempt
/// with persisted `send_by_ms`, authorized+withheld audit rows, and confirmed
/// window holds). An in-budget busy retry proceeds to the second signed request
/// and succeeds.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn x402_signed_simulation_busy_retry_cutoff_retains_exposed_obligations() {
    use std::sync::atomic::AtomicU64;

    for authenticated in [false, true] {
        // 1. Busy cutoff: wall clock crosses persisted send_by_ms on signed sim #1.
        {
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let clock_ms = Arc::new(AtomicU64::new(base_ms));
            let clock_read = Arc::clone(&clock_ms);
            let _clock = stellar_agent_core::timefmt::test_clock::install(Arc::new(
                stellar_agent_core::timefmt::MockClock::new(move || {
                    Ok(clock_read.load(Ordering::SeqCst))
                }),
            ));
            run.control
                .resimulation_busy_remaining
                .store(1, Ordering::SeqCst);
            let sims = Arc::new(AtomicUsize::new(0));
            let sims_hook = Arc::clone(&sims);
            let clock_bump = Arc::clone(&clock_ms);
            run.control.on_request(move |method| {
                if method == "simulateTransaction"
                    && sims_hook.fetch_add(1, Ordering::SeqCst) + 1 == 2
                {
                    clock_bump.store(base_ms + 30_000, Ordering::SeqCst);
                }
            });
            let args = run.args(HOME, None);
            let bid = args.business_id.clone().unwrap();
            let res = call_muxed(&run, authenticated, args).await;
            drop(_clock);

            assert_eq!(res["ok"], false, "auth={authenticated} busy cutoff: {res}");
            assert_eq!(
                res["error"]["code"], "network.mainnet_authorization_refused",
                "auth={authenticated} busy cutoff: {res}"
            );
            assert!(result_has_no_payload(&res));
            assert_eq!(
                run.control.signed_expiration_ledgers().len(),
                1,
                "auth={authenticated}: no second signed simulation may be sent"
            );
            assert_eq!(
                run.control.count("simulateTransaction"),
                2,
                "auth={authenticated}: 1 unsigned + 1 signed simulation only"
            );
            let soroban = records(&run.f, "soroban");
            assert_eq!(soroban.len(), 1);
            assert_eq!(
                soroban[0]["state"], "used",
                "auth={authenticated}: exposed soroban obligation retained"
            );
            assert!(
                records(&run.f, "x402_submit").is_empty(),
                "auth={authenticated}: no child minted after cut-off signed simulation"
            );
            let state = ledger(&run.f).unwrap();
            let op = state["operations"]["records"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["business_id"] == bid)
                .expect("operation record retained");
            assert_eq!(
                op["state"], "sent_outcome_unknown",
                "auth={authenticated}: exposed attempt retained: {op}"
            );
            assert_eq!(op["attempts"].as_array().unwrap().len(), 1);
            assert_eq!(
                op["attempts"][0]["send_by_ms"].as_u64(),
                Some(base_ms + 30_000),
                "auth={authenticated}: persisted send_by_ms unchanged: {op}"
            );
            assert!(op["attempts"][0]["exposure"].is_object());
            assert!(
                state["entries"].as_array().is_some_and(|e| !e.is_empty())
                    || state["holds"].as_array().is_some_and(|h| !h.is_empty()),
                "auth={authenticated}: exposed spend/hold state retained: {state}"
            );
            let rows = audit_rows(&run.f);
            assert!(
                rows.iter()
                    .any(|row| row["kind"] == "x402_payment_authorized"),
                "auth={authenticated}: authorized audit row retained"
            );
            assert!(
                rows.iter()
                    .any(|row| row["kind"] == "x402_authorization_withheld"),
                "auth={authenticated}: withheld audit row recorded"
            );
        }

        // 2. Control: wall clock stays 1 ms before send_by_ms on busy signed sim #1;
        //    retry proceeds to signed sim #2 and succeeds.
        {
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let clock_ms = Arc::new(AtomicU64::new(base_ms));
            let clock_read = Arc::clone(&clock_ms);
            let _clock = stellar_agent_core::timefmt::test_clock::install(Arc::new(
                stellar_agent_core::timefmt::MockClock::new(move || {
                    Ok(clock_read.load(Ordering::SeqCst))
                }),
            ));
            run.control
                .resimulation_busy_remaining
                .store(1, Ordering::SeqCst);
            let sims = Arc::new(AtomicUsize::new(0));
            let sims_hook = Arc::clone(&sims);
            let clock_bump = Arc::clone(&clock_ms);
            run.control.on_request(move |method| {
                if method == "simulateTransaction"
                    && sims_hook.fetch_add(1, Ordering::SeqCst) + 1 == 2
                {
                    clock_bump.store(base_ms + 29_999, Ordering::SeqCst);
                }
            });
            let res = call_muxed(&run, authenticated, run.args(HOME, None)).await;
            drop(_clock);
            assert_eq!(res["ok"], true, "auth={authenticated} busy control: {res}");
            assert_eq!(
                run.control.signed_expiration_ledgers().len(),
                2,
                "auth={authenticated}: in-budget busy retry sends second signed request"
            );
        }
    }
}

/// A slow persistence callback (`before_sign_with_bound`) that exhausts either
/// the wall-clock `send_by_ms` or the original monotonic preparation deadline
/// refuses immediately before signing with
/// `network.mainnet_authorization_refused`, zero signatures (`seed_reads == 0`),
/// zero signed re-simulations, unconsumed invalidation of the minted `soroban`
/// record (`sign_refused`), zero live reservations, and the committed attempt
/// transitioned to `not_sent`.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn x402_slow_persistence_callback_refuses_before_signing() {
    use std::sync::atomic::AtomicU64;
    use std::time::Duration;

    for authenticated in [false, true] {
        for mode in ["wall_clock_send_by", "monotonic_prep_deadline"] {
            let run = Run::build(|raw| authenticated_policy(&raw)).await;
            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let clock_ms = Arc::new(AtomicU64::new(base_ms));
            let clock_read = Arc::clone(&clock_ms);
            let _clock = stellar_agent_core::timefmt::test_clock::install(Arc::new(
                stellar_agent_core::timefmt::MockClock::new(move || {
                    Ok(clock_read.load(Ordering::SeqCst))
                }),
            ));
            let _budget = (mode == "monotonic_prep_deadline").then(|| {
                stellar_agent_network::operational::set_readiness_budget_for_test(
                    Duration::from_millis(1_500),
                )
            });

            // Trigger strictly inside `before_sign_with_bound` (`begin_attempt`):
            // when the window-store key is read while a `minted` `soroban`
            // authorization is already persisted on disk.
            let state_path = run.f.server.window_store.path().to_path_buf();
            let triggered = Arc::new(AtomicBool::new(false));
            let trig_hook = Arc::clone(&triggered);
            let clock_bump = Arc::clone(&clock_ms);
            observe(&run.f.on_window_key_read, move || {
                let Ok(bytes) = std::fs::read(&state_path) else {
                    return;
                };
                if bytes.len() <= 32 {
                    return;
                }
                let Ok(state) = serde_json::from_slice::<serde_json::Value>(&bytes[32..]) else {
                    return;
                };
                let has_minted_soroban = state["authorizations"].as_array().is_some_and(|rows| {
                    rows.iter()
                        .any(|r| r["domain"] == "soroban" && r["state"] == "open")
                });
                if has_minted_soroban
                    && trig_hook
                        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                {
                    if mode == "wall_clock_send_by" {
                        clock_bump.store(base_ms + 30_000, Ordering::SeqCst);
                    } else {
                        std::thread::sleep(Duration::from_millis(1_600));
                    }
                }
            });

            let args = run.args(HOME, None);
            let bid = args.business_id.clone().unwrap();
            let res = call_muxed(&run, authenticated, args).await;
            *run.f.on_window_key_read.lock().unwrap() = None;
            drop(_budget);
            drop(_clock);

            assert!(
                triggered.load(Ordering::SeqCst),
                "auth={authenticated} {mode}: hook must have fired inside before_sign_with_bound"
            );
            assert_eq!(res["ok"], false, "auth={authenticated} {mode}: {res}");
            assert_eq!(
                res["error"]["code"], "network.mainnet_authorization_refused",
                "auth={authenticated} {mode}: {res}"
            );
            assert!(result_has_no_payload(&res));
            assert_eq!(
                run.f.seed_reads.load(Ordering::SeqCst),
                0,
                "auth={authenticated} {mode}: zero signatures"
            );
            assert!(
                run.control.signed_expiration_ledgers().is_empty(),
                "auth={authenticated} {mode}: zero signed simulations"
            );
            let soroban = records(&run.f, "soroban");
            assert_eq!(soroban.len(), 1, "auth={authenticated} {mode}: {soroban:?}");
            assert_eq!(
                soroban[0]["state"], "invalidated",
                "auth={authenticated} {mode}: minted soroban invalidated unconsumed: {soroban:?}"
            );
            assert_eq!(
                soroban[0]["invalidation"], "sign_refused",
                "auth={authenticated} {mode}: invalidation stage: {soroban:?}"
            );
            let state = ledger(&run.f).unwrap();
            assert!(
                state["holds"].as_array().is_none_or(Vec::is_empty),
                "auth={authenticated} {mode}: unconsumed holds cleaned up: {state}"
            );
            let op = state["operations"]["records"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["business_id"] == bid)
                .expect("committed operation record present");
            assert_eq!(
                op["attempts"].as_array().unwrap().len(),
                1,
                "auth={authenticated} {mode}: before_sign committed attempt 1: {op}"
            );
            assert_eq!(
                op["state"], "not_sent",
                "auth={authenticated} {mode}: committed attempt ended not_sent: {op}"
            );
            assert!(
                op["attempts"][0]["exposure"].is_null(),
                "auth={authenticated} {mode}: zero exposure: {op}"
            );
        }
    }
}

/// Mainnet x402 create and authenticated payment thread one lazily started
/// early deadline through W-payee eligibility, payer preparation
/// (`x402_payer_view`), and execution entry (`create_payment_with_timeout` /
/// `check_x402_entry_ready`). Delays that fit individually under the budget
/// refuse when their cumulative span crosses the shared deadline (both across
/// W + payer and across W + payer + execution entry), while a fast control
/// succeeds.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn x402_mainnet_early_deadline_accumulates_across_w_payer_and_entry() {
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    let (w_payee, _) = muxed_payee(true, 42);
    let build_policy = |raw: &str| {
        let policy = muxed_policy(raw, &w_payee, true);
        let mut doc = policy.parse::<toml_edit::DocumentMut>().unwrap();
        for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
            if rule["match"]["tool"]
                .as_str()
                .unwrap()
                .starts_with("stellar_x402_")
            {
                rule["decision"] = toml_edit::value("allow");
                rule.remove("ttl_secs");
                rule.remove("reason");
                let criteria = rule["criteria"].as_array_mut().unwrap();
                criteria.push(
                    "{ kind = \"minimum_reserve\", margin_stroops = 0 }"
                        .parse::<toml_edit::Value>()
                        .unwrap(),
                );
            }
        }
        doc.to_string()
    };

    for authenticated in [false, true] {
        // 1. W `getNetwork` (300 ms) and payer `getLedgerEntries` (at most 9750 ms) fit alone
        //    under 10 s, while releasing at 10050 ms from W crosses the shared deadline.
        {
            let run = Run::build(|raw| build_policy(&raw)).await;
            run.control.protocol.store(30, Ordering::SeqCst);
            run.oracle_control.protocol.store(30, Ordering::SeqCst);
            let budget = Duration::from_secs(10);
            let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(budget);
            let ctrl = Arc::clone(&run.control);
            let net_calls = Arc::new(AtomicUsize::new(0));
            run.control.on_request(move |method| {
                if method == "getNetwork" {
                    let n = net_calls.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        ctrl.network_delay_ms.store(300, Ordering::SeqCst);
                        *ctrl.hold_until.lock().unwrap() = Some((
                            "getLedgerEntries",
                            Instant::now() + budget + Duration::from_millis(50),
                        ));
                    } else {
                        ctrl.network_delay_ms.store(0, Ordering::SeqCst);
                    }
                }
            });
            let mut req = run.f.requirements();
            req.pay_to = w_payee.clone();
            let mut args = run.args(HOME, None);
            args.payment_required = serde_json::to_string(&req).unwrap();
            stellar_agent_network::client::take_identity_deadlines_for_test();
            let res = call_muxed(&run, authenticated, args).await;
            drop(_budget);
            let deadlines = stellar_agent_network::client::take_identity_deadlines_for_test();
            assert_eq!(
                deadlines.len(),
                2,
                "auth={authenticated}: W and payer probes"
            );
            assert!(
                deadlines.iter().all(|deadline| *deadline == deadlines[0]),
                "auth={authenticated}: W and payer must share one deadline: {deadlines:?}"
            );
            assert_eq!(
                res["ok"],
                false,
                "auth={authenticated} W+payer methods={:?}: {res}",
                run.control.methods()
            );
            assert_eq!(
                res["error"]["code"],
                "network.endpoint_not_ready",
                "auth={authenticated} W+payer methods={:?}: {res}",
                run.control.methods()
            );
            assert_eq!(run.control.count("getHealth"), 1);
            assert_eq!(run.control.count("getLedgerEntries"), 1);
            assert_eq!(run.control.count("simulateTransaction"), 0);
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
            assert!(run.double.control.served.lock().unwrap().is_empty());
        }

        // 2. W `getNetwork` (250 ms), payer `getLedgerEntries` (250 ms), and entry `getHealth`
        //    (at most 9550 ms) fit alone under 10 s, while releasing at 10050 ms from W crosses
        //    the shared deadline.
        {
            let run = Run::build(|raw| build_policy(&raw)).await;
            run.control.protocol.store(30, Ordering::SeqCst);
            run.oracle_control.protocol.store(30, Ordering::SeqCst);
            let budget = Duration::from_secs(10);
            let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(budget);
            let ctrl = Arc::clone(&run.control);
            let first_network = Arc::new(OnceLock::new());
            let net_calls = Arc::new(AtomicUsize::new(0));
            let health_calls = Arc::new(AtomicUsize::new(0));
            let ledger_calls = Arc::new(AtomicUsize::new(0));
            run.control.on_request(move |method| match method {
                "getNetwork" => {
                    let n = net_calls.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        let _ = first_network.set(Instant::now());
                        ctrl.network_delay_ms.store(250, Ordering::SeqCst);
                    } else {
                        ctrl.network_delay_ms.store(0, Ordering::SeqCst);
                    }
                }
                "getLedgerEntries" => {
                    let n = ledger_calls.fetch_add(1, Ordering::SeqCst) + 1;
                    ctrl.ledger_entries_delay_ms
                        .store(if n == 1 { 250 } else { 0 }, Ordering::SeqCst);
                }
                "getHealth" => {
                    let n = health_calls.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 2 {
                        let started = *first_network.get().unwrap();
                        *ctrl.hold_until.lock().unwrap() =
                            Some(("getHealth", started + budget + Duration::from_millis(50)));
                    }
                }
                _ => {}
            });
            let mut req = run.f.requirements();
            req.pay_to = w_payee.clone();
            let mut args = run.args(HOME, None);
            args.payment_required = serde_json::to_string(&req).unwrap();
            stellar_agent_network::client::take_identity_deadlines_for_test();
            let res = call_muxed(&run, authenticated, args).await;
            drop(_budget);
            let deadlines = stellar_agent_network::client::take_identity_deadlines_for_test();
            assert_eq!(
                deadlines.len(),
                3,
                "auth={authenticated}: W, payer and entry probes"
            );
            assert!(
                deadlines.iter().all(|deadline| *deadline == deadlines[0]),
                "auth={authenticated}: W, payer and entry must share one deadline: {deadlines:?}"
            );
            assert_eq!(
                res["ok"],
                false,
                "auth={authenticated} W+payer+entry methods={:?}: {res}",
                run.control.methods()
            );
            assert_eq!(
                res["error"]["code"],
                "network.endpoint_not_ready",
                "auth={authenticated} W+payer+entry methods={:?}: {res}",
                run.control.methods()
            );
            assert_eq!(run.control.count("getHealth"), 2);
            assert_eq!(
                run.control.count("getLedgerEntries"),
                1,
                "auth={authenticated}: W and payer preparation both completed before entry failed (methods={:?})",
                run.control.methods()
            );
            assert_eq!(run.control.count("simulateTransaction"), 0);
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
            assert!(run.double.control.served.lock().unwrap().is_empty());
        }

        // 3. Control: fast delays (20 ms each) and local work fit within a 10 s budget and succeed.
        {
            let run = Run::build(|raw| build_policy(&raw)).await;
            run.control.protocol.store(30, Ordering::SeqCst);
            run.oracle_control.protocol.store(30, Ordering::SeqCst);
            let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
                Duration::from_secs(10),
            );
            run.control.network_delay_ms.store(20, Ordering::SeqCst);
            run.control.health_delay_ms.store(20, Ordering::SeqCst);
            run.control
                .ledger_entries_delay_ms
                .store(20, Ordering::SeqCst);
            let mut req = run.f.requirements();
            req.pay_to = w_payee.clone();
            let mut args = run.args(HOME, None);
            args.payment_required = serde_json::to_string(&req).unwrap();
            let res = call_muxed(&run, authenticated, args).await;
            drop(_budget);
            assert_eq!(res["ok"], true, "auth={authenticated} control: {res}");
            assert_eq!(run.control.count("getLedgerEntries"), 2);
            assert_eq!(run.control.count("simulateTransaction"), 2);
        }
    }
}
