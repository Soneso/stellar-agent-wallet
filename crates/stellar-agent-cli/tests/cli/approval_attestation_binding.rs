//! The approve binary binds attestations to the selected profile and network
//! and reports approval refusals without persisting consent.
//!
//! On mainnet the binary refuses `--yes` before the approval store is
//! opened. Without it, with the owner-signed policy in place, the approval
//! reaches the browser boundary and, with no browser, refuses with
//! `approval.presence_browser_required`: terminal input is no consent.
//! Either way the pending file stays byte-identical.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serial_test::serial;
use std::sync::Arc;
use stellar_agent_core::{
    approval::{
        AttestationBinding, DEFAULT_TTL_MS, PendingApproval, PendingApprovalStore, envelope_sha256,
        process_uid_for_attestation, verify_attestation,
    },
    profile::{
        loader::save_new_to_dir,
        schema::{KeyringEntryRef, Profile},
    },
};
use stellar_agent_test_support::source_order::assert_called_between;
use stellar_xdr::{
    Asset, Limits, Memo, MuxedAccount, Operation, OperationBody, PaymentOp, Preconditions,
    SequenceNumber, Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope,
    Uint256, VecM, WriteXdr,
};

const SIGNER: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

#[derive(Clone, Copy)]
enum ApprovalCase {
    Attest,
    Trustline,
    UnknownNonce,
    ClosedStdin,
}

fn approve_binary_case(mainnet: bool, case: ApprovalCase) {
    let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let home = dir.path();
    let name = if mainnet {
        "treasury-mainnet"
    } else {
        "testnet-operator"
    };
    let signer = KeyringEntryRef::default_signer(name);
    let nonce_ref = KeyringEntryRef::default_nonce(name);
    let rpc_url = "https://approval-rpc.example:8443/private";
    let builder = if mainnet {
        Profile::builder_mainnet_named(
            name,
            rpc_url,
            &signer.service,
            SIGNER,
            &nonce_ref.service,
            &nonce_ref.account,
        )
    } else {
        Profile::builder_testnet_named(
            name,
            &signer.service,
            SIGNER,
            &nonce_ref.service,
            &nonce_ref.account,
        )
        .rpc_url(rpc_url)
    };
    let builder = builder.audit_log_path(home.join("audit").join("approval.jsonl"));
    let mut profile = if mainnet {
        let mut profile = builder.build();
        stellar_agent_core::approval::protected_fixtures::set_fixture_oracle(&mut profile);
        profile
    } else {
        builder.with_noop_engine().build()
    };
    profile.attestation_key_id = KeyringEntryRef::default_attestation_key(name);
    save_new_to_dir(name, &profile, &home.join("profiles")).unwrap();
    let protection_key = [7_u8; 32];
    let store: Arc<keyring_core::CredentialStore> =
        Arc::new(stellar_agent_headless_keyring::store::HeadlessStore::new(
            home.join("headless-keyring").join("store.keyring"),
            stellar_agent_headless_keyring::crypto::ProtectionMode::EnvKey(Arc::new(
                zeroize::Zeroizing::new(protection_key),
            )),
        ));
    keyring_core::set_default_store(store);
    let key = [0x42; 32];
    keyring_core::Entry::new(
        &profile.attestation_key_id.service,
        &profile.attestation_key_id.account,
    )
    .unwrap()
    .set_password(&URL_SAFE_NO_PAD.encode(key))
    .unwrap();
    // `approve --id` writes its consent row before it persists the approval,
    // so the profile's audit key must be present.
    keyring_core::Entry::new(
        &profile.audit_log_hash_chain_key_id.service,
        &profile.audit_log_hash_chain_key_id.account,
    )
    .unwrap()
    .set_password(&URL_SAFE_NO_PAD.encode([0x24_u8; 32]))
    .unwrap();
    if mainnet {
        crate::presence::sign_presence_policy(home, name, &profile);
    }
    let transaction_source = MuxedAccount::Ed25519(Uint256([2; 32]));
    let operation_source = MuxedAccount::Ed25519(Uint256([3; 32]));
    let operation_source_strkey = stellar_strkey::ed25519::PublicKey([3; 32]).to_string();
    let destination = MuxedAccount::Ed25519(Uint256([4; 32]));
    let destination_strkey = stellar_strkey::ed25519::PublicKey([4; 32]).to_string();
    let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: transaction_source,
            fee: 100,
            seq_num: SequenceNumber(1),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![Operation {
                source_account: Some(operation_source),
                body: if matches!(case, ApprovalCase::Trustline) {
                    OperationBody::ChangeTrust(stellar_xdr::ChangeTrustOp {
                        line: stellar_xdr::ChangeTrustAsset::CreditAlphanum4(
                            stellar_xdr::AlphaNum4 {
                                asset_code: stellar_xdr::AssetCode4(*b"USDC"),
                                issuer: stellar_xdr::AccountId(
                                    stellar_xdr::PublicKey::PublicKeyTypeEd25519(Uint256([4; 32])),
                                ),
                            },
                        ),
                        limit: i64::MAX,
                    })
                } else {
                    OperationBody::Payment(PaymentOp {
                        destination,
                        asset: Asset::Native,
                        amount: 1_000_000,
                    })
                },
            }]
            .try_into()
            .unwrap(),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    })
    .to_xdr_base64(Limits::none())
    .unwrap();
    let uid = process_uid_for_attestation().unwrap();
    let mut entry = PendingApproval::new_payment_pending(
        envelope.clone(),
        envelope.as_bytes(),
        destination_strkey.to_string(),
        1_000_000,
        "XLM".to_owned(),
        None,
        100,
        1,
        uid.clone(),
        DEFAULT_TTL_MS,
    )
    .unwrap();
    if matches!(case, ApprovalCase::Trustline) {
        entry = PendingApproval::new_trustline_pending(
            envelope.clone(),
            envelope.as_bytes(),
            operation_source_strkey.to_string(),
            "USDC".to_owned(),
            destination_strkey.to_string(),
            None,
            100,
            1,
            uid.clone(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
    }
    entry.approval_nonce = format!("-{}", &entry.approval_nonce[1..]);
    if mainnet {
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home);
        crate::approval_fixture::initialize_consent_scope(&profile, name);
        crate::approval_fixture::open_record(name, &profile, &entry);
    }
    let log_before = std::fs::read(&profile.audit_log_path).ok();
    let nonce = entry.approval_nonce.clone();
    let mut approvals =
        PendingApprovalStore::open(home.join("approvals").join(format!("{name}.toml"))).unwrap();
    approvals
        .insert(entry, stellar_agent_core::timefmt::now_unix_ms().unwrap())
        .unwrap();
    drop(approvals);
    let pending_path = home.join("approvals").join(format!("{name}.toml"));
    let pending_before = std::fs::read(&pending_path).unwrap();
    let requested_nonce = if matches!(case, ApprovalCase::UnknownNonce) {
        "AAAAAAAAAAAAAAAAAAAAAA"
    } else {
        &nonce
    };
    let mut command = stellar_agent_test_support::cli_child::cli_command(
        env!("CARGO_BIN_EXE_stellar-agent"),
        home,
    )
    .expect("isolated CLI child");
    command.args(["approve", "--id", requested_nonce, "--profile", name]);
    if !matches!(case, ApprovalCase::ClosedStdin) {
        command.arg("--yes");
    }
    let output = command
        .stdin(std::process::Stdio::null())
        .env("STELLAR_AGENT_HOME", home)
        .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
        .env(
            "STELLAR_AGENT_HEADLESS_KEYRING_KEY",
            URL_SAFE_NO_PAD.encode(protection_key),
        )
        .env(crate::presence::NO_BROWSER_ENV, "1")
        .env_remove("STELLAR_AGENT_PROFILE")
        .output()
        .expect("approve binary runs");
    let stderr = String::from_utf8(output.stderr).unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let expected_code = match (mainnet, case) {
        (true, ApprovalCase::Attest | ApprovalCase::Trustline | ApprovalCase::UnknownNonce) => {
            Some("approve.yes_refused_on_mainnet")
        }
        (true, ApprovalCase::ClosedStdin) => Some("approval.presence_browser_required"),
        (false, ApprovalCase::UnknownNonce) => Some("approval.not_found"),
        (false, ApprovalCase::ClosedStdin) => Some("approval.denied"),
        (false, ApprovalCase::Attest | ApprovalCase::Trustline) => None,
    };
    if let Some(expected_code) = expected_code {
        assert_eq!(
            output.status.code(),
            Some(1),
            "stdout={stdout}; stderr={stderr}"
        );
        let json: serde_json::Value = serde_json::from_str(&stdout).expect("JSON envelope");
        assert_eq!(json["error"]["code"], expected_code, "{stdout}");
        let approvals =
            PendingApprovalStore::open(home.join("approvals").join(format!("{name}.toml")))
                .expect("read pending approval");
        let pending = approvals.get(&nonce).expect("entry remains pending");
        assert!(pending.attestation_blob_b64.is_none());
        assert_eq!(
            std::fs::read(&profile.audit_log_path).ok(),
            log_before,
            "the refusal writes no audit row"
        );
        if mainnet {
            assert_eq!(
                std::fs::read(&pending_path).unwrap(),
                pending_before,
                "the mainnet refusal leaves the pending file untouched"
            );
        }
        return;
    }
    assert!(output.status.success(), "stdout={stdout}; stderr={stderr}");
    for row in [
        format!("  Profile:           {name}"),
        format!("  Network:           {}", profile.chain_id.caip2_str()),
        "  Endpoint:          https://approval-rpc.example:8443".to_owned(),
        format!("  Signer:            {SIGNER}"),
        format!("  Source:            {operation_source_strkey}"),
    ] {
        assert!(stderr.contains(&row), "missing {row:?}: {stderr}");
    }
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        json["data"].get("approval_attestation").is_none(),
        "{stdout}"
    );
    assert!(
        stderr.contains(stellar_agent_core::approval::APPROVED_MESSAGE),
        "{stderr}"
    );
    let attested = PendingApprovalStore::open(home.join("approvals").join(format!("{name}.toml")))
        .expect("read attested approval")
        .get(&nonce)
        .expect("the attested request is persisted")
        .clone();
    let blob = attested
        .decoded_attestation_blob()
        .expect("the attestation is recorded");
    let scope = attested
        .attestation_scope()
        .expect("the attested request names a readable attestation layout");
    assert!(verify_attestation(
        &key,
        &AttestationBinding::new(name, profile.chain_id.caip2_str()),
        &nonce,
        &envelope_sha256(envelope.as_bytes()),
        &uid,
        &scope,
        &blob
    ));
    assert_eq!(json["data"]["audit"], "written", "{stdout}");
    let log = std::fs::read_to_string(&profile.audit_log_path).unwrap();
    let rows: Vec<serde_json::Value> = log
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|row: &serde_json::Value| row["kind"] == "approval_attested")
        .collect();
    assert_eq!(rows.len(), 1, "one consent row: {log}");
    assert_eq!(rows[0]["nonce_prefix"], nonce[..8]);
    assert_eq!(rows[0]["origin"], "cli");
    assert_eq!(
        rows[0]["approval_kind"],
        if matches!(case, ApprovalCase::Trustline) {
            "TrustlineSimulated"
        } else {
            "PaymentSimulated"
        }
    );
    if matches!(case, ApprovalCase::Trustline) {
        assert!(stderr.contains("trustline change (ChangeTrust)"));
        assert!(stderr.contains(&format!("USDC:{destination_strkey}")));
        assert_eq!(rows[0]["gated_tool"], "stellar_trustline_commit");
    }
}

#[test]
#[serial]
fn approve_binary_testnet_binding_and_summary() {
    approve_binary_case(false, ApprovalCase::Attest);
}

#[test]
#[serial]
fn approve_binary_mainnet_refuses_yes() {
    approve_binary_case(true, ApprovalCase::Attest);
}

#[cfg(feature = "test-helpers")]
#[test]
#[serial]
fn approve_binary_mainnet_without_yes_requires_a_browser() {
    approve_binary_case(true, ApprovalCase::ClosedStdin);
}

/// The protected --yes rule is applied after the profile is loaded and before the
/// approval store is opened, so a refusal never touches the pending file.
#[test]
fn the_protected_approve_rule_runs_before_the_store_opens() {
    assert_called_between(
        "commands/approve/run.rs",
        include_str!("../../src/commands/approve/run.rs"),
        "pub(crate) async fn run(",
        "load_profile_reconciled(",
        "protected_approve_rule(",
        "open_with_retry(",
    );
}

#[test]
#[serial]
fn approve_binary_unknown_nonce_has_approval_code() {
    approve_binary_case(false, ApprovalCase::UnknownNonce);
}

#[test]
#[serial]
fn approve_binary_closed_stdin_denies_without_attesting() {
    approve_binary_case(false, ApprovalCase::ClosedStdin);
}

#[test]
#[serial]
fn approve_trustline_records_its_attestation() {
    approve_binary_case(false, ApprovalCase::Trustline);
}
