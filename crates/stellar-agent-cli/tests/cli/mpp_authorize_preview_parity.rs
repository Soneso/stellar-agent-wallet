//! `mpp charge authorize` previews the authorization the mpp library prepares.
//!
//! The binary reads, decodes, and prepares its input in `commands/mpp.rs`,
//! which no other crate can call. This suite runs that code in a child process.
//! It compares the printed preview with one the library computes in-process
//! from the typed input, so a rewrite of the input on the CLI path fails the
//! comparison.
//!
//! # Hermetic fixtures
//!
//! `STELLAR_AGENT_HOME` redirects the profile, policy, approval, MPP state,
//! audit, and headless keyring paths, and is set on the child only. The child
//! uses the headless keyring backend over a store file this test seeds.
//! `IsolatedHome::command` also removes the caller's profile overrides, such as
//! `STELLAR_AGENT_RPC_URL`, from the child's environment. The profile's
//! `rpc_url` points at a wiremock responder that answers
//! `simulateTransaction` with the payer's authorization entry.

#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "test-only; the parity contract is asserted via panic-on-violation"
)]

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};
use serial_test::serial;
use stellar_agent_core::profile::ownership::{mpp_state_absent, mpp_state_path};
use stellar_agent_core::{
    approval::PendingApprovalStore,
    approval::user_id::process_uid_for_attestation,
    policy::v1::{canonical::canonical_bytes, signature::digest},
    profile::{
        loader::save_new_to_dir,
        schema::{KeyringEntryRef, PolicyEngineKind, Profile},
    },
    timefmt::{format_rfc3339_utc, now_unix_ms},
};
use stellar_agent_mpp::{
    ApprovalDisposition, ChallengeInput, McpOperationKind, McpRequestContext,
    MppAuthorizationStore, StellarSponsoredRpc, persist_prepared_authorization, prepare_sponsored,
    select_and_validate,
};
use stellar_xdr::{
    AccountId, HostFunction, Limits, OperationBody, PublicKey, ReadXdr as _, ScAddress, ScVal,
    SorobanAddressCredentials, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
    SorobanAuthorizedInvocation, SorobanCredentials, TransactionEnvelope, Uint256, VecM,
    WriteXdr as _,
};
use wiremock::matchers::{body_partial_json, method};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use crate::v1_ceremony::IsolatedHome;

/// The profile the child and the in-process preparation both serve under.
const PROFILE: &str = "mpp-preview-cli";

/// SEP-41 token contract the challenge charges against.
const CONTRACT: &str = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";

/// Charge recipient.
const RECIPIENT: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

/// Soroban transaction data for the mock RPC response. Preparation checks that
/// the encoded value is nonempty and within its size limit.
const TRANSACTION_DATA: &str = "AAAAAAAAAAIAAAAGAAAAAcwD/nT9D7Dc2LxRdab+2vEUF8B+XoN7mQW21oxPT8ALAAAAFAAAAAEAAAAHy8vNUZ8vyZ2ybPHW0XbSrRtP7gEWsJ6zDzcfY9P8z88AAAABAAAABgAAAAHMA/50/Q+w3Ni8UXWm/trxFBfAfl6De5kFttaMT0/ACwAAABAAAAABAAAAAgAAAA8AAAAHQ291bnRlcgAAAAASAAAAAAAAAAAg4dbAxsGAGICfBG3iT2cKGYQ6hK4sJWzZ6or1C5v6GAAAAAEAHfKyAAAFiAAAAIgAAAAAAAAAAw==";

fn g_strkey(key: &SigningKey) -> String {
    stellar_strkey::ed25519::PublicKey(key.verifying_key().to_bytes())
        .to_string()
        .to_string()
}

fn payer_sc_address(payer: &str) -> ScAddress {
    let key = stellar_strkey::ed25519::PublicKey::from_string(payer).expect("payer G-strkey");
    ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key.0))))
}

/// Answers the unsigned sponsored simulation with the payer's authorization
/// entry for the contract call in the request envelope.
fn simulate_response(payer: &ScAddress, request: &Request) -> ResponseTemplate {
    let body: Value = serde_json::from_slice(&request.body).expect("JSON-RPC body");
    let envelope = TransactionEnvelope::from_xdr_base64(
        body["params"]["transaction"].as_str().expect("envelope"),
        Limits::none(),
    )
    .expect("decodable envelope");
    let TransactionEnvelope::Tx(transaction) = envelope else {
        panic!("the sponsored flow builds a v1 envelope");
    };
    let OperationBody::InvokeHostFunction(host) = transaction.tx.operations[0].body.clone() else {
        panic!("the sponsored flow builds an InvokeHostFunction operation");
    };
    let HostFunction::InvokeContract(invoke) = host.host_function else {
        panic!("the sponsored flow invokes a contract");
    };
    let entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: payer.clone(),
            nonce: 7,
            signature_expiration_ledger: 0,
            signature: ScVal::Void,
        }),
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(invoke),
            sub_invocations: VecM::default(),
        },
    };
    ResponseTemplate::new(200).set_body_json(json!({
        "jsonrpc": "2.0",
        "id": body["id"],
        "result": {
            "transactionData": TRANSACTION_DATA,
            "minResourceFee": "1000",
            "results": [{
                "auth": [entry.to_xdr_base64(Limits::none()).expect("auth entry encodes")],
                "xdr": ScVal::Void.to_xdr_base64(Limits::none()).expect("void encodes"),
            }],
            "latestLedger": 1000,
        },
    }))
}

/// Signs independent preparation and commit rules for [`PROFILE`].
fn write_signed_policy(home: &Path, owner: &SigningKey, prepare: &str, commit: &str) {
    let rule = |decision: &str| match decision {
        "review" => r#"criteria = []
decision = "require_approval"
ttl_secs = 600
reason = "Operator review""#
            .to_owned(),
        "error" => r#"criteria = [{kind = "minimum_reserve", margin_stroops = 0}]
decision = "allow""#
            .to_owned(),
        _ => format!("criteria = []\ndecision = \"{decision}\""),
    };
    let body = format!(
        r#"version = 1
scope = "profile:{PROFILE}"
[[rules]]
match = {{ tool = "stellar_mpp_charge_prepare", chain = "*" }}
{}
[[rules]]
match = {{ tool = "stellar_mpp_charge_commit", chain = "*" }}
{}
"#,
        rule(prepare),
        rule(commit)
    );
    let signature = hex::encode(
        owner
            .sign(&digest(&canonical_bytes(&body).expect("canonical policy")))
            .to_bytes(),
    );
    let policy_dir = home.join("policies");
    std::fs::create_dir_all(&policy_dir).expect("policy directory");
    std::fs::write(
        policy_dir.join(format!("{PROFILE}.toml")),
        format!(
            "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{signature}\"\n",
            g_strkey(owner)
        ),
    )
    .expect("write policy");
}

/// A tagged MCP challenge whose realm, server identity, and target carry
/// surrounding whitespace and mixed case, so a CLI path that trims or
/// case-folds them prints a different preview. The explicit expiry is the same
/// across both runs.
fn challenge_input() -> ChallengeInput {
    let now_seconds = now_unix_ms().expect("clock") / 1_000;
    ChallengeInput::Mcp {
        challenges: vec![json!({
            "id": "Challenge-Cli-Parity",
            "realm": " Merchant.Example ",
            "method": "stellar",
            "intent": "charge",
            "expires": format_rfc3339_utc(UNIX_EPOCH + Duration::from_secs(now_seconds + 120)),
            "request": {
                "amount": "10000000",
                "currency": CONTRACT,
                "recipient": RECIPIENT,
                "methodDetails": {"feePayer": true, "network": "stellar:testnet"},
            },
        })],
        selected_challenge_id: Some("Challenge-Cli-Parity".into()),
        context: McpRequestContext::from_params(
            " Merchant.Example ",
            McpOperationKind::Tool,
            " Checkout ",
            Some(&json!({"quantity": 1, "sku": "Item-A"})),
        )
        .expect("MCP context"),
    }
}

/// Removes the approval identifier, a random nonce minted per preparation, and
/// returns it.
fn take_approval_id(preview: &mut Value) -> String {
    preview
        .as_object_mut()
        .expect("preview object")
        .remove("approval_id")
        .and_then(|id| id.as_str().map(str::to_owned))
        .expect("a preview that requires approval carries an approval_id")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn cli_authorize_preview_matches_the_library_preview() {
    let home = IsolatedHome::new();
    let keyring: Arc<keyring_core::CredentialStore> =
        Arc::new(stellar_agent_headless_keyring::store::HeadlessStore::new(
            home.keyring_path(),
            stellar_agent_headless_keyring::crypto::ProtectionMode::EnvKey(Arc::new(
                zeroize::Zeroizing::new(home.headless_key()),
            )),
        ));
    keyring_core::set_default_store(keyring);

    let payer = g_strkey(&SigningKey::from_bytes(&[0xa1; 32]));
    let owner = SigningKey::from_bytes(&[0xb2; 32]);
    let rpc = MockServer::start().await;
    let payer_address = payer_sc_address(&payer);
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"method": "simulateTransaction"})))
        .respond_with(move |request: &Request| simulate_response(&payer_address, request))
        .expect(11)
        .mount(&rpc)
        .await;

    let profile =
        Profile::builder_testnet_named(PROFILE, "mpp-preview-signer", &payer, "n-svc", "n-acct")
            .policy_engine(PolicyEngineKind::V1)
            .rpc_url(rpc.uri())
            .audit_log_path(home.path().join("audit").join(format!("{PROFILE}.jsonl")))
            .build();
    save_new_to_dir(PROFILE, &profile, &home.path().join("profiles")).expect("save profile");
    keyring_core::Entry::new(
        &profile.policy_owner_key_id.service,
        &profile.policy_owner_key_id.account,
    )
    .expect("keyring entry")
    .set_password(&g_strkey(&owner))
    .expect("seed the policy owner key");

    let input = challenge_input();
    let input_path = home.path().join("challenge.json");
    std::fs::write(
        &input_path,
        serde_json::to_vec(&input).expect("tagged challenge JSON"),
    )
    .expect("write challenge input");

    let authorize = || {
        home.command(&["mpp", "charge", "authorize", "--input-file"])
            .arg(&input_path)
            .args(["--profile", PROFILE])
            .stdin(Stdio::null())
            .output()
            .expect("stellar-agent binary must run")
    };
    for (prepare, commit, expected) in [
        ("deny", "allow", "mpp.approval_invalid"),
        ("deny", "error", "mpp.approval_invalid"),
        ("error", "allow", "mpp.state_unavailable"),
        ("allow", "deny", "mpp.approval_invalid"),
        ("review", "deny", "mpp.approval_invalid"),
        ("allow", "error", "mpp.state_unavailable"),
        ("review", "error", "mpp.state_unavailable"),
    ] {
        write_signed_policy(home.path(), &owner, prepare, commit);
        let output = authorize();
        assert_eq!(output.status.code(), Some(1));
        let answer: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            answer["error"]["code"], expected,
            "{prepare}/{commit} {answer}"
        );
        assert!(answer.get("data").is_none(), "{prepare}/{commit} {answer}");
        assert!(mpp_state_absent(home.path(), PROFILE));
        assert!(!home.path().join("approvals").exists());
    }
    write_signed_policy(home.path(), &owner, "allow", "review");
    let output = authorize();
    let stdout = String::from_utf8(output.stdout).expect("stdout must be UTF-8");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "a charge that requires approval exits 1; stdout={stdout} stderr={stderr}"
    );
    let envelope: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("stdout must be one JSON envelope ({e}); stdout={stdout}"));
    assert_eq!(
        envelope["error"]["code"], "mpp.approval_required",
        "stdout={stdout} stderr={stderr}"
    );
    assert_eq!(envelope["data"]["preview"]["status"], "approval_pending");
    assert!(envelope["data"].get("credential").is_none());
    let mut cli_preview = envelope["data"]["preview"].clone();
    let cli_approval_id = take_approval_id(&mut cli_preview);
    assert_eq!(envelope["data"]["approval_id"], cli_approval_id.as_str());
    assert_eq!(
        envelope["data"]["authorization_id"],
        cli_preview["authorization_id"]
    );

    let now_unix = i64::try_from(now_unix_ms().expect("clock") / 1_000).expect("Unix seconds");
    let selected = select_and_validate(&input, now_unix).expect("library selection");
    let prepared = prepare_sponsored(
        selected,
        &profile.mcp_signer_default.account,
        &profile.network_passphrase,
        &StellarSponsoredRpc::new(
            stellar_agent_network::StellarRpcClient::new(&profile.rpc_url).expect("library RPC"),
        ),
    )
    .await
    .expect("library preparation");
    let generation = KeyringEntryRef::new("mpp-preview-cli-library", "generation");
    keyring_core::Entry::new(&generation.service, &generation.account)
        .expect("generation entry")
        .set_password("0")
        .expect("initial generation");
    let library_state =
        MppAuthorizationStore::at_path(home.path().join("library.state"), [0x71; 32], generation);
    let mut library_approvals =
        PendingApprovalStore::open(home.path().join("library-approvals.toml"))
            .expect("library approval store");
    let library_preview = persist_prepared_authorization(
        PROFILE,
        &profile.network_passphrase,
        &prepared,
        ApprovalDisposition::RequireApproval,
        &process_uid_for_attestation().expect("process UID"),
        now_unix,
        &library_state,
        Some(&mut library_approvals),
    )
    .expect("library preview");
    let mut library_preview = serde_json::to_value(&library_preview).expect("library preview JSON");
    take_approval_id(&mut library_preview);

    assert_eq!(
        cli_preview["authorization_fingerprint"], library_preview["authorization_fingerprint"],
        "the CLI and the library must bind the same authorization"
    );
    assert_eq!(
        cli_preview, library_preview,
        "the CLI preview must match the library preview on every field but the approval nonce"
    );

    write_signed_policy(home.path(), &owner, "review", "allow");
    let repeated: Value = serde_json::from_slice(&authorize().stdout).unwrap();
    assert_eq!(repeated["data"]["approval_id"], cli_approval_id);
    write_signed_policy(home.path(), &owner, "review", "deny");
    let state = mpp_state_path(home.path(), PROFILE);
    let before = std::fs::read(&state).unwrap();
    let denied: Value = serde_json::from_slice(&authorize().stdout).unwrap();
    assert_eq!(denied["error"]["code"], "mpp.approval_invalid");
    assert!(denied.get("data").is_none());
    assert_eq!(std::fs::read(state).unwrap(), before);
    write_signed_policy(home.path(), &owner, "allow", "deny");
    let resumed = home
        .command(&[
            "mpp",
            "charge",
            "authorize",
            "--approval-id",
            &cli_approval_id,
            "--profile",
            PROFILE,
        ])
        .output()
        .unwrap();
    assert_eq!(resumed.status.code(), Some(1));
    let denial: Value = serde_json::from_slice(&resumed.stdout).unwrap();
    assert_eq!(
        denial["error"]["message"],
        "MPP authorization was denied by operator policy"
    );
}
