//! Sponsored-pool recovery against loopback RPC and an isolated encrypted keyring.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration assertions"
)]

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use serial_test::serial;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use stellar_agent_core::profile::{
    loader,
    receipt::{ReceiptStatus, ReceiptStore},
    schema::{Profile, signer_identity_entry_ref},
    signer_identity::SignerIdentityRecord,
};
use stellar_agent_headless_keyring::{crypto::ProtectionMode, store::HeadlessStore};
use stellar_agent_test_support::signed_envelope::{
    account_id_for_seed, get_network_result, ledger_entries_result_for, send_transaction_hash_hex,
};
use stellar_xdr::{LedgerKey, Limits, ReadXdr, WriteXdr};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};
use zeroize::Zeroizing;

const NAME: &str = "pool-lifecycle";
const PASSPHRASE: &str = "Test SDF Network ; September 2015";
const FUNDER_SEED: [u8; 32] = [17; 32];
const HEADLESS_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

struct State {
    home: PathBuf,
    /// The passphrase `getNetwork` reports.
    network: &'static str,
    /// How long `getNetwork` takes to answer.
    network_delay: Option<std::time::Duration>,
    /// Every JSON-RPC method the endpoint received, in order.
    methods: Vec<String>,
    fail_funder: bool,
    /// Refuses the transport on `sendTransaction`, so the endpoint accepts no
    /// submission and `send_count` does not move.
    refuse_send: bool,
    block_completion: bool,
    channels_exist: bool,
    /// Oldest ledger the endpoint still holds. Raising it past a submission's
    /// recorded ledger is what makes reconciliation record that submission's
    /// outcome as unknown.
    oldest_ledger: u32,
    next_status: &'static str,
    send_count: usize,
    sent: HashMap<String, &'static str>,
    /// When set, a request without the `X-API-Key` header holding this value
    /// gets HTTP 401.
    credential: Option<&'static str>,
}

#[derive(Clone)]
struct Rpc(Arc<Mutex<State>>);
impl Respond for Rpc {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let mut state = self.0.lock().unwrap();
        state
            .methods
            .push(body["method"].as_str().unwrap().to_owned());
        if let Some(credential) = state.credential
            && request
                .headers
                .get("X-API-Key")
                .is_none_or(|value| value.as_bytes() != credential.as_bytes())
        {
            return ResponseTemplate::new(401);
        }
        let result = match body["method"].as_str().unwrap() {
            "getNetwork" => {
                let answer = ResponseTemplate::new(200).set_body_json(
                    json!({"jsonrpc":"2.0","id":body["id"],"result":get_network_result(state.network)}),
                );
                return match state.network_delay {
                    Some(delay) => answer.set_delay(delay),
                    None => answer,
                };
            }
            "getHealth" => {
                let oldest = state.oldest_ledger;
                json!({"status":"healthy","latestLedger":2000,"oldestLedger":oldest,
                    "ledgerRetentionWindow":2000 - oldest})
            }
            "getLedgers" => {
                let oldest = state.oldest_ledger;
                json!({"latestLedger":2000,"oldestLedger":oldest,"latestLedgerCloseTime":"100",
                    "oldestLedgerCloseTime":1,"cursor":"2000","ledgers":[]})
            }
            "getLedgerEntries" => {
                let mut accounts = Vec::new();
                for encoded in body["params"]["keys"].as_array().unwrap() {
                    if let LedgerKey::Account(key) =
                        LedgerKey::from_xdr_base64(encoded.as_str().unwrap(), Limits::none())
                            .unwrap()
                    {
                        let stellar_xdr::PublicKey::PublicKeyTypeEd25519(key) = key.account_id.0;
                        let key = stellar_strkey::ed25519::PublicKey(key.0)
                            .to_string()
                            .as_str()
                            .to_owned();
                        if key == account_id_for_seed(FUNDER_SEED) {
                            if state.fail_funder {
                                return ResponseTemplate::new(503);
                            }
                            accounts.push(key);
                        } else if state.channels_exist {
                            accounts.push(key);
                        }
                    }
                }
                ledger_entries_result_for(&accounts.iter().map(String::as_str).collect::<Vec<_>>())
            }
            "sendTransaction" => {
                let hash = send_transaction_hash_hex(&body, PASSPHRASE);
                let checkpoint = profile(&state.home).pool_initialization.unwrap();
                assert!(
                    checkpoint.seed_ready,
                    "the seed must be durable before send"
                );
                let submission = checkpoint.submission.as_ref().unwrap();
                assert!(submission.send_started);
                assert_eq!(submission.tx_hash, hash);
                let persisted =
                    seed(&state.home).expect("the sent channels must have a persisted seed");
                let wallet = stellar_agent_sep5::Sep5Wallet::from_bip39_seed_zeroizing(
                    Zeroizing::new(persisted.try_into().unwrap()),
                );
                for channel in &checkpoint.channels {
                    assert_eq!(
                        wallet
                            .derive_account(channel.index)
                            .unwrap()
                            .public_key_strkey(),
                        channel.public_key
                    );
                }
                if state.refuse_send {
                    return ResponseTemplate::new(503);
                }
                let status = state.next_status;
                state.send_count += 1;
                state.sent.insert(hash.clone(), status);
                json!({"hash":hash,"status":"PENDING","latestLedger":1000,"latestLedgerCloseTime":"1700000000"})
            }
            "getTransaction" => {
                let hash = body["params"]["hash"].as_str().unwrap();
                let status = state.sent.get(hash).copied().unwrap_or("NOT_FOUND");
                if status == "SUCCESS" {
                    state.channels_exist = true;
                    if state.block_completion {
                        state.block_completion = false;
                        let path = state.home.join(format!("profiles/{NAME}.toml"));
                        std::fs::rename(&path, state.home.join("checkpoint.toml")).unwrap();
                        std::fs::create_dir(&path).unwrap();
                    }
                }
                let result = if status == "FAILED" {
                    Some(
                        stellar_xdr::TransactionResult {
                            fee_charged: 100,
                            result: stellar_xdr::TransactionResultResult::TxFailed(
                                vec![].try_into().unwrap(),
                            ),
                            ext: stellar_xdr::TransactionResultExt::V0,
                        }
                        .to_xdr_base64(Limits::none())
                        .unwrap(),
                    )
                } else {
                    None
                };
                json!({"status":status,"txHash":hash,"ledger":1001,"createdAt":"1700000001","resultXdr":result})
            }
            other => panic!("unexpected RPC {other}"),
        };
        ResponseTemplate::new(200)
            .set_body_json(json!({"jsonrpc":"2.0","id":body["id"],"result":result}))
    }
}

fn cli(home: &Path, args: &[&str]) -> (i32, Value) {
    let output = stellar_agent_test_support::cli_child::cli_command(
        env!("CARGO_BIN_EXE_stellar-agent"),
        home,
    )
    .expect("isolated CLI child")
    .args(args)
    .env("STELLAR_AGENT_HOME", home)
    .env_remove("STELLAR_AGENT_PROFILE")
    .env_remove("STELLAR_AGENT_RPC_URL")
    .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
    .env("STELLAR_AGENT_HEADLESS_KEYRING_KEY", HEADLESS_KEY)
    .output()
    .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let value = serde_json::from_str(
        stdout
            .lines()
            .rfind(|line| !line.trim().is_empty())
            .unwrap_or_else(|| panic!("{}", String::from_utf8_lossy(&output.stderr))),
    )
    .unwrap();
    (output.status.code().unwrap(), value)
}

fn profile(home: &Path) -> Profile {
    loader::load_from_path(NAME, &home.join(format!("profiles/{NAME}.toml")), None).unwrap()
}

fn seed(home: &Path) -> Option<Vec<u8>> {
    keyring_core::set_default_store(Arc::new(HeadlessStore::new(
        home.join("headless-keyring/store.keyring"),
        ProtectionMode::EnvKey(Arc::new(Zeroizing::new(std::array::from_fn(|index| {
            index as u8
        })))),
    )));
    let p = profile(home);
    let key = p.pool_master_key_id.as_ref()?;
    let value = keyring_core::Entry::new(&key.service, &key.account)
        .unwrap()
        .get_password()
        .ok()?;
    Some(URL_SAFE_NO_PAD.decode(value).unwrap())
}

fn profile_path(home: &Path) -> PathBuf {
    home.join(format!("profiles/{NAME}.toml"))
}

fn receipts(home: &Path) -> ReceiptStore {
    ReceiptStore::open_at(&home.join("receipts"), NAME).unwrap()
}

fn receipt_status(home: &Path, envelope_hash: &str) -> ReceiptStatus {
    receipts(home)
        .get(envelope_hash)
        .unwrap()
        .expect("the submission must have a receipt")
        .status
}

/// Rewrites the durable send barrier to false, leaving the checkpoint a crash
/// between the receipt write and the barrier write produces: the submission
/// identity is on disk, its receipt exists, and nothing records that bytes may
/// have left.
fn clear_send_barrier(home: &Path) {
    let path = profile_path(home);
    let mut document: toml::Value =
        toml::from_str(&std::fs::read_to_string(&path).unwrap()).expect("the profile must parse");
    document["pool_initialization"]["submission"]["send_started"] = toml::Value::Boolean(false);
    std::fs::write(&path, toml::to_string_pretty(&document).unwrap()).unwrap();
}

fn event_count(home: &Path, kind: &str) -> usize {
    std::fs::read_to_string(profile(home).audit_log_path)
        .unwrap()
        .lines()
        .filter(|line| serde_json::from_str::<Value>(line).unwrap()["kind"] == kind)
        .count()
}

/// The `value_action_failed` rows carrying `code`.
fn failed_rows_with(home: &Path, code: &str) -> usize {
    std::fs::read_to_string(profile(home).audit_log_path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|row| row["kind"] == "value_action_failed" && row["code"] == code)
        .count()
}

/// Appends `entries` to the profile's log through a bound keyed writer, the
/// way another surface of the wallet writes it.
fn append_rows(home: &Path, entries: Vec<stellar_agent_core::audit_log::AuditEntry>) {
    use stellar_agent_core::audit_log::{AuditWriter, BindingCheck};
    seed(home);
    let p = profile(home);
    let access =
        stellar_agent_network::keyring::keyed_audit_access(&p, NAME, BindingCheck::Enforce)
            .unwrap();
    let mut writer = AuditWriter::open(p.audit_log_path.clone(), Some(access)).unwrap();
    for entry in entries {
        writer.write_entry(entry).unwrap();
    }
}

/// Rewrites the checkpoint's submission identity to an attempt whose
/// envelope and transaction hash are `hash`.
fn rename_checkpoint_submission(home: &Path, hash: &str) {
    let path = profile_path(home);
    let mut document: toml::Value =
        toml::from_str(&std::fs::read_to_string(&path).unwrap()).expect("the profile must parse");
    let submission = &mut document["pool_initialization"]["submission"];
    submission["envelope_hash"] = toml::Value::String(hash.to_owned());
    submission["tx_hash"] = toml::Value::String(hash.to_owned());
    std::fs::write(&path, toml::to_string_pretty(&document).unwrap()).unwrap();
}

/// The `pool status` acknowledgement command, if it names one.
fn clear_with(home: &Path) -> Option<String> {
    let (code, status) = cli(home, &["pool", "status", "--profile", NAME]);
    assert_eq!(code, 0, "{status}");
    status["data"]["pending"]["clear_with"]
        .as_str()
        .map(str::to_owned)
}

fn clear_receipt(home: &Path, envelope_hash: &str) -> (i32, Value) {
    cli(
        home,
        &[
            "tx",
            "receipt",
            "clear",
            envelope_hash,
            "--acknowledge",
            "--profile",
            NAME,
        ],
    )
}

async fn fixture() -> (
    stellar_agent_test_support::sandbox::StateSandbox,
    MockServer,
    Rpc,
) {
    fixture_with_fee(None).await
}

async fn fixture_with_fee(
    fee_per_op: Option<u32>,
) -> (
    stellar_agent_test_support::sandbox::StateSandbox,
    MockServer,
    Rpc,
) {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let server = MockServer::start().await;
    let state = Rpc(Arc::new(Mutex::new(State {
        home: home.path().to_owned(),
        network: PASSPHRASE,
        network_delay: None,
        methods: Vec::new(),
        fail_funder: false,
        refuse_send: false,
        block_completion: false,
        channels_exist: false,
        oldest_ledger: 1,
        next_status: "SUCCESS",
        send_count: 0,
        sent: HashMap::new(),
        credential: None,
    })));
    Mock::given(method("POST"))
        .respond_with(state.clone())
        .mount(&server)
        .await;
    let p = Profile::builder_testnet(
        "pool-test-signer",
        account_id_for_seed(FUNDER_SEED),
        "pool-test-nonce",
        "default",
    )
    .with_profile_name(NAME)
    .rpc_url(server.uri())
    .audit_log_path(home.path().join(format!("audit/{NAME}.jsonl")))
    .classic_fee_per_op_stroops(fee_per_op)
    .build();
    loader::save_to_dir(NAME, &p, &home.path().join("profiles")).unwrap();
    keyring_core::set_default_store(Arc::new(HeadlessStore::new(
        home.path().join("headless-keyring/store.keyring"),
        ProtectionMode::EnvKey(Arc::new(Zeroizing::new(std::array::from_fn(|index| {
            index as u8
        })))),
    )));
    keyring_core::Entry::new(&p.mcp_signer_default.service, &p.mcp_signer_default.account)
        .unwrap()
        .set_password(
            stellar_strkey::ed25519::PrivateKey(FUNDER_SEED)
                .as_unredacted()
                .to_string()
                .as_str(),
        )
        .unwrap();
    stellar_agent_network::keyring::write_keyring_string(
        &signer_identity_entry_ref(&p.mcp_signer_default),
        &SignerIdentityRecord::agent(
            ed25519_dalek::SigningKey::from_bytes(&FUNDER_SEED)
                .verifying_key()
                .to_bytes(),
            NAME,
            p.chain_id,
        )
        .render()
        .unwrap(),
    )
    .unwrap();
    let (code, output) = cli(home.path(), &["profile", "rotate-audit-key", NAME]);
    assert_eq!(code, 0, "{output}");
    (home, server, state)
}

fn start(home: &Path) -> (i32, Value) {
    start_with_timeout(home, "2")
}
fn start_with_timeout(home: &Path, timeout_seconds: &str) -> (i32, Value) {
    cli(
        home,
        &[
            "pool",
            "init",
            "--size",
            "2",
            "--timeout-seconds",
            timeout_seconds,
            "--profile",
            NAME,
        ],
    )
}
fn resume(home: &Path) -> (i32, Value) {
    cli(
        home,
        &[
            "pool",
            "init",
            "--resume",
            "--timeout-seconds",
            "2",
            "--profile",
            NAME,
        ],
    )
}

/// A seed persisted ahead of a pre-send failure remains the source of every
/// channel key when a fresh process resumes and submits the sponsored creation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn interrupted_after_seed_write_resumes_with_the_persisted_seed() {
    let (home, _server, rpc) = fixture().await;
    rpc.0.lock().unwrap().fail_funder = true;
    assert_eq!(start(home.path()).0, 1);
    let pending = profile(home.path()).pool_initialization.unwrap();
    assert!(pending.seed_ready);
    assert!(pending.submission.is_none());
    let before = seed(home.path());
    assert_eq!(rpc.0.lock().unwrap().send_count, 0);
    rpc.0.lock().unwrap().fail_funder = false;
    let (code, output) = resume(home.path());
    assert_eq!(
        code, 0,
        "completion must derive from the persisted seed: {output}"
    );
    let after = seed(home.path()).unwrap();
    assert_eq!(before.as_ref(), Some(&after));
    let wallet = stellar_agent_sep5::Sep5Wallet::from_bip39_seed_zeroizing(Zeroizing::new(
        after.try_into().unwrap(),
    ));
    for channel in &pending.channels {
        assert_eq!(
            wallet
                .derive_account(channel.index)
                .unwrap()
                .public_key_strkey(),
            channel.public_key
        );
    }
    assert_eq!(
        profile(home.path()).pool_config.unwrap().channels,
        pending.channels
    );
    assert!(profile(home.path()).pool_initialization.is_none());
    assert_eq!(rpc.0.lock().unwrap().send_count, 1);
    assert_eq!(event_count(home.path(), "channel_pool_initialised"), 1);
    assert_eq!(event_count(home.path(), "value_action_pending"), 1);
    assert_eq!(event_count(home.path(), "value_action_submitted"), 0);
}

/// An acknowledged chain success survives interrupted profile persistence;
/// completing it writes config and one event without transmitting again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn confirmed_initialization_finishes_without_a_second_send() {
    let (home, _server, rpc) = fixture().await;
    rpc.0.lock().unwrap().block_completion = true;
    assert_eq!(start(home.path()).0, 1);
    let path = home.path().join(format!("profiles/{NAME}.toml"));
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(home.path().join("checkpoint.toml"), &path).unwrap();
    let checkpoint = profile(home.path()).pool_initialization.unwrap();
    let hash = checkpoint
        .submission
        .as_ref()
        .unwrap()
        .envelope_hash
        .clone();
    assert_eq!(
        ReceiptStore::open_at(&home.path().join("receipts"), NAME)
            .unwrap()
            .get(&hash)
            .unwrap()
            .unwrap()
            .status,
        ReceiptStatus::Success
    );
    assert!(profile(home.path()).pool_config.is_none());
    let before = seed(home.path());
    let (code, output) = resume(home.path());
    assert_eq!(code, 0, "{output}");
    assert_eq!(
        profile(home.path()).pool_config.unwrap().channels,
        checkpoint.channels
    );
    assert_eq!(seed(home.path()), before);
    assert_eq!(rpc.0.lock().unwrap().send_count, 1);
    assert_eq!(event_count(home.path(), "channel_pool_initialised"), 1);
    let (code, refused) = start(home.path());
    assert_eq!(code, 1, "{refused}");
    assert_eq!(
        refused["error"]["code"], "validation.config_invalid",
        "{refused}"
    );
    assert_eq!(
        refused["error"]["message"],
        "configuration invalid for 'pool': pool.already_initialised: a pool master key already \
         exists for this profile, and nothing was changed; if `stellar-agent pool list --profile NAME` \
         shows a pool, use it. --force replaces the key, and the wallet can no longer reach the old \
         accounts and their balance"
    );
    // A completed pool resumes from the profile alone.
    let requests_before = rpc.0.lock().unwrap().methods.len();
    assert_eq!(resume(home.path()).0, 0);
    assert_eq!(rpc.0.lock().unwrap().send_count, 1);
    assert_eq!(
        rpc.0.lock().unwrap().methods.len(),
        requests_before,
        "a completed pool resumes without any request"
    );
}

/// A pending seed cannot be replaced, even under an explicit force request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn force_refuses_a_pending_initialization() {
    let (home, _server, rpc) = fixture().await;
    rpc.0.lock().unwrap().fail_funder = true;
    assert_eq!(start(home.path()).0, 1);
    let before = seed(home.path());
    let bytes = std::fs::read(home.path().join(format!("profiles/{NAME}.toml"))).unwrap();
    rpc.0.lock().unwrap().fail_funder = false;
    let (code, output) = cli(
        home.path(),
        &["pool", "init", "--size", "2", "--force", "--profile", NAME],
    );
    assert_eq!(code, 1, "{output}");
    assert!(
        output["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--resume")
    );
    assert_eq!(seed(home.path()), before);
    assert_eq!(
        std::fs::read(home.path().join(format!("profiles/{NAME}.toml"))).unwrap(),
        bytes
    );
    assert_eq!(rpc.0.lock().unwrap().send_count, 0);
}

/// An endpoint failure report is not the operator's statement that the
/// attempt did not apply. Resume keeps the checkpoint, sends nothing more and
/// writes no failure row, and `pool status` names the acknowledgement. After
/// `tx receipt clear --acknowledge`, resume retries with the same keys while
/// the original transaction still answers `FAILED`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn failed_creation_retries_with_the_same_keys_and_a_distinct_receipt() {
    let (home, _server, rpc) = fixture().await;
    rpc.0.lock().unwrap().next_status = "FAILED";
    let (exit, failed) = start(home.path());
    assert_eq!(exit, 1);
    let checkpoint = profile(home.path()).pool_initialization.unwrap();
    let submission = checkpoint.submission.clone().unwrap();
    let error = &failed["error"];
    assert_eq!(error["code"], "internal.unexpected_state");
    assert_eq!(
        error["message"],
        format!(
            "unexpected internal state: pool.init_failed: sandwich submission failed: \
         operation 'unknown' failed with result code 'TxFailed (no op results)'. {} \
         Run `stellar-agent pool init --resume --profile {NAME}`.",
            stellar_agent_core::error::signed_retry(None)
        )
    );
    assert_eq!(error["details"]["tx_hash"], submission.tx_hash);
    assert_eq!(error["details"]["envelope_hash"], submission.envelope_hash);
    let before = seed(home.path());
    assert_eq!(event_count(home.path(), "value_action_failed"), 0);

    let bytes = std::fs::read(profile_path(home.path())).unwrap();
    let (code, held) = resume(home.path());
    assert_eq!(code, 0, "{held}");
    assert_eq!(held["data"]["pending"], true);
    assert_eq!(rpc.0.lock().unwrap().send_count, 1);
    assert_eq!(std::fs::read(profile_path(home.path())).unwrap(), bytes);
    assert_eq!(
        receipt_status(home.path(), &submission.envelope_hash),
        ReceiptStatus::Ambiguous
    );
    assert_eq!(
        event_count(home.path(), "value_action_failed"),
        0,
        "an endpoint failure report writes no failure row"
    );
    let command = clear_with(home.path()).expect("the held attempt names its acknowledgement");
    assert!(command.contains(&submission.envelope_hash), "{command}");

    let (code, cleared) = clear_receipt(home.path(), &submission.envelope_hash);
    assert_eq!(code, 0, "{cleared}");
    assert_eq!(event_count(home.path(), "submission_receipt_cleared"), 1);
    rpc.0.lock().unwrap().next_status = "SUCCESS";
    let (code, output) = resume(home.path());
    assert_eq!(code, 0, "{output}");
    assert_eq!(rpc.0.lock().unwrap().send_count, 2);
    assert_eq!(seed(home.path()), before);
    assert_eq!(
        profile(home.path()).pool_config.unwrap().channels,
        checkpoint.channels
    );
    let records = receipts(home.path()).all().unwrap();
    assert_eq!(records.len(), 2);
    assert!(
        records
            .iter()
            .any(|record| record.status == ReceiptStatus::ClearedByOperator)
    );
    assert!(
        records
            .iter()
            .any(|record| record.status == ReceiptStatus::Success)
    );
    assert_eq!(event_count(home.path(), "value_action_failed"), 0);
}

/// A Failed receipt without a hold can be cleared and retried with the same
/// keys. `pool status` names the clear, and the clear marks the receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn an_older_failed_receipt_is_cleared_and_retried() {
    let (home, _server, rpc) = fixture().await;
    rpc.0.lock().unwrap().next_status = "FAILED";
    assert_eq!(start(home.path()).0, 1);
    let checkpoint = profile(home.path()).pool_initialization.unwrap();
    let submission = checkpoint.submission.clone().unwrap();
    receipts(home.path())
        .finalize(
            &submission.envelope_hash,
            ReceiptStatus::Failed {
                code: "ledger.op_failed".to_owned(),
            },
            Some(1001),
        )
        .unwrap();

    let (code, held) = resume(home.path());
    assert_eq!(code, 0, "{held}");
    assert_eq!(held["data"]["pending"], true);
    assert_eq!(rpc.0.lock().unwrap().send_count, 1);
    assert_eq!(
        receipt_status(home.path(), &submission.envelope_hash),
        ReceiptStatus::Failed {
            code: "ledger.op_failed".to_owned()
        },
        "the recorded status stands"
    );
    let command = clear_with(home.path()).expect("a failed receipt names its acknowledgement");
    assert!(command.contains(&submission.envelope_hash), "{command}");

    let (code, cleared) = clear_receipt(home.path(), &submission.envelope_hash);
    assert_eq!(code, 0, "{cleared}");
    assert_eq!(cleared["data"]["cleared_from"], "failed");
    assert_eq!(
        receipt_status(home.path(), &submission.envelope_hash),
        ReceiptStatus::ClearedByOperator
    );
    rpc.0.lock().unwrap().next_status = "SUCCESS";
    let (code, output) = resume(home.path());
    assert_eq!(code, 0, "{output}");
    assert_eq!(rpc.0.lock().unwrap().send_count, 2);
    assert_eq!(
        profile(home.path()).pool_config.unwrap().channels,
        checkpoint.channels
    );
    assert_eq!(event_count(home.path(), "value_action_failed"), 0);
}

/// A receipt edited to `cleared_by_operator` without a verified clear row
/// authorizes no send: resume keeps the checkpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn an_edited_cleared_receipt_authorizes_no_send() {
    let (home, _server, rpc) = fixture().await;
    rpc.0.lock().unwrap().next_status = "FAILED";
    assert_eq!(start(home.path()).0, 1);
    let submission = profile(home.path())
        .pool_initialization
        .unwrap()
        .submission
        .unwrap();
    assert_eq!(resume(home.path()).0, 0);
    receipts(home.path())
        .clear_by_operator(&submission.envelope_hash)
        .unwrap();
    assert_eq!(event_count(home.path(), "submission_receipt_cleared"), 0);

    let bytes = std::fs::read(profile_path(home.path())).unwrap();
    rpc.0.lock().unwrap().next_status = "SUCCESS";
    let (code, held) = resume(home.path());
    assert_eq!(code, 0, "{held}");
    assert_eq!(held["data"]["pending"], true);
    assert_eq!(rpc.0.lock().unwrap().send_count, 1);
    assert_eq!(std::fs::read(profile_path(home.path())).unwrap(), bytes);
}

/// A durable completion row closes the audit obligation exactly once, including
/// the checkpoint after config and audit persistence but before marker removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn completion_audit_is_not_duplicated_after_restart() {
    let (home, _server, rpc) = fixture().await;
    rpc.0.lock().unwrap().block_completion = true;
    assert_eq!(start(home.path()).0, 1);
    let path = home.path().join(format!("profiles/{NAME}.toml"));
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(home.path().join("checkpoint.toml"), &path).unwrap();
    let mut checkpoint = profile(home.path()).pool_initialization.unwrap();
    assert_eq!(resume(home.path()).0, 0);
    checkpoint.completion_ledger = Some(2000);
    let mut doc: toml::Value = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    doc.as_table_mut().unwrap().insert(
        "pool_initialization".to_owned(),
        toml::Value::try_from(checkpoint).unwrap(),
    );
    std::fs::write(&path, toml::to_string_pretty(&doc).unwrap()).unwrap();
    // The checkpoint records the completion ledger, so the resume completes
    // from it without any request.
    let requests_before = rpc.0.lock().unwrap().methods.len();
    let (code, output) = resume(home.path());
    assert_eq!(code, 0, "{output}");
    assert_eq!(
        rpc.0.lock().unwrap().methods.len(),
        requests_before,
        "a checkpoint with its completion ledger resumes without any request"
    );
    let rows = rows_of(home.path(), "channel_pool_initialised");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["ledger"], 2000, "{rows:?}");
    assert_eq!(output["data"]["ledger"], 2000, "{output}");
    assert_eq!(rpc.0.lock().unwrap().send_count, 1);
    assert!(profile(home.path()).pool_initialization.is_none());
}

/// A two-second confirmation deadline leaves a discoverable hash and an
/// unchanged unknown checkpoint. Transaction status and pool completion settle
/// it once the endpoint reports the channel accounts. The 360-second bound is
/// the test's own: it fails a run that stops making progress, which a
/// subprocess request carrying no deadline of its own would otherwise hang.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn timeout_status_is_pending_until_the_chain_reports_the_channels() {
    tokio::time::timeout(std::time::Duration::from_secs(360), async {
        let (home, _server, rpc) = fixture().await;
        rpc.0.lock().unwrap().next_status = "NOT_FOUND";
        let task_home = home.path().to_owned();
        let (code, output) = tokio::task::spawn_blocking(move || start(&task_home))
            .await
            .unwrap();
        assert_eq!(code, 1, "{output}");
        assert!(
            output["error"]["message"]
                .as_str()
                .unwrap()
                .contains("not confirmed within 2s")
        );
        let pending = profile(home.path()).pool_initialization.unwrap();
        let submission = pending.submission.unwrap();
        let (code, status) = cli(home.path(), &["pool", "status", "--profile", NAME]);
        assert_eq!(code, 0, "{status}");
        assert_eq!(status["data"]["initialised"], false);
        assert_eq!(status["data"]["pending"]["tx_hash"], submission.tx_hash);
        assert!(
            status["data"]["pending"]["resume_with"]
                .as_str()
                .unwrap()
                .contains("--resume")
        );
        let bytes = std::fs::read(home.path().join(format!("profiles/{NAME}.toml"))).unwrap();
        let (code, status) = resume(home.path());
        assert_eq!(code, 0, "{status}");
        assert_eq!(status["data"]["pending"], true);
        assert_eq!(
            std::fs::read(home.path().join(format!("profiles/{NAME}.toml"))).unwrap(),
            bytes
        );
        assert_eq!(rpc.0.lock().unwrap().send_count, 1);
        rpc.0
            .lock()
            .unwrap()
            .sent
            .insert(submission.tx_hash.clone(), "SUCCESS");
        let (code, status) = cli(
            home.path(),
            &["tx", "status", &submission.tx_hash, "--profile", NAME],
        );
        assert_eq!(code, 0, "{status}");
        assert_eq!(status["data"]["record"]["status"], "success");
        let (code, result) = resume(home.path());
        assert_eq!(code, 0, "{result}");
        assert!(profile(home.path()).pool_initialization.is_none());
        assert_eq!(profile(home.path()).pool_config.unwrap().pool_size, 2);
        assert_eq!(rpc.0.lock().unwrap().send_count, 1);
    })
    .await
    .expect("pool timeout recovery must remain bounded");
}

/// How an unsent attempt's durable record looks before resume.
#[derive(Debug, Clone, Copy)]
enum UnsentCase {
    /// The receipt is intact.
    Intact,
    /// The receipt store is gone.
    MissingReceipt,
    /// The receipt is edited to a failure the chain never reported.
    EditedReceipt,
    /// The checkpoint names an envelope whose only open pending row belongs
    /// to another attempt.
    ForeignHash,
    /// Another tool's pending row is the latest row for the envelope.
    OtherTool,
    /// A `value_action_submitted` row is the latest row for the envelope.
    Submitted,
    /// The send refused after the pending row and closed it with a
    /// refusal-coded `value_action_failed` row.
    RefusedAfterRow,
    /// The receipt is edited to a success the chain never reported.
    SuccessReceipt,
}

/// The rows of `kind` in the profile's log, oldest first.
fn rows_of(home: &Path, kind: &str) -> Vec<Value> {
    std::fs::read_to_string(profile(home).audit_log_path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|row| row["kind"] == kind)
        .collect()
}

/// A submission identity that is durable while its barrier is not proves that
/// the attempt never left. With an open `pool init` pending row for the
/// checkpoint's envelope, resume appends one `submission.not_transmitted`
/// row whatever failure the receipt holds, keeps the channel keys, and sends
/// the next attempt exactly once. The row carries the checkpoint's hashes and
/// the context of the pending row. Without an open row it appends nothing. A
/// row of another tool, a submitted row or a successful receipt refuses and
/// keeps the checkpoint.
///
/// The endpoint refuses the transport for the first attempt, so it accepts no
/// submission; the barrier is then cleared on disk, which is the checkpoint a
/// crash between the receipt write and the barrier write leaves behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn unsent_attempt_is_retired_and_retried_with_one_send() {
    use stellar_agent_core::audit_log::{AuditEntry, PolicyDecision};

    for case in [
        UnsentCase::Intact,
        UnsentCase::MissingReceipt,
        UnsentCase::EditedReceipt,
        UnsentCase::ForeignHash,
        UnsentCase::OtherTool,
        UnsentCase::Submitted,
        UnsentCase::RefusedAfterRow,
        UnsentCase::SuccessReceipt,
    ] {
        let (home, _server, rpc) = fixture().await;
        rpc.0.lock().unwrap().refuse_send = true;
        assert_eq!(start(home.path()).0, 1, "{case:?}");
        assert_eq!(rpc.0.lock().unwrap().send_count, 0);

        let checkpoint = profile(home.path()).pool_initialization.unwrap();
        let unsent = checkpoint.submission.clone().unwrap();
        assert_eq!(checkpoint.attempt, 0);
        assert_eq!(
            receipt_status(home.path(), &unsent.envelope_hash),
            ReceiptStatus::Pending
        );
        assert_eq!(event_count(home.path(), "value_action_pending"), 1);

        clear_send_barrier(home.path());
        let mut envelope_hash = unsent.envelope_hash.clone();
        match case {
            UnsentCase::Intact => {}
            UnsentCase::MissingReceipt => {
                std::fs::remove_file(receipts(home.path()).file_path().unwrap()).unwrap();
            }
            UnsentCase::EditedReceipt => receipts(home.path())
                .finalize(
                    &unsent.envelope_hash,
                    ReceiptStatus::Failed {
                        code: "ledger.op_failed".to_owned(),
                    },
                    Some(1001),
                )
                .unwrap(),
            UnsentCase::ForeignHash => {
                envelope_hash = "f0".repeat(32);
                rename_checkpoint_submission(home.path(), &envelope_hash);
                std::fs::remove_file(receipts(home.path()).file_path().unwrap()).unwrap();
            }
            UnsentCase::OtherTool => append_rows(
                home.path(),
                vec![AuditEntry::new_value_action_pending(
                    "stellar_pay_commit",
                    "stellar:testnet",
                    Vec::new(),
                    stellar_agent_network::redact_tx_hash(&unsent.tx_hash),
                    "source",
                    2,
                    PolicyDecision::Allow,
                    Some(unsent.envelope_hash.clone()),
                    None,
                    None,
                    "other-tool",
                    None,
                )],
            ),
            UnsentCase::Submitted => append_rows(
                home.path(),
                vec![AuditEntry::new_value_action_submitted(
                    "pool init",
                    Some("stellar:testnet".to_owned()),
                    Vec::new(),
                    stellar_agent_network::redact_tx_hash(&unsent.tx_hash),
                    1001,
                    PolicyDecision::Allow,
                    Some(unsent.envelope_hash.clone()),
                    None,
                    None,
                    "submitted",
                    None,
                )],
            ),
            UnsentCase::SuccessReceipt => receipts(home.path())
                .finalize(&unsent.envelope_hash, ReceiptStatus::Success, Some(1001))
                .unwrap(),
            UnsentCase::RefusedAfterRow => append_rows(
                home.path(),
                vec![AuditEntry::new_value_action_failed(
                    "pool init",
                    Some("stellar:testnet".to_owned()),
                    Vec::new(),
                    stellar_agent_network::redact_tx_hash(&unsent.tx_hash),
                    "submission.record_unavailable",
                    PolicyDecision::Allow,
                    Some(unsent.envelope_hash.clone()),
                    None,
                    None,
                    "refused-after-row",
                )],
            ),
        }
        rpc.0.lock().unwrap().refuse_send = false;
        let failed_before = event_count(home.path(), "value_action_failed");
        let bytes = std::fs::read(profile_path(home.path())).unwrap();
        let (code, output) = resume(home.path());

        if matches!(
            case,
            UnsentCase::OtherTool | UnsentCase::Submitted | UnsentCase::SuccessReceipt
        ) {
            assert_eq!(code, 1, "{case:?}: {output}");
            assert_eq!(
                output["error"]["code"], "submission.record_unavailable",
                "{case:?}: {output}"
            );
            assert_eq!(rpc.0.lock().unwrap().send_count, 0, "{case:?}");
            assert_eq!(
                std::fs::read(profile_path(home.path())).unwrap(),
                bytes,
                "{case:?}: the checkpoint stays"
            );
            assert_eq!(
                event_count(home.path(), "value_action_failed"),
                failed_before,
                "{case:?}"
            );
            continue;
        }
        assert_eq!(code, 0, "{case:?}: {output}");
        assert_eq!(rpc.0.lock().unwrap().send_count, 1, "{case:?}");
        let expected_rows = usize::from(matches!(
            case,
            UnsentCase::Intact | UnsentCase::MissingReceipt | UnsentCase::EditedReceipt
        ));
        assert_eq!(
            failed_rows_with(home.path(), "submission.not_transmitted"),
            expected_rows,
            "{case:?}"
        );
        assert_eq!(
            event_count(home.path(), "value_action_failed"),
            failed_before + expected_rows,
            "{case:?}"
        );
        if expected_rows == 1 {
            let pending = rows_of(home.path(), "value_action_pending")
                .into_iter()
                .find(|row| row["envelope_hash"] == unsent.envelope_hash.as_str())
                .expect("the pending row of the unsent attempt");
            let emitted = rows_of(home.path(), "value_action_failed")
                .into_iter()
                .find(|row| row["code"] == "submission.not_transmitted")
                .unwrap();
            assert_eq!(pending["chain_id"], "stellar:testnet", "{case:?}");
            assert!(pending["legs"].is_array(), "{case:?}: {pending}");
            assert!(
                pending["policy_decision"].is_string(),
                "{case:?}: {pending}"
            );
            assert_eq!(emitted["tool"], "pool init", "{case:?}");
            assert_eq!(
                emitted["envelope_hash"],
                unsent.envelope_hash.as_str(),
                "{case:?}"
            );
            assert_eq!(
                emitted["transaction_hash_redacted"],
                stellar_agent_network::redact_tx_hash(&unsent.tx_hash).as_str(),
                "{case:?}"
            );
            for field in [
                "tool",
                "chain_id",
                "legs",
                "transaction_hash_redacted",
                "policy_decision",
                "nonce_id",
                "approval_nonce",
            ] {
                assert_eq!(
                    emitted[field], pending[field],
                    "{case:?}: {field} comes from the pending row"
                );
            }
        }
        match case {
            UnsentCase::Intact => assert_eq!(
                receipt_status(home.path(), &envelope_hash),
                ReceiptStatus::Failed {
                    code: "submission.not_transmitted".to_owned()
                }
            ),
            UnsentCase::EditedReceipt => assert_eq!(
                receipt_status(home.path(), &envelope_hash),
                ReceiptStatus::Failed {
                    code: "ledger.op_failed".to_owned()
                },
                "the edited receipt is display data and stays"
            ),
            _ => {}
        }
        assert!(
            receipts(home.path())
                .all()
                .unwrap()
                .iter()
                .any(|record| record.status == ReceiptStatus::Success),
            "{case:?}: the retry carries its own receipt"
        );
        assert_eq!(
            profile(home.path()).pool_config.unwrap().channels,
            checkpoint.channels
        );
        assert!(profile(home.path()).pool_initialization.is_none());
        assert_eq!(event_count(home.path(), "channel_pool_initialised"), 1);
    }
}

/// A send refused before its pending row leaves an unsent checkpoint and no
/// row. Resume retires the attempt without a `submission.not_transmitted`
/// row and sends the next attempt exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn a_refusal_before_the_pending_row_is_retired_without_a_row() {
    let (home, _server, rpc) = fixture().await;
    // An open receipt for the funder's next sequence makes the receipt claim
    // refuse, ahead of the pending row.
    let blocking = "e0".repeat(32);
    receipts(home.path())
        .try_begin(
            &blocking,
            &blocking,
            &account_id_for_seed(FUNDER_SEED),
            2,
            0,
            1000,
        )
        .unwrap();
    let (code, output) = start(home.path());
    assert_eq!(code, 1, "{output}");
    assert_eq!(rpc.0.lock().unwrap().send_count, 0);
    let checkpoint = profile(home.path()).pool_initialization.unwrap();
    let unsent = checkpoint.submission.clone().unwrap();
    assert!(!unsent.send_started, "the barrier proves nothing left");
    assert_eq!(event_count(home.path(), "value_action_pending"), 0);
    assert_eq!(event_count(home.path(), "value_action_failed"), 0);
    std::fs::remove_file(receipts(home.path()).file_path().unwrap()).unwrap();

    let (code, output) = resume(home.path());
    assert_eq!(code, 0, "{output}");
    assert_eq!(rpc.0.lock().unwrap().send_count, 1);
    assert_eq!(
        failed_rows_with(home.path(), "submission.not_transmitted"),
        0
    );
    assert_eq!(event_count(home.path(), "value_action_failed"), 0);
    assert_eq!(
        profile(home.path()).pool_config.unwrap().channels,
        checkpoint.channels
    );
    assert!(profile(home.path()).pool_initialization.is_none());
}

/// An attempt the endpoint can no longer account for settles as ambiguous, and
/// resume holds there: that is the state where a second envelope could create
/// the channels twice. `pool status` names the acknowledgement that releases
/// it, and only after `tx receipt clear --acknowledge` does resume retry, with
/// the same channel keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn ambiguous_attempt_is_retried_only_after_an_operator_clears_it() {
    tokio::time::timeout(std::time::Duration::from_secs(360), async {
        let (home, _server, rpc) = fixture().await;
        rpc.0.lock().unwrap().next_status = "NOT_FOUND";
        let task_home = home.path().to_owned();
        let (code, output) = tokio::task::spawn_blocking(move || start(&task_home))
            .await
            .unwrap();
        assert_eq!(code, 1, "{output}");
        let checkpoint = profile(home.path()).pool_initialization.unwrap();
        let submission = checkpoint.submission.clone().unwrap();
        assert_eq!(rpc.0.lock().unwrap().send_count, 1);

        // Retention moves past the submission's ledger, so the endpoint's
        // NOT_FOUND carries no information and reconciliation can only record
        // the outcome as unknown.
        rpc.0.lock().unwrap().oldest_ledger = 500;
        let (code, status) = cli(
            home.path(),
            &["tx", "status", &submission.tx_hash, "--profile", NAME],
        );
        assert_eq!(code, 0, "{status}");
        assert_eq!(
            receipt_status(home.path(), &submission.envelope_hash),
            ReceiptStatus::Ambiguous
        );

        let (code, status) = cli(home.path(), &["pool", "status", "--profile", NAME]);
        assert_eq!(code, 0, "{status}");
        let clear_with = status["data"]["pending"]["clear_with"]
            .as_str()
            .expect("an ambiguous receipt must name its acknowledgement command");
        assert!(clear_with.contains("tx receipt clear"), "{clear_with}");
        assert!(
            clear_with.contains(&submission.envelope_hash),
            "{clear_with}"
        );
        assert!(clear_with.contains("--acknowledge"), "{clear_with}");

        // An ambiguous receipt on its own is not the operator's statement: it
        // changes nothing and sends nothing.
        let before = std::fs::read(profile_path(home.path())).unwrap();
        let (code, held) = resume(home.path());
        assert_eq!(code, 0, "{held}");
        assert_eq!(held["data"]["pending"], true);
        assert_eq!(std::fs::read(profile_path(home.path())).unwrap(), before);
        assert_eq!(rpc.0.lock().unwrap().send_count, 1);
        assert_eq!(
            receipt_status(home.path(), &submission.envelope_hash),
            ReceiptStatus::Ambiguous
        );

        let (code, cleared) = cli(
            home.path(),
            &[
                "tx",
                "receipt",
                "clear",
                &submission.envelope_hash,
                "--acknowledge",
                "--profile",
                NAME,
            ],
        );
        assert_eq!(code, 0, "{cleared}");
        assert_eq!(
            receipt_status(home.path(), &submission.envelope_hash),
            ReceiptStatus::ClearedByOperator
        );

        rpc.0.lock().unwrap().next_status = "SUCCESS";
        let (code, output) = resume(home.path());
        assert_eq!(code, 0, "{output}");
        assert_eq!(rpc.0.lock().unwrap().send_count, 2);
        assert_eq!(
            profile(home.path()).pool_config.unwrap().channels,
            checkpoint.channels
        );
        assert!(profile(home.path()).pool_initialization.is_none());
        assert_eq!(event_count(home.path(), "channel_pool_initialised"), 1);
    })
    .await
    .expect("operator-acknowledged recovery must remain bounded");
}

/// A fresh `pool init` and a `--resume` that would send each refuse an
/// endpoint serving another network before any other request, with the
/// mismatch code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn fresh_and_sending_resume_check_the_endpoint_before_any_read() {
    const FUTURENET: &str = "Test SDF Future Network ; October 2022";
    let (home, _server, rpc) = fixture().await;
    rpc.0.lock().unwrap().network = FUTURENET;
    let (code, output) = start(home.path());
    assert_eq!(code, 1, "{output}");
    assert_eq!(
        output["error"]["code"], "network.endpoint_network_mismatch",
        "{output}"
    );
    assert_eq!(rpc.0.lock().unwrap().methods, ["getNetwork"]);

    // The refused start left its seed and channels checkpointed with nothing
    // submitted, so a resume sends.
    let pending = profile(home.path()).pool_initialization.unwrap();
    assert!(pending.seed_ready);
    assert!(pending.submission.is_none());
    let requests_before = rpc.0.lock().unwrap().methods.len();
    let (code, output) = resume(home.path());
    assert_eq!(code, 1, "{output}");
    assert_eq!(
        output["error"]["code"], "network.endpoint_network_mismatch",
        "{output}"
    );
    assert_eq!(
        rpc.0.lock().unwrap().methods[requests_before..],
        ["getNetwork"],
        "the resume checks the endpoint before the channel reads"
    );
    assert_eq!(rpc.0.lock().unwrap().send_count, 0);

    // On the profile's network the same resume sends.
    rpc.0.lock().unwrap().network = PASSPHRASE;
    let (code, output) = resume(home.path());
    assert_eq!(code, 0, "{output}");
    assert_eq!(rpc.0.lock().unwrap().send_count, 1);
}

/// A fresh `pool init` sends the primary credential the profile names on
/// every request, and without it the endpoint refuses the identity request
/// and the run ends there with the credential code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn pool_init_sends_the_primary_credential() {
    const VALUE: &str = "Bearer pool-credential-0123";
    let (home, _server, rpc) = fixture().await;
    rpc.0.lock().unwrap().credential = Some(VALUE);
    let (code, output) = start(home.path());
    assert_eq!(code, 1, "{output}");
    assert_eq!(
        output["error"]["code"], "network.rpc_credential_refused",
        "{output}"
    );
    assert_eq!(rpc.0.lock().unwrap().methods, ["getNetwork"]);

    let (home, _server, rpc) = fixture().await;
    rpc.0.lock().unwrap().credential = Some(VALUE);
    let path = profile_path(home.path());
    let mut document: toml::Value =
        toml::from_str(&std::fs::read_to_string(&path).unwrap()).expect("the profile must parse");
    document.as_table_mut().unwrap().insert(
        "providers".to_owned(),
        toml::Value::try_from(json!({"primary": {
            "operator": "Primary RPC",
            "host": "127.0.0.1",
            "credential": {"service": "stellar-agent-rpc-pool-lifecycle", "account": "primary"},
            "placement": {"kind": "header", "name": "X-API-Key"}
        }}))
        .unwrap(),
    );
    std::fs::write(&path, toml::to_string_pretty(&document).unwrap()).unwrap();
    keyring_core::Entry::new("stellar-agent-rpc-pool-lifecycle", "primary")
        .unwrap()
        .set_password(VALUE)
        .unwrap();
    let (code, output) = start(home.path());
    assert_eq!(code, 0, "{output}");
    let state = rpc.0.lock().unwrap();
    assert_eq!(
        state.methods.first().map(String::as_str),
        Some("getNetwork")
    );
    assert_eq!(
        state.send_count, 1,
        "every request passed the credential check"
    );
}

/// The endpoint check runs under `--timeout-seconds`. With `getNetwork`
/// answering after 6 seconds, a 2-second flag refuses the check and sends
/// nothing, and a 10-second flag passes it and the run sends.
///
/// The 19-second watchdog on the refusing case is the test's own bound for a
/// run that hangs; the outcome of each case is what the flag decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn the_endpoint_check_runs_under_the_timeout_flag() {
    const DELAY: std::time::Duration = std::time::Duration::from_secs(6);

    let (home, _server, rpc) = fixture().await;
    rpc.0.lock().unwrap().network_delay = Some(DELAY);
    let task_home = home.path().to_owned();
    let (code, output) = tokio::time::timeout(
        std::time::Duration::from_secs(19),
        tokio::task::spawn_blocking(move || start_with_timeout(&task_home, "2")),
    )
    .await
    .expect("the refused check must end within the watchdog")
    .unwrap();
    assert_eq!(code, 1, "{output}");
    assert_eq!(
        output["error"]["code"], "network.endpoint_identity_unavailable",
        "a 2-second flag refuses a 6-second answer: {output}"
    );
    assert_eq!(rpc.0.lock().unwrap().methods, ["getNetwork"]);
    assert_eq!(rpc.0.lock().unwrap().send_count, 0);

    let (home, _server, rpc) = fixture().await;
    rpc.0.lock().unwrap().network_delay = Some(DELAY);
    let task_home = home.path().to_owned();
    let (code, output) = tokio::task::spawn_blocking(move || start_with_timeout(&task_home, "10"))
        .await
        .unwrap();
    assert_eq!(
        code, 0,
        "a 10-second flag passes a 6-second answer: {output}"
    );
    let state = rpc.0.lock().unwrap();
    assert_eq!(
        state.methods.first().map(String::as_str),
        Some("getNetwork")
    );
    assert!(
        state.methods.len() > 1,
        "the run reads past the check: {:?}",
        state.methods
    );
    assert_eq!(state.send_count, 1);
}

/// A profile fee whose product with the sandwich's operation count exceeds
/// the transaction fee field refuses with `validation.fee_total_overflow`, and
/// nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn fee_total_overflow_refuses_with_its_code() {
    let (home, _server, rpc) = fixture_with_fee(Some(u32::MAX / 6 + 1)).await;
    let p = profile(home.path());
    keyring_core::Entry::new(&p.mcp_signer_default.service, &p.mcp_signer_default.account)
        .unwrap()
        .delete_credential()
        .unwrap();
    let (code, output) = start(home.path());
    assert_eq!(code, 1, "{output}");
    assert_eq!(
        output["error"]["code"], "validation.fee_total_overflow",
        "{output}"
    );
    assert_eq!(
        output["error"]["message"],
        "classic_fee_per_op_stroops multiplied by the operation count must fit in u32; lower \
         classic_fee_per_op_stroops."
    );
    assert_eq!(rpc.0.lock().unwrap().send_count, 0);
    assert!(
        !rpc.0
            .lock()
            .unwrap()
            .methods
            .iter()
            .any(|method| method == "sendTransaction")
    );
    assert!(profile(home.path()).pool_initialization.is_none());
}

async fn divergent_pool_oracle() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(|request: &Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let result = match body["method"].as_str().unwrap() {
                "getNetwork" => get_network_result(PASSPHRASE),
                "getLedgerEntries" => {
                    let mut result =
                        ledger_entries_result_for(&[&account_id_for_seed(FUNDER_SEED)]);
                    for entry in result["entries"].as_array_mut().unwrap() {
                        let mut data = stellar_xdr::LedgerEntryData::from_xdr_base64(
                            entry["xdr"].as_str().unwrap(),
                            Limits::none(),
                        )
                        .unwrap();
                        if let stellar_xdr::LedgerEntryData::Account(account) = &mut data {
                            account.seq_num.0 += 1;
                        }
                        entry["xdr"] = json!(data.to_xdr_base64(Limits::none()).unwrap());
                    }
                    result
                }
                other => panic!("unexpected oracle method {other}"),
            };
            ResponseTemplate::new(200)
                .set_body_json(json!({"jsonrpc": "2.0", "id": body["id"], "result": result}))
        })
        .mount(&server)
        .await;
    server
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn witness_refusal_leaves_a_checkpoint_and_retry_needs_no_signer() {
    let (home, _server, rpc) = fixture().await;
    let oracle = divergent_pool_oracle().await;
    let mut p = profile(home.path());
    p.oracle_provider_url = Some(url::Url::parse(&oracle.uri()).unwrap());
    loader::save_to_dir(NAME, &p, &home.path().join("profiles")).unwrap();
    let (code, output) = start(home.path());
    assert_eq!(code, 1, "{output}");
    assert_eq!(output["error"]["code"], "simulation.divergence", "{output}");
    assert!(output["error"]["details"]["resume_with"].is_string());
    assert_eq!(rpc.0.lock().unwrap().send_count, 0);
    let mut p = profile(home.path());
    let pending = p.pool_initialization.as_mut().unwrap();
    assert!(pending.seed_ready);
    pending.submission = Some(stellar_agent_core::profile::schema::PoolInitSubmission {
        envelope_hash: "ab".repeat(32),
        tx_hash: "cd".repeat(32),
        sequence: 1,
        send_started: false,
    });
    loader::save_to_dir(NAME, &p, &home.path().join("profiles")).unwrap();
    seed(home.path()).unwrap();
    keyring_core::Entry::new(&p.mcp_signer_default.service, &p.mcp_signer_default.account)
        .unwrap()
        .delete_credential()
        .unwrap();
    let (code, output) = resume(home.path());
    assert_eq!(code, 1, "{output}");
    assert_eq!(output["error"]["code"], "simulation.divergence", "{output}");
    let pending = profile(home.path()).pool_initialization.unwrap();
    assert_eq!(pending.attempt, 1);
    assert!(pending.submission.is_none());
    assert_eq!(rpc.0.lock().unwrap().send_count, 0);
}
