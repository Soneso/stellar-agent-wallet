//! Approved submissions keep their policy-sized audit legs and cap reservations.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration assertions"
)]

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicI64, AtomicUsize, Ordering},
};

use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use rmcp::model::CallToolResult;
use serde_json::{Value, json};
use serial_test::serial;
use std::time::Duration;
use stellar_agent_core::approval::{
    PendingApprovalStore, TOOLSET_GRANT_DEFAULT_TTL_MS, ToolsetGrantStore,
    attestation::{compute_attestation_v4, envelope_sha256},
    build_attested_grant,
    fixtures::{edit_inbox_row, replace_recorded_attestation},
    process_uid_for_attestation,
};
use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, StateKey};
use stellar_agent_core::policy::v1::{canonical::canonical_bytes, signature::digest};
use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
use stellar_agent_core::profile::schema::{PolicyEngineKind, Profile};
use stellar_agent_core::timefmt::{MockClock, now_unix_ms};
use stellar_agent_mcp::server::{
    StellarPayCommitArgs, StellarToolsetInvokeArgs, StellarTransactionStatusArgs, WalletServer,
};
use stellar_agent_network::policy_state::PersistedWindowStore;
use stellar_agent_network::submit::confirmation_trace::{self, Branch};
use stellar_agent_test_support::{
    keyring_mock,
    timing::{ClockHold, drive_call, let_io_run, wait_until},
    xdr_fixtures::{account_entry_xdr_with_seq, account_ledger_key_xdr},
};
use tempfile::TempDir;
use wiremock::{Mock, MockServer, Respond, ResponseTemplate, matchers::method};

const AMOUNT: i128 = 60_000_000;
const ATTESTATION_KEY: [u8; 32] = [0xD2; 32];
const DEST: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
const USDC_ISSUER: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
/// A destination whose on-chain home domain no cached `stellar.toml` resolves.
const DOMAIN_DEST: &str = "GBRWGY3DMNRWGY3DMNRWGY3DMNRWGY3DMNRWGY3DMNRWGY3DMNRWHOI2";
const UNRESOLVED_HOME_DOMAIN: &str = "unresolved.example";

fn claim_entry(source: &str) -> (String, String) {
    use stellar_xdr::{
        AccountId, Asset, ClaimPredicate, ClaimableBalanceEntry, ClaimableBalanceEntryExt,
        ClaimableBalanceId, Claimant, ClaimantV0, Hash, LedgerEntryData, LedgerKey,
        LedgerKeyClaimableBalance, Limits, PublicKey, Uint256, WriteXdr,
    };
    let id = ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([0xab; 32]));
    let key = LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
        balance_id: id.clone(),
    });
    let entry = LedgerEntryData::ClaimableBalance(ClaimableBalanceEntry {
        balance_id: id,
        claimants: vec![Claimant::ClaimantTypeV0(ClaimantV0 {
            destination: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                stellar_strkey::ed25519::PublicKey::from_string(source)
                    .unwrap()
                    .0,
            ))),
            predicate: ClaimPredicate::Unconditional,
        })]
        .try_into()
        .unwrap(),
        asset: Asset::Native,
        amount: 5_000_000,
        ext: ClaimableBalanceEntryExt::V0,
    });
    (
        key.to_xdr_base64(Limits::none()).unwrap(),
        entry.to_xdr_base64(Limits::none()).unwrap(),
    )
}

/// An account entry for `account` whose on-chain `home_domain` is `domain`.
fn home_domain_account_entry(account: &str, domain: &str) -> String {
    use stellar_xdr::{LedgerEntryData, Limits, ReadXdr, String32, WriteXdr};
    let LedgerEntryData::Account(mut entry) = LedgerEntryData::from_xdr_base64(
        account_entry_xdr_with_seq(account, 500_000_000_000, 0, 42),
        Limits::none(),
    )
    .unwrap() else {
        panic!("the account fixture decodes to an account entry");
    };
    entry.home_domain = String32::try_from(domain.as_bytes().to_vec()).unwrap();
    LedgerEntryData::Account(entry)
        .to_xdr_base64(Limits::none())
        .unwrap()
}

fn result_json(result: &CallToolResult) -> Value {
    serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap()
}

fn pay_json(args: &StellarPayCommitArgs) -> Value {
    json!({
        "chain_id": args.chain_id, "source": args.source, "destination": args.destination,
        "asset": args.asset, "amount_in_stroops": args.amount_in_stroops,
        "nonce": args.nonce, "expires_at_unix_ms": args.expires_at_unix_ms,
        "envelope_xdr": args.envelope_xdr, "approval_nonce": args.approval_nonce
    })
}

fn seed_key(service: &str, account: &str, bytes: &[u8]) {
    keyring_core::Entry::new(service, account)
        .unwrap()
        .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
        .unwrap();
}

#[derive(Clone, Copy)]
enum Outcome {
    Held,
    Success,
    Timeout,
    Failed,
    /// `sendTransaction` answers `ERROR` with a `txBAD_SEQ` result.
    Refused,
}

#[derive(Debug, PartialEq, Eq)]
struct WindowSnapshot {
    amount: i128,
    entries: u32,
    pending: usize,
}

fn snapshot(profile: &Profile, name: &str) -> WindowSnapshot {
    let disk = PersistedWindowStore::for_profile(name);
    let state = PolicyStateStore::new();
    disk.load_into(name, profile, &state).unwrap();
    let (amount, entries) = state
        .query_window(
            &StateKey::new(name, 1, "native", 86_400),
            now_unix_ms().unwrap(),
        )
        .unwrap();
    WindowSnapshot {
        amount,
        entries,
        pending: disk.pending_reservations(profile).unwrap().len(),
    }
}

struct Harness {
    server: WalletServer,
    profile: Profile,
    name: String,
    source: String,
    outcomes: Arc<Mutex<Outcome>>,
    sends: Arc<Mutex<Vec<WindowSnapshot>>>,
    polls: Arc<AtomicUsize>,
    signer_reads: Arc<AtomicI64>,
    nonce_reads: Arc<AtomicI64>,
    policy_dir: TempDir,
    approval_dir: TempDir,
    rpc: MockServer,
    _root: crate::common::IsolatedDataRoot,
    _clock: ClockHold,
}

impl Drop for Harness {
    fn drop(&mut self) {
        tokio::time::resume();
    }
}

impl Harness {
    async fn new(name: &str, decision: &str, outcome: Outcome) -> Self {
        Self::with_approval_fields(name, decision, outcome, "").await
    }

    async fn with_approval_fields(
        name: &str,
        decision: &str,
        outcome: Outcome,
        approval_fields: &str,
    ) -> Self {
        Self::with_policy_chain(name, decision, outcome, approval_fields, "*").await
    }

    async fn with_policy_chain(
        name: &str,
        decision: &str,
        outcome: Outcome,
        approval_fields: &str,
        chain: &str,
    ) -> Self {
        let rules = format!(
            r#"[[rules]]
match = {{ tool = "stellar_transaction_status", chain = "*" }}
criteria = []
decision = "allow"
[[rules]]
match = {{ tool = "*", chain = "{chain}" }}
criteria = [{{ kind = "per_period_cap", asset = "native", window = "1d", max_stroops = 100000000 }}]
decision = "{decision}"
{approval_fields}
[[rules]]
match = {{ tool = "*", chain = "*" }}
criteria = []
decision = "allow"
"#
        );
        Self::with_rules(name, outcome, &rules).await
    }

    async fn with_rules(name: &str, outcome: Outcome, rules: &str) -> Self {
        Self::with_versioned_rules(name, outcome, 1, rules).await
    }

    /// [`Self::with_rules`] in a policy document of `version`; version 2
    /// admits the accounting criteria and carries a policy sequence of 1.
    async fn with_versioned_rules(name: &str, outcome: Outcome, version: u32, rules: &str) -> Self {
        let root = crate::common::isolated_data_root();
        let signer_reads = Arc::new(AtomicI64::new(0));
        let observed_reads = Arc::clone(&signer_reads);
        let nonce_reads = Arc::new(AtomicI64::new(0));
        let observed_nonces = Arc::clone(&nonce_reads);
        keyring_mock::install_with_read_hooks(vec![
            keyring_mock::ReadHook::new(
                "svc",
                name,
                Arc::new(move || {
                    observed_reads.fetch_add(1, Ordering::SeqCst);
                }),
            ),
            keyring_mock::ReadHook::new(
                "n-svc",
                "n-acct",
                Arc::new(move || {
                    observed_nonces.fetch_add(1, Ordering::SeqCst);
                }),
            ),
        ])
        .expect("hooked mock keyring");
        let signer = SigningKey::from_bytes(&[0x61; 32]);
        let source = stellar_strkey::ed25519::PublicKey(signer.verifying_key().to_bytes())
            .to_string()
            .to_string();
        keyring_core::Entry::new("svc", name)
            .unwrap()
            .set_password(
                stellar_strkey::ed25519::PrivateKey(signer.to_bytes())
                    .as_unredacted()
                    .to_string()
                    .as_ref(),
            )
            .unwrap();
        crate::common::store_signer_identity("svc", name, [0x61; 32]);
        seed_key("n-svc", "n-acct", &[7; 32]);
        let rpc = MockServer::start().await;
        tokio::time::pause();
        let clock = ClockHold::new();
        let mut profile = crate::common::timeout_profile(&rpc.uri(), name);
        profile.policy.engine = PolicyEngineKind::V1;
        seed_key(
            &profile.attestation_key_id.service,
            &profile.attestation_key_id.account,
            &ATTESTATION_KEY,
        );
        keyring_core::Entry::new(
            &profile.policy_owner_key_id.service,
            &profile.policy_owner_key_id.account,
        )
        .unwrap()
        .set_password(
            &stellar_agent_core::profile::owner_key::encode_owner_public_key(
                &signer.verifying_key().to_bytes(),
            ),
        )
        .unwrap();

        let sequence = if version >= 2 { "sequence = 1\n" } else { "" };
        let body = format!("version = {version}\nscope = \"profile:{name}\"\n{sequence}{rules}");
        let signature = hex::encode(
            signer
                .sign(&digest(&canonical_bytes(&body).unwrap()))
                .to_bytes(),
        );
        let policy_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            policy_dir.path().join(format!("{name}.toml")),
            format!("{body}\n[signature]\nowner_id = \"{source}\"\nsig = \"{signature}\"\n"),
        )
        .unwrap();
        let approval_dir = tempfile::tempdir().unwrap();
        let mut server =
            WalletServer::new_with_policy_dir_for_test(profile.clone(), policy_dir.path()).unwrap();
        server.set_approval_dir_for_test(approval_dir.path().to_owned());
        assert_eq!(server.profile_name_for_approval(), name);

        let outcomes = Arc::new(Mutex::new(outcome));
        let sends = Arc::new(Mutex::new(Vec::new()));
        let polls = Arc::new(AtomicUsize::new(0));
        let observed_polls = polls.clone();
        let response_outcome = outcomes.clone();
        let observations = sends.clone();
        let response_profile = profile.clone();
        let response_name = name.to_owned();
        let response_source = source.clone();
        let sequence = AtomicI64::new(42);
        Mock::given(method("POST")).respond_with(move |request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            if body["method"] == "sendTransaction" {
                observations.lock().unwrap().push(snapshot(&response_profile, &response_name));
                if matches!(*response_outcome.lock().unwrap(), Outcome::Refused) {
                    use stellar_xdr::WriteXdr as _;
                    let refused = stellar_xdr::TransactionResult {
                        fee_charged: 100,
                        result: stellar_xdr::TransactionResultResult::TxBadSeq,
                        ext: stellar_xdr::TransactionResultExt::V0,
                    }
                    .to_xdr_base64(stellar_xdr::Limits::none())
                    .unwrap();
                    return ResponseTemplate::new(200).set_body_json(json!({
                        "jsonrpc": "2.0", "id": body["id"],
                        "result": { "status": "ERROR", "hash": "00".repeat(32),
                            "latestLedger": 1002, "latestLedgerCloseTime": "0",
                            "errorResultXdr": refused }
                    }));
                }
            }
            if body["method"] == "getTransaction" {
                observed_polls.fetch_add(1, Ordering::SeqCst);
                let status = match *response_outcome.lock().unwrap() {
                    Outcome::Success => { sequence.store(43, Ordering::SeqCst); "SUCCESS" }, Outcome::Timeout | Outcome::Held | Outcome::Refused => "NOT_FOUND", Outcome::Failed => { sequence.store(43, Ordering::SeqCst); "FAILED" },
                };
                let response = ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": body["id"],
                    "result": { "status": status, "ledger": 1001, "latestLedger": 1002, "oldestLedger": 1,
                        "createdAt": (stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1000).to_string() }
                }));
                return if matches!(*response_outcome.lock().unwrap(), Outcome::Held) {
                    response.set_delay(Duration::from_secs(3600))
                } else { response };
            }
        let responder = crate::common::TimeoutRpc::new(vec![
            (
                stellar_agent_test_support::xdr_fixtures::trustline_ledger_key_xdr(&response_source, "USDC", USDC_ISSUER),
                stellar_agent_test_support::xdr_fixtures::trustline_entry_xdr(&response_source, "USDC", USDC_ISSUER, 500_000_000_000),
            ),
            claim_entry(&response_source),
            (
                account_ledger_key_xdr(USDC_ISSUER),
                account_entry_xdr_with_seq(USDC_ISSUER, 500_000_000_000, 0, 1),
            ),
            (
                account_ledger_key_xdr(&response_source),
                account_entry_xdr_with_seq(&response_source, 500_000_000_000, 0, sequence.load(Ordering::SeqCst)),
            ),
            (
                account_ledger_key_xdr(DEST),
                account_entry_xdr_with_seq(DEST, 500_000_000_000, 0, 42),
            ),
            (
                account_ledger_key_xdr(DOMAIN_DEST),
                home_domain_account_entry(DOMAIN_DEST, UNRESOLVED_HOME_DOMAIN),
            ),
        ]);
            responder.respond(request)
        }).mount(&rpc).await;
        Self {
            server,
            profile,
            name: name.to_owned(),
            source,
            outcomes,
            sends,
            polls,
            signer_reads,
            nonce_reads,
            policy_dir,
            approval_dir,
            rpc,
            _root: root,
            _clock: clock,
        }
    }

    async fn simulate_pay(&self, amount: i128) -> Value {
        let result = self
            .server
            .call_stellar_pay(
                serde_json::from_value(json!({
                    "chain_id": "stellar:testnet", "source": self.source, "destination": DEST,
                    "asset": "native", "amount_in_stroops": amount.to_string()
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        result_json(&result)
    }

    fn install_payment_toolset(&mut self) {
        let root = self.policy_dir.path().join("toolsets");
        stellar_agent_toolsets_install::write_toolset_for_test(
            &root,
            "payment-toolset",
            &["propose-transaction", "sign-payment"],
            &[],
            "2026-06-02T00:00:00Z",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &crate::common::toolset_pin_key(),
        )
        .unwrap();
        let now = now_unix_ms().unwrap();
        let grant = build_attested_grant(
            stellar_agent_core::approval::fixtures::approval_nonce(),
            "payment-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "0".repeat(64),
            "sign-payment".to_owned(),
            DEST.to_owned(),
            "XLM".to_owned(),
            1,
            100_000_000,
            process_uid_for_attestation().unwrap(),
            now,
            TOOLSET_GRANT_DEFAULT_TTL_MS,
            &ATTESTATION_KEY,
            &stellar_agent_core::approval::AttestationBinding::new(&self.name, "stellar:testnet"),
        )
        .unwrap();
        ToolsetGrantStore::open(root.join("grants.toml"), now)
            .unwrap()
            .insert(grant)
            .unwrap();
        self.bind_payment_toolset();
    }

    fn bind_payment_toolset(&mut self) {
        let root = self.policy_dir.path().join("toolsets");
        self.server.set_toolsets_root_for_test(root.clone());
        self.server
            .set_toolset_pin_key_for_test(crate::common::toolset_pin_key());
        self.server
            .set_grant_store_path_for_test(root.join("grants.toml"));
    }

    async fn prepare_pay_route(
        &self,
        args: Value,
        toolset: bool,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if toolset {
            self.server
                .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                    toolset: "payment-toolset".to_owned(),
                    action: "stellar_pay".to_owned(),
                    chain_id: Some("stellar:testnet".to_owned()),
                    args,
                })
                .await
        } else {
            self.server
                .call_stellar_pay(serde_json::from_value(args).unwrap())
                .await
        }
    }

    async fn simulate_pay_route(&self, amount: i128, toolset: bool) -> Value {
        result_json(
            &self
                .prepare_pay_route(
                    json!({"chain_id":"stellar:testnet", "source":self.source,
                        "destination":DEST,"asset":"native","amount_in_stroops":amount.to_string()}),
                    toolset,
                )
                .await
                .unwrap(),
        )
    }

    async fn commit_pay_route(&self, args: StellarPayCommitArgs, toolset: bool) -> Value {
        if toolset {
            result_json(
                &self
                    .server
                    .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                        toolset: "payment-toolset".to_owned(),
                        action: "stellar_pay_commit".to_owned(),
                        chain_id: Some("stellar:testnet".to_owned()),
                        args: pay_json(&args),
                    })
                    .await
                    .unwrap(),
            )
        } else {
            self.commit_pay(args).await
        }
    }

    /// Approves the pending request of `data` and returns its nonce.
    fn attest(&self, data: &Value) -> String {
        let nonce = data["approval"]["approval_nonce"]
            .as_str()
            .expect("simulation requests approval");
        let envelope = data["envelope_xdr"].as_str().unwrap();
        self.attest_nonce(nonce, envelope);
        nonce.to_owned()
    }

    fn attest_nonce(&self, nonce: &str, envelope: &str) {
        let mut store = PendingApprovalStore::open(
            self.approval_dir.path().join(format!("{}.toml", self.name)),
        )
        .unwrap();
        let stored = store.get(nonce).unwrap().clone();
        let blob = compute_attestation_v4(
            &ATTESTATION_KEY,
            &stellar_agent_core::approval::AttestationBinding::new(
                &self.name,
                self.profile.chain_id.caip2_str(),
            ),
            nonce,
            &envelope_sha256(envelope.as_bytes()),
            &process_uid_for_attestation().unwrap(),
            &stored.attested_lifetime(),
            &stellar_agent_core::approval::AttestedApprover::Local,
        );
        store
            .record_attestation(
                nonce,
                blob,
                stellar_agent_core::approval::AttestedApprover::Local,
            )
            .unwrap();
    }

    fn pay_args(
        &self,
        data: &Value,
        amount: i128,
        approval_nonce: Option<String>,
    ) -> StellarPayCommitArgs {
        let mut args: StellarPayCommitArgs = serde_json::from_value(json!({
            "chain_id": "stellar:testnet", "source": self.source, "destination": DEST,
            "asset": "native", "amount_in_stroops": amount.to_string(),
            "nonce": data["nonce"], "expires_at_unix_ms": data["expires_at_unix_ms"],
            "envelope_xdr": data["envelope_xdr"],
        }))
        .unwrap();
        args.approval_nonce = approval_nonce;
        args
    }

    async fn commit_pay(&self, args: StellarPayCommitArgs) -> Value {
        self.commit_pay_with_late_answer(args, false).await
    }

    async fn commit_pay_with_late_answer(&self, args: StellarPayCommitArgs, late: bool) -> Value {
        self.commit_pay_driven(args, late, false).await
    }

    /// [`Self::commit_pay_with_late_answer`] on the toolset route of the
    /// installed payment toolset when `toolset` is set.
    async fn commit_pay_driven(
        &self,
        args: StellarPayCommitArgs,
        late: bool,
        toolset: bool,
    ) -> Value {
        let call: std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<CallToolResult, rmcp::ErrorData>> + '_>,
        > = if toolset {
            Box::pin(
                self.server
                    .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                        toolset: "payment-toolset".to_owned(),
                        action: "stellar_pay_commit".to_owned(),
                        chain_id: Some("stellar:testnet".to_owned()),
                        args: pay_json(&args),
                    }),
            )
        } else {
            Box::pin(self.server.call_stellar_pay_commit(args))
        };
        let outcome = *self.outcomes.lock().unwrap();
        let expires = late || matches!(outcome, Outcome::Timeout | Outcome::Held);
        let polls_before = self.polls.load(Ordering::SeqCst);
        confirmation_trace::reset();
        let release = late.then(confirmation_trace::hold_answers);
        let t0 = tokio::time::Instant::now();
        let deadline = t0 + self.profile.submit_timeout();
        let at = deadline + Duration::from_nanos(999_999);
        let result = result_json(
            &drive_call(call, |probe| async move {
                if expires {
                    wait_until("the confirmation deadline is armed", || {
                        confirmation_trace::snapshot().armed.is_some()
                    })
                    .await;
                    assert_eq!(
                        confirmation_trace::snapshot().armed,
                        Some(deadline),
                        "the configured submission deadline is armed"
                    );
                    wait_until("the confirmation phase barrier", || {
                        let trace = confirmation_trace::snapshot();
                        if late {
                            trace.answer_held
                        } else if matches!(outcome, Outcome::Held) {
                            trace.requests == 1
                                && self.polls.load(Ordering::SeqCst) == polls_before + 1
                        } else {
                            trace
                                .sleeps
                                .last()
                                .is_some_and(|(_, until)| *until == deadline)
                        }
                    })
                    .await;
                    tokio::time::advance(
                        (deadline - Duration::from_millis(1))
                            .duration_since(tokio::time::Instant::now()),
                    )
                    .await;
                    let_io_run(Duration::from_millis(20)).await;
                    assert!(
                        !probe.finished(),
                        "the commit is pending one tick before the deadline"
                    );
                    assert_eq!(confirmation_trace::snapshot().decided, None);
                    if let Some(release) = release {
                        release.release();
                    }
                    tokio::time::advance(at.duration_since(tokio::time::Instant::now())).await;
                    wait_until("the commit ends at the deadline tick", || probe.finished()).await;
                }
            })
            .await
            .unwrap(),
        );
        if expires {
            let branch = if late {
                Branch::AnswerAtOrAfterDeadline
            } else if matches!(outcome, Outcome::Held) {
                Branch::CutInFlight
            } else {
                Branch::BeforeRequest
            };
            assert_eq!(
                confirmation_trace::snapshot().decided,
                Some((at, branch)),
                "the expected confirmation branch decides at the deadline tick"
            );
            assert_eq!(confirmation_trace::snapshot().requests, 1);
            assert_eq!(
                self.polls.load(Ordering::SeqCst),
                polls_before + 1,
                "only one confirmation poll"
            );
        }
        result
    }

    fn window(&self) -> WindowSnapshot {
        snapshot(&self.profile, &self.name)
    }

    fn assert_send_reserved(&self) {
        assert_eq!(
            *self.sends.lock().unwrap(),
            vec![WindowSnapshot {
                amount: AMOUNT,
                entries: 1,
                pending: 1
            }],
            "the complete amount must be reserved when bytes reach RPC"
        );
    }

    fn assert_legs(&self, kind: &str, action: &str, amount: Option<i128>) {
        assert!(
            crate::common::rows_of_kind(
                &crate::common::audit_rows(&self.profile),
                "value_action_submitted"
            )
            .is_empty()
        );
        let rows = crate::common::audit_rows(&self.profile);
        let selected = crate::common::rows_of_kind(&rows, kind);
        assert_eq!(selected.len(), 1, "one row per submission: {rows:?}");
        let legs = selected[0]["legs"].as_array().expect("audit legs");
        assert_eq!(
            legs.len(),
            1,
            "the gate-sized leg must survive approval: {rows:?}"
        );
        assert_eq!(legs[0]["action"], action);
        assert_eq!(
            legs[0]["amount"],
            amount
                .map(|n| Value::String(n.to_string()))
                .unwrap_or(Value::Null)
        );
    }
}

#[tokio::test]
#[serial]
async fn approval_above_payment_gate_pending_reason_and_approval_round_trip() {
    use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope};

    let rules = ["stellar_pay", "stellar_pay_commit"]
        .map(|tool| {
            format!(
                r#"
[[rules]]
match = {{ tool = "{tool}", chain = "*" }}
criteria = [
    {{ kind = "approval_above", asset = "native", max_stroops = 100 }},
    {{ kind = "per_tx_cap", asset = "native", max_stroops = 500 }},
]
decision = "allow"
"#
            )
        })
        .join("\n");
    let h = Harness::with_rules("approval-above", Outcome::Success, &rules).await;

    let small = h.simulate_pay(25).await;
    assert_eq!(small["ok"], true, "{small}");
    assert!(small["data"].get("approval").is_none(), "{small}");

    let large = h.simulate_pay(600).await;
    assert_eq!(
        large["error"]["code"], "policy.deny.per_tx_cap_exceeded",
        "{large}"
    );
    assert!(h.sends.lock().unwrap().is_empty());

    let sim = h.simulate_pay(150).await;
    assert_eq!(sim["ok"], true, "{sim}");
    assert_eq!(h.signer_reads.load(Ordering::SeqCst), 0);
    let envelope = TransactionEnvelope::from_xdr_base64(
        sim["data"]["envelope_xdr"].as_str().unwrap(),
        Limits::none(),
    )
    .unwrap();
    let TransactionEnvelope::Tx(unsigned) = envelope else {
        panic!("payment simulation returns a v1 envelope");
    };
    assert!(unsigned.signatures.is_empty());
    let nonce = sim["data"]["approval"]["approval_nonce"].as_str().unwrap();
    let reason = "0.000015 XLM is above your approval limit of 0.00001 XLM";
    assert_eq!(sim["data"]["approval"]["reason"], reason);
    {
        let store =
            PendingApprovalStore::open(h.approval_dir.path().join(format!("{}.toml", h.name)))
                .unwrap();
        let pending = store
            .get(nonce)
            .expect("escalation persists a pending approval");
        assert_eq!(pending.reason.as_deref(), Some(reason));
    }
    let unapproved = h.commit_pay(h.pay_args(&sim["data"], 150, None)).await;
    assert_eq!(
        unapproved["error"]["code"], "policy.approval_required",
        "{unapproved}"
    );
    assert!(h.sends.lock().unwrap().is_empty());

    assert_eq!(h.signer_reads.load(Ordering::SeqCst), 0);

    let approved = h.attest(&sim["data"]);
    let result = h
        .commit_pay(h.pay_args(&sim["data"], 150, Some(approved)))
        .await;
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(h.sends.lock().unwrap().len(), 1);
    assert!(h.signer_reads.load(Ordering::SeqCst) > 0);
    let requests = h.rpc.received_requests().await.unwrap();
    let submissions: Vec<Value> = requests
        .iter()
        .map(|request| serde_json::from_slice::<Value>(&request.body).unwrap())
        .filter(|body| body["method"] == "sendTransaction")
        .collect();
    assert_eq!(submissions.len(), 1);
    let envelope = TransactionEnvelope::from_xdr_base64(
        submissions[0]["params"]["transaction"].as_str().unwrap(),
        Limits::none(),
    )
    .unwrap();
    let TransactionEnvelope::Tx(signed) = envelope else {
        panic!("payment submission carries a v1 envelope");
    };
    assert_eq!(signed.tx, unsigned.tx);
    assert_eq!(signed.signatures.len(), 1);
}

#[tokio::test]
#[serial]
async fn approved_payment_reserves_before_send_and_settles_with_sized_audit_legs() {
    let h = Harness::new("cap-approved-confirm", "require_approval", Outcome::Success).await;
    let sim = h.simulate_pay(AMOUNT).await;
    assert_eq!(sim["ok"], true, "{sim}");
    assert_eq!(
        h.window(),
        WindowSnapshot {
            amount: 0,
            entries: 0,
            pending: 0
        },
        "requesting approval takes no reservation"
    );
    assert!(h.sends.lock().unwrap().is_empty());
    let args = h.pay_args(&sim["data"], AMOUNT, Some(h.attest(&sim["data"])));
    let result = h.commit_pay(args).await;
    assert_eq!(result["ok"], true, "{result}");
    h.assert_send_reserved();
    assert_eq!(
        h.window(),
        WindowSnapshot {
            amount: AMOUNT,
            entries: 1,
            pending: 1
        }
    );
    h.assert_legs("value_action_pending", "payment", Some(AMOUNT));
}

#[tokio::test]
#[serial]
async fn approval_does_not_waive_commit_time_cap_denial() {
    let h = Harness::new("cap-approved-second", "require_approval", Outcome::Success).await;
    let first = h.simulate_pay(AMOUNT).await;
    let second = h.simulate_pay(50_000_000).await;
    let first = h.pay_args(&first["data"], AMOUNT, Some(h.attest(&first["data"])));
    let second = h.pay_args(&second["data"], 50_000_000, Some(h.attest(&second["data"])));
    assert_eq!(h.commit_pay(first).await["ok"], true);
    let refusal = h.commit_pay(second).await;
    assert_eq!(
        refusal["error"]["code"], "policy.deny.per_period_cap_exceeded",
        "{refusal}"
    );
    h.assert_send_reserved();
    assert_eq!(h.window().amount, AMOUNT);
}

#[tokio::test]
#[serial]
async fn approved_timeout_keeps_cap_until_transaction_status_settles() {
    let h = Harness::new("cap-approved-timeout", "require_approval", Outcome::Timeout).await;
    let sim = h.simulate_pay(AMOUNT).await;
    let result = h
        .commit_pay(h.pay_args(&sim["data"], AMOUNT, Some(h.attest(&sim["data"]))))
        .await;
    assert_eq!(result["error"]["code"], "submission.tx_timeout", "{result}");
    h.assert_send_reserved();
    assert_eq!(
        h.window(),
        WindowSnapshot {
            amount: AMOUNT,
            entries: 1,
            pending: 1
        }
    );
    assert!(
        crate::common::rows_of_kind(
            &crate::common::audit_rows(&h.profile),
            "value_action_submitted"
        )
        .is_empty()
    );
    let details = &result["error"]["details"];
    *h.outcomes.lock().unwrap() = Outcome::Success;
    let status = result_json(
        &h.server
            .call_stellar_transaction_status(StellarTransactionStatusArgs {
                chain_id: "stellar:testnet".to_owned(),
                tx_hash: Some(details["tx_hash"].as_str().unwrap().to_owned()),
                business_id: None,
                retry_recovery: false,
            })
            .await
            .unwrap(),
    );
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(
        h.window(),
        WindowSnapshot {
            amount: AMOUNT,
            entries: 1,
            pending: 1
        }
    );
    let receipt = ReceiptStore::open(&h.name)
        .unwrap()
        .get(details["envelope_hash"].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Success);
    h.assert_legs("value_action_pending", "payment", Some(AMOUNT));
    let rows = crate::common::audit_rows(&h.profile);
    assert!(crate::common::rows_of_kind(&rows, "value_action_submitted").is_empty());
    let submitted = crate::common::rows_of_kind(&rows, "value_action_pending");
    assert_eq!(submitted[0]["policy_decision"], "require_approval");
    assert_eq!(
        submitted[0]["approval_nonce"],
        sim["data"]["approval"]["approval_nonce"]
    );
}

#[tokio::test]
#[serial]
async fn approved_timeout_cuts_an_in_flight_confirmation_poll() {
    let h = Harness::new("cap-approved-held", "require_approval", Outcome::Held).await;
    let sim = h.simulate_pay(AMOUNT).await;
    let result = h
        .commit_pay(h.pay_args(&sim["data"], AMOUNT, Some(h.attest(&sim["data"]))))
        .await;
    assert_eq!(result["error"]["code"], "submission.tx_timeout", "{result}");
    h.assert_send_reserved();
    assert_eq!(
        h.window(),
        WindowSnapshot {
            amount: AMOUNT,
            entries: 1,
            pending: 1
        }
    );
    assert!(
        crate::common::rows_of_kind(
            &crate::common::audit_rows(&h.profile),
            "value_action_submitted"
        )
        .is_empty()
    );
    let receipt = ReceiptStore::open(&h.name)
        .unwrap()
        .get(
            result["error"]["details"]["envelope_hash"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Pending);
    h.assert_legs("value_action_pending", "payment", Some(AMOUNT));
}

#[tokio::test]
#[serial]
async fn approved_confirmation_ready_after_the_deadline_is_a_timeout() {
    let h = Harness::new("cap-approved-late", "require_approval", Outcome::Success).await;
    let sim = h.simulate_pay(AMOUNT).await;
    let result = h
        .commit_pay_with_late_answer(
            h.pay_args(&sim["data"], AMOUNT, Some(h.attest(&sim["data"]))),
            true,
        )
        .await;
    assert_eq!(result["error"]["code"], "submission.tx_timeout", "{result}");
    h.assert_send_reserved();
    assert_eq!(
        h.window(),
        WindowSnapshot {
            amount: AMOUNT,
            entries: 1,
            pending: 1
        }
    );
    assert!(
        crate::common::rows_of_kind(
            &crate::common::audit_rows(&h.profile),
            "value_action_submitted"
        )
        .is_empty()
    );
    let receipt = ReceiptStore::open(&h.name)
        .unwrap()
        .get(
            result["error"]["details"]["envelope_hash"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Pending);
    h.assert_legs("value_action_pending", "payment", Some(AMOUNT));
    let details = &result["error"]["details"];
    *h.outcomes.lock().unwrap() = Outcome::Success;
    let status = result_json(
        &h.server
            .call_stellar_transaction_status(StellarTransactionStatusArgs {
                chain_id: "stellar:testnet".to_owned(),
                tx_hash: Some(details["tx_hash"].as_str().unwrap().to_owned()),
                business_id: None,
                retry_recovery: false,
            })
            .await
            .unwrap(),
    );
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(
        h.window(),
        WindowSnapshot {
            amount: AMOUNT,
            entries: 1,
            pending: 1
        }
    );
    let receipt = ReceiptStore::open(&h.name)
        .unwrap()
        .get(details["envelope_hash"].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Success);
    h.assert_legs("value_action_pending", "payment", Some(AMOUNT));
    let rows = crate::common::audit_rows(&h.profile);
    assert!(crate::common::rows_of_kind(&rows, "value_action_submitted").is_empty());
    let submitted = crate::common::rows_of_kind(&rows, "value_action_pending");
    assert_eq!(submitted[0]["policy_decision"], "require_approval");
    assert_eq!(
        submitted[0]["approval_nonce"],
        sim["data"]["approval"]["approval_nonce"]
    );
}

#[tokio::test]
#[serial]
async fn approved_reported_failure_retains_cap() {
    let h = Harness::new("cap-approved-failed", "require_approval", Outcome::Failed).await;
    let sim = h.simulate_pay(AMOUNT).await;
    let result = h
        .commit_pay(h.pay_args(&sim["data"], AMOUNT, Some(h.attest(&sim["data"]))))
        .await;
    assert_eq!(result["ok"], false, "{result}");
    h.assert_send_reserved();
    assert_eq!(
        h.window(),
        WindowSnapshot {
            amount: AMOUNT,
            entries: 1,
            pending: 1
        }
    );
    h.assert_legs("value_action_pending", "payment", Some(AMOUNT));
    assert!(
        crate::common::rows_of_kind(
            &crate::common::audit_rows(&h.profile),
            "value_action_failed"
        )
        .is_empty()
    );
    assert_eq!(h.simulate_pay(AMOUNT).await["ok"], false);
}

#[tokio::test]
#[serial]
async fn missing_or_invalid_attestation_never_reserves_or_sends() {
    let h = Harness::new(
        "cap-approved-bad-attestation",
        "require_approval",
        Outcome::Success,
    )
    .await;
    let sim = h.simulate_pay(AMOUNT).await;
    let valid = h.attest(&sim["data"]);
    let recorded = std::fs::read(h.store_path()).unwrap();
    edit_inbox_row(&h.store_path(), &valid, |row| {
        row["attestation_blob_b64"] =
            toml_edit::value(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0; 32]));
    });
    for approval in [None, Some(valid.clone())] {
        let result = h
            .commit_pay(h.pay_args(&sim["data"], AMOUNT, approval))
            .await;
        assert_eq!(
            result["error"]["code"], "policy.approval_required",
            "{result}"
        );
        assert_eq!(
            h.window(),
            WindowSnapshot {
                amount: 0,
                entries: 0,
                pending: 0
            }
        );
        assert!(h.sends.lock().unwrap().is_empty());
        assert!(
            crate::common::rows_of_kind(
                &crate::common::audit_rows(&h.profile),
                "value_action_pending"
            )
            .is_empty()
        );
    }
    std::fs::write(h.store_path(), recorded).unwrap();
    assert_eq!(
        h.commit_pay(h.pay_args(&sim["data"], AMOUNT, Some(valid)))
            .await["ok"],
        true
    );
    h.assert_send_reserved();
}

#[tokio::test]
#[serial]
async fn approved_pending_cap_survives_server_restart_and_store_hydration() {
    let mut h = Harness::new("cap-approved-restart", "require_approval", Outcome::Timeout).await;
    let sim = h.simulate_pay(AMOUNT).await;
    assert_eq!(
        h.commit_pay(h.pay_args(&sim["data"], AMOUNT, Some(h.attest(&sim["data"]))))
            .await["error"]["code"],
        "submission.tx_timeout"
    );
    h.assert_send_reserved();
    let restarted =
        WalletServer::new_with_policy_dir_for_test(h.profile.clone(), h.policy_dir.path()).unwrap();
    drop(std::mem::replace(&mut h.server, restarted));
    h.server
        .set_approval_dir_for_test(h.approval_dir.path().to_owned());
    assert_eq!(
        h.window(),
        WindowSnapshot {
            amount: AMOUNT,
            entries: 1,
            pending: 1
        }
    );
    let refused = h.simulate_pay(50_000_000).await;
    assert_eq!(
        refused["error"]["code"], "policy.deny.per_period_cap_exceeded",
        "{refused}"
    );
    assert_eq!(h.sends.lock().unwrap().len(), 1);
}

#[tokio::test]
#[serial]
async fn approved_sponsored_account_creation_reserves_and_settles() {
    let h = Harness::new("cap-approved-create", "require_approval", Outcome::Success).await;
    let destination = stellar_strkey::ed25519::PublicKey(
        SigningKey::from_bytes(&[0x62; 32])
            .verifying_key()
            .to_bytes(),
    )
    .to_string()
    .to_string();
    let sim_args = json!({"chain_id": "stellar:testnet", "source": h.source, "destination": destination, "starting_balance": "6 XLM"});
    let sim = result_json(
        &h.server
            .call_stellar_create_account(serde_json::from_value(sim_args.clone()).unwrap())
            .await
            .unwrap(),
    );
    assert_eq!(sim["ok"], true, "{sim}");
    assert_eq!(h.window().amount, 0);
    let nonce = h.attest(&sim["data"]);
    let mut args = sim_args;
    for field in ["nonce", "expires_at_unix_ms", "envelope_xdr"] {
        args[field] = sim["data"][field].clone();
    }
    args["approval_nonce"] = json!(nonce);
    let result = result_json(
        &h.server
            .call_stellar_create_account_commit(serde_json::from_value(args).unwrap())
            .await
            .unwrap(),
    );
    assert_eq!(result["ok"], true, "{result}");
    h.assert_send_reserved();
    assert_eq!(
        h.window(),
        WindowSnapshot {
            amount: AMOUNT,
            entries: 1,
            pending: 1
        }
    );
    h.assert_legs("value_action_pending", "account_creation", Some(AMOUNT));
}

#[tokio::test]
#[serial]
async fn toolset_policy_consent_keeps_effects_and_reservation() {
    for decision in ["allow", "require_approval"] {
        let mut h = Harness::with_policy_chain(
            "cap-toolset-policy",
            decision,
            Outcome::Success,
            "",
            "stellar:testnet",
        )
        .await;
        let cache = Arc::new(crate::common::CountingCounterpartyCache::default());
        h.server.set_counterparty_resolver_for_test(cache.clone());
        let tools = tempfile::tempdir().unwrap();
        stellar_agent_toolsets_install::write_toolset_for_test(
            tools.path(),
            "payment-toolset",
            &["sign-payment"],
            &[],
            "2026-06-02T00:00:00Z",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &crate::common::toolset_pin_key(),
        )
        .unwrap();
        let grant_path = tools.path().join("grants.toml");
        let now = now_unix_ms().unwrap();
        let grant = build_attested_grant(
            stellar_agent_core::approval::fixtures::approval_nonce(),
            "payment-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
            "sign-payment".to_owned(),
            DEST.to_owned(),
            "XLM".to_owned(),
            1,
            100_000_000,
            process_uid_for_attestation().unwrap(),
            now,
            TOOLSET_GRANT_DEFAULT_TTL_MS,
            &ATTESTATION_KEY,
            &stellar_agent_core::approval::AttestationBinding::new(&h.name, "stellar:testnet"),
        )
        .unwrap();
        ToolsetGrantStore::open(grant_path.clone(), now)
            .unwrap()
            .insert(grant)
            .unwrap();
        h.server.set_toolsets_root_for_test(tools.path().to_owned());
        h.server
            .set_toolset_pin_key_for_test(crate::common::toolset_pin_key());
        h.server.set_grant_store_path_for_test(grant_path.clone());
        let sim = h.simulate_pay(AMOUNT).await;
        assert_eq!(
            cache.reads(),
            1,
            "preparation and paired commit share the cache"
        );
        assert_eq!(sim["data"]["approval"].is_null(), decision == "allow");
        let args = h.pay_args(&sim["data"], AMOUNT, None);
        let invoke = |params| StellarToolsetInvokeArgs {
            toolset: "payment-toolset".to_owned(),
            action: "stellar_pay_commit".to_owned(),
            chain_id: Some("stellar:testnet".to_owned()),
            args: params,
        };
        if decision == "allow" {
            let result = result_json(
                &h.server
                    .call_stellar_toolset_invoke(invoke(pay_json(&args)))
                    .await
                    .unwrap(),
            );
            assert_eq!(result["ok"], true, "{result}");
            assert!(
                !h.approval_dir
                    .path()
                    .join(format!("{}.toml", h.name))
                    .exists()
            );
            h.assert_send_reserved();
            assert_eq!(
                h.window(),
                WindowSnapshot {
                    amount: AMOUNT,
                    entries: 1,
                    pending: 1
                }
            );
            h.assert_legs("value_action_pending", "payment", Some(AMOUNT));
            let rows = crate::common::audit_rows(&h.profile);
            assert_eq!(
                crate::common::rows_of_kind(&rows, "value_action_pending")[0]["policy_decision"],
                "allow"
            );
            drop(ToolsetGrantStore::open(grant_path, now).unwrap());
            drop(stellar_agent_toolsets_install::lock_toolsets(tools.path()).unwrap());
            continue;
        }
        let mut contradictory = pay_json(&args);
        contradictory["amount_in_stroops"] = json!("1");
        contradictory["memo_text"] = json!("caller memo");
        contradictory["fee"] = json!("500");
        let prompt = result_json(
            &h.server
                .call_stellar_toolset_invoke(invoke(contradictory))
                .await
                .unwrap(),
        );
        assert_eq!(
            prompt["error"]["code"], "policy.approval_required",
            "{prompt}"
        );
        // The resolver's toolset and grant locks end with its call.
        drop(
            ToolsetGrantStore::open(grant_path, now).expect("a grant writer opens after the call"),
        );
        drop(
            stellar_agent_toolsets_install::lock_toolsets(tools.path())
                .expect("an install proceeds after the call"),
        );
        let nonce = {
            let store =
                PendingApprovalStore::open(h.approval_dir.path().join(format!("{}.toml", h.name)))
                    .unwrap();
            let entries = store.snapshot(now_unix_ms().unwrap());
            assert_eq!(entries.len(), 1, "toolset queues per-action approval");
            let entry = store.get(&entries[0].approval_nonce).unwrap();
            let stellar_agent_core::approval::ApprovalKind::PaymentSimulated {
                summary_simulated_seq_num,
                summary_simulated_fee_stroops,
                envelope_xdr_b64,
                summary_amount_stroops,
                summary_memo,
                ..
            } = &entry.kind
            else {
                panic!("payment entry")
            };
            assert_eq!(*summary_simulated_seq_num, 43);
            assert_eq!(*summary_simulated_fee_stroops, 100);
            assert_eq!(
                envelope_xdr_b64,
                sim["data"]["envelope_xdr"].as_str().unwrap()
            );
            assert_eq!(*summary_amount_stroops, 60_000_000);
            assert!(summary_memo.is_none());
            let facts = stellar_agent_core::approval::attest::classic_entry_summary(&entry.kind)
                .unwrap()
                .unwrap();
            assert_eq!(
                facts.memo,
                stellar_agent_core::envelope_decode::ClassicMemo::None
            );
            assert!(h.sends.lock().unwrap().is_empty());
            assert_eq!(h.signer_reads.load(Ordering::SeqCst), 0);
            assert_eq!(h.window().pending, 0);
            entries[0].approval_nonce.clone()
        };
        for candidate in [nonce.clone(), "A".repeat(22)] {
            let invalid = h.pay_args(&sim["data"], AMOUNT, Some(candidate));
            let refusal = result_json(
                &h.server
                    .call_stellar_toolset_invoke(invoke(pay_json(&invalid)))
                    .await
                    .unwrap(),
            );
            assert_eq!(refusal["error"]["code"], prompt["error"]["code"]);
            assert!(refusal["error"].get("details").is_none(), "{refusal}");
        }
        h.attest_nonce(&nonce, args.envelope_xdr.as_deref().unwrap());
        let result = result_json(
            &h.server
                .call_stellar_toolset_invoke(invoke(pay_json(&h.pay_args(
                    &sim["data"],
                    AMOUNT,
                    Some(nonce.clone()),
                ))))
                .await
                .unwrap(),
        );
        assert_eq!(result["ok"], true, "{result}");
        h.assert_send_reserved();
        assert_eq!(
            h.window(),
            WindowSnapshot {
                amount: AMOUNT,
                entries: 1,
                pending: 1
            }
        );
        h.assert_legs("value_action_pending", "payment", Some(AMOUNT));
    }
}

/// The toolset route's unattended commit records a payment leg hashing the
/// complete G, M0, and maximum-ID destination of the grant's account, with the
/// literal digest and redaction, the gate-sized amount and asset, and no row
/// holding the address. Its success carries the complete destination.
#[tokio::test]
#[serial]
async fn every_payment_recorder_hashes_the_complete_destination() {
    for asset in ["native".to_owned(), format!("USDC:{USDC_ISSUER}")] {
        for (index, (destination, sha256, redacted)) in [
            (
                DEST,
                "21a69b39409ada7a918f60199db819ed7a2c4f11f049c48dca37e3db2688adad",
                "GA5ZS...4KZVN",
            ),
            (
                "MA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KAAAAAAAAAAAAB2QA",
                "abcbc3c681989a64ad53637c2b1efc1bcbbe2354f712d40714971981f266cde7",
                "MA5ZS...AB2QA",
            ),
            (
                "MA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4L7777777777776KKM",
                "51b2dbb0e8bdf2c98cbde3a823707957ac0b92aac5437fc033a4e8216e338c66",
                "MA5ZS...76KKM",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let h = Harness::with_policy_chain(
                &format!("cap-toolset-hash-{index}"),
                "allow",
                Outcome::Success,
                "",
                "stellar:testnet",
            )
            .await;
            let tools = tempfile::tempdir().unwrap();
            stellar_agent_toolsets_install::write_toolset_for_test(
                tools.path(),
                "payment-toolset",
                &["sign-payment"],
                &[],
                "2026-06-02T00:00:00Z",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &crate::common::toolset_pin_key(),
            )
            .unwrap();
            let grant_path = tools.path().join("grants.toml");
            let now = now_unix_ms().unwrap();
            let grant = build_attested_grant(
                stellar_agent_core::approval::fixtures::approval_nonce(),
                "payment-toolset".to_owned(),
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                "1.0.0".to_owned(),
                "0".repeat(64),
                "sign-payment".to_owned(),
                DEST.to_owned(),
                if asset == "native" {
                    "XLM".to_owned()
                } else {
                    asset.clone()
                },
                1,
                100_000_000,
                process_uid_for_attestation().unwrap(),
                now,
                TOOLSET_GRANT_DEFAULT_TTL_MS,
                &ATTESTATION_KEY,
                &stellar_agent_core::approval::AttestationBinding::new(&h.name, "stellar:testnet"),
            )
            .unwrap();
            ToolsetGrantStore::open(grant_path.clone(), now)
                .unwrap()
                .insert(grant)
                .unwrap();
            let mut h = h;
            h.server.set_toolsets_root_for_test(tools.path().to_owned());
            h.server
                .set_toolset_pin_key_for_test(crate::common::toolset_pin_key());
            h.server.set_grant_store_path_for_test(grant_path);
            let sim = result_json(
                &h.server
                    .call_stellar_pay(
                        serde_json::from_value(json!({
                            "chain_id": "stellar:testnet", "source": h.source,
                            "destination": destination, "asset": asset,
                            "amount_in_stroops": AMOUNT.to_string()
                        }))
                        .unwrap(),
                    )
                    .await
                    .unwrap(),
            );
            assert_eq!(sim["ok"], true, "{destination}: {sim}");
            let with_destination = |approval: Option<String>| {
                let mut args = h.pay_args(&sim["data"], AMOUNT, approval);
                args.destination = destination.to_owned();
                args.asset = asset.clone();
                args
            };
            let invoke = |params| StellarToolsetInvokeArgs {
                toolset: "payment-toolset".to_owned(),
                action: "stellar_pay_commit".to_owned(),
                chain_id: Some("stellar:testnet".to_owned()),
                args: params,
            };
            let result = result_json(
                &h.server
                    .call_stellar_toolset_invoke(invoke(pay_json(&with_destination(None))))
                    .await
                    .unwrap(),
            );
            assert!(
                !h.approval_dir
                    .path()
                    .join(format!("{}.toml", h.name))
                    .exists(),
                "Allow queues no consent"
            );
            assert_eq!(result["ok"], true, "{destination}: {result}");
            assert_eq!(result["data"]["destination"], destination, "{result}");
            assert!(result["data"].get("destinations").is_none(), "{result}");
            h.assert_legs("value_action_pending", "payment", Some(AMOUNT));
            let rows = crate::common::audit_rows(&h.profile);
            let pending = crate::common::rows_of_kind(&rows, "value_action_pending");
            let leg = &pending[0]["legs"][0];
            assert_eq!(leg["destination_sha256"], sha256, "{destination}: {leg}");
            assert_eq!(
                leg["destination_redacted"], redacted,
                "{destination}: {leg}"
            );
            assert_eq!(leg["asset"], asset, "{destination}: {leg}");
            assert_eq!(leg["amount"], AMOUNT.to_string(), "{destination}: {leg}");
            let log = std::fs::read_to_string(&h.profile.audit_log_path).unwrap();
            assert!(!log.contains(destination), "{destination}: no row holds it");
        }
    }
}

#[tokio::test]
#[serial]
async fn approved_claim_preserves_non_debit_audit_leg() {
    let h = Harness::new("cap-approved-claim", "require_approval", Outcome::Success).await;
    let mut args = json!({"chain_id": "stellar:testnet", "balance_id": "ab".repeat(32), "source_account": h.source});
    let sim = result_json(
        &h.server
            .call_stellar_claim(serde_json::from_value(args.clone()).unwrap())
            .await
            .unwrap(),
    );
    assert_eq!(sim["ok"], true, "{sim}");
    let nonce = h.attest(&sim["data"]);
    for field in ["nonce", "expires_at_unix_ms", "envelope_xdr"] {
        args[field] = sim["data"][field].clone();
    }
    args["approval_nonce"] = json!(nonce);
    let result = result_json(
        &h.server
            .call_stellar_claim_commit(serde_json::from_value(args).unwrap())
            .await
            .unwrap(),
    );
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(
        *h.sends.lock().unwrap(),
        vec![WindowSnapshot {
            amount: 0,
            entries: 0,
            pending: 0
        }]
    );
    h.assert_legs("value_action_pending", "claim", None);
}

#[tokio::test]
#[serial]
async fn approved_trustline_preserves_non_debit_audit_leg() {
    let h = Harness::new(
        "cap-approved-trustline",
        "require_approval",
        Outcome::Success,
    )
    .await;
    let mut args = json!({"chain_id": "stellar:testnet", "from": h.source, "asset": "USDC", "limit_stroops": "1000000000"});
    let sim = result_json(
        &h.server
            .call_stellar_trustline(serde_json::from_value(args.clone()).unwrap())
            .await
            .unwrap(),
    );
    assert_eq!(sim["ok"], true, "{sim}");
    {
        let store =
            PendingApprovalStore::open(h.approval_dir.path().join(format!("{}.toml", h.name)))
                .unwrap();
        let nonce = sim["data"]["approval"]["approval_nonce"].as_str().unwrap();
        assert!(matches!(
            store.get(nonce).unwrap().kind,
            stellar_agent_core::approval::ApprovalKind::TrustlineSimulated {
                summary_limit_stroops: Some(1_000_000_000),
                ..
            }
        ));
    }
    let nonce = h.attest(&sim["data"]);
    for field in ["nonce", "expires_at_unix_ms", "envelope_xdr"] {
        args[field] = sim["data"][field].clone();
    }
    args["approval_nonce"] = json!(nonce);
    let result = result_json(
        &h.server
            .call_stellar_trustline_commit(serde_json::from_value(args).unwrap())
            .await
            .unwrap(),
    );
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(
        *h.sends.lock().unwrap(),
        vec![WindowSnapshot {
            amount: 0,
            entries: 0,
            pending: 0
        }]
    );
    h.assert_legs("value_action_pending", "trustline", None);
    let rows = crate::common::audit_rows(&h.profile);
    for kind in ["value_action_pending", "value_action_submitted"] {
        if kind == "value_action_submitted" {
            assert!(crate::common::rows_of_kind(&rows, kind).is_empty());
            continue;
        }
        let row = crate::common::rows_of_kind(&rows, kind)[0];
        assert_eq!(
            row["legs"][0]["asset"],
            format!("USDC:{USDC_ISSUER}"),
            "{kind}: {row}"
        );
    }
}

/// Submission rows retain the decision and approval binding of the gate.
#[tokio::test]
#[serial]
async fn submission_rows_preserve_allowed_and_approved_decisions() {
    for decision in ["allow", "require_approval"] {
        for (suffix, outcome, final_kind) in [
            ("success", Outcome::Success, "value_action_submitted"),
            ("failed", Outcome::Failed, "value_action_failed"),
        ] {
            let name = format!("audit-decision-{decision}-{suffix}");
            let h = Harness::new(&name, decision, outcome).await;
            let simulation = h.simulate_pay(AMOUNT).await;
            let approval = if decision == "require_approval" {
                Some(h.attest(&simulation["data"]))
            } else {
                None
            };
            let expected_nonce = approval.clone();
            let result = h
                .commit_pay(h.pay_args(&simulation["data"], AMOUNT, approval))
                .await;
            assert_eq!(result["ok"], suffix == "success", "{result}");
            let rows = crate::common::audit_rows(&h.profile);
            for kind in ["value_action_pending", final_kind] {
                if kind == final_kind {
                    assert!(crate::common::rows_of_kind(&rows, kind).is_empty());
                    continue;
                }
                let matching = crate::common::rows_of_kind(&rows, kind);
                assert_eq!(matching.len(), 1, "{kind}: {rows:?}");
                let row = &matching[0];
                assert_eq!(row["policy_decision"], decision, "{row}");
                assert_eq!(
                    row["approval_nonce"],
                    serde_json::to_value(&expected_nonce).unwrap(),
                    "{row}"
                );
                if expected_nonce.is_none() {
                    assert!(row.get("approval_nonce").is_none(), "{row}");
                }
                assert!(
                    row.get("event_kind").is_none(),
                    "event fields are flattened: {row}"
                );
            }
        }
    }
}

#[tokio::test]
#[serial]
async fn rule_approval_shape_reaches_pending_and_response() {
    for (fields, ttl) in [
        ("ttl_secs = 617\nreason = \"Treasury review\"", 617_000),
        ("reason = \"Treasury review\"", 86_400_000),
    ] {
        let h = Harness::with_approval_fields(
            "rule-shape",
            "require_approval",
            Outcome::Success,
            fields,
        )
        .await;
        let destination = stellar_strkey::ed25519::PublicKey(
            SigningKey::from_bytes(&[0x62; 32])
                .verifying_key()
                .to_bytes(),
        )
        .to_string()
        .to_string();
        let responses = [
            h.simulate_pay(AMOUNT).await,
            result_json(&h.server.call_stellar_create_account(serde_json::from_value(json!({"chain_id":"stellar:testnet", "source":h.source,"destination":destination,"starting_balance":"6 XLM"})).unwrap()).await.unwrap()),
            result_json(&h.server.call_stellar_claim(serde_json::from_value(json!({"chain_id":"stellar:testnet","balance_id":"ab".repeat(32),"source_account":h.source})).unwrap()).await.unwrap()),
            result_json(&h.server.call_stellar_trustline(serde_json::from_value(json!({"chain_id":"stellar:testnet","from":h.source,"asset":"USDC","limit_stroops":"1000000000"})).unwrap()).await.unwrap()),
        ];
        let store =
            PendingApprovalStore::open(h.approval_dir.path().join(format!("{}.toml", h.name)))
                .unwrap();
        for response in responses {
            assert_eq!(response["ok"], true, "{response}");
            let approval = &response["data"]["approval"];
            let nonce = approval["approval_nonce"].as_str().unwrap();
            let pending = store.get(nonce).unwrap();
            assert_eq!(pending.expires_at_unix_ms - pending.created_at_unix_ms, ttl);
            assert_eq!(approval["expires_at_unix_ms"], pending.expires_at_unix_ms);
            assert_eq!(pending.reason.as_deref(), Some("Treasury review"));
            assert_eq!(approval["reason"], "Treasury review");
            assert_eq!(approval["profile"], h.name);
            assert_eq!(approval["chain_id"], h.profile.chain_id.caip2_str());
            let request = pending.approval_request();
            assert_eq!(request.nonce, nonce);
            assert_eq!(u64::from(request.ttl_seconds) * 1_000, ttl);
            assert_eq!(request.reason, pending.reason);
        }
    }
}

/// Every admitted memo survives a public preparation and a reopened approval store.
#[tokio::test]
#[serial]
async fn payment_approval_facts_come_from_the_retained_envelope() {
    for toolset in [true, false] {
        payment_approval_facts_on_route(toolset).await;
    }
}

#[tokio::test]
#[serial]
async fn routed_payment_submission_preserves_bytes_hash_and_recording() {
    let mut h = Harness::new("submission-routed", "require_approval", Outcome::Success).await;
    h.install_payment_toolset();
    let prepared = h.simulate_pay_route(AMOUNT, true).await;
    assert_eq!(prepared["ok"], true, "{prepared}");
    let approval = h.attest(&prepared["data"]);
    let args = h.pay_args(&prepared["data"], AMOUNT, Some(approval));
    let committed = h.commit_pay_route(args, true).await;
    assert_eq!(committed["ok"], true, "{committed}");
    h.assert_send_reserved();
    let requests: Vec<Value> = h
        .rpc
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    let sends: Vec<_> = requests
        .iter()
        .filter(|r| r["method"] == "sendTransaction")
        .collect();
    assert_eq!(sends.len(), 1);
    let hash = stellar_agent_test_support::signed_envelope::send_transaction_hash_hex(
        sends[0],
        stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
    );
    assert_eq!(committed["data"]["tx_hash"], hash, "{committed}");
    let polls: Vec<_> = requests
        .iter()
        .filter(|r| r["method"] == "getTransaction")
        .collect();
    assert!(!polls.is_empty());
    assert!(polls.iter().all(|r| r["params"]["hash"] == hash));
    let signed = sends[0]["params"]["transaction"].as_str().unwrap();
    let expected = stellar_agent_test_support::signed_envelope::transaction_hash_hex(
        prepared["data"]["envelope_xdr"].as_str().unwrap(),
        stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
    );
    assert_eq!(hash, expected);
    assert!(!signed.is_empty());
    assert_eq!(h.window().pending, 1);
}

async fn payment_approval_facts_on_route(toolset: bool) {
    use stellar_agent_core::approval::{ApprovalKind, attest::classic_entry_summary};
    let mut h = Harness::new("payment-facts", "require_approval", Outcome::Success).await;
    h.install_payment_toolset();
    for (field, value, details, legacy) in [
        (
            "memo_text",
            Value::Null,
            json!({"kind":"none"}),
            Value::Null,
        ),
        ("memo_text", json!(""), json!({"kind":"none"}), Value::Null),
        (
            "memo_text",
            json!("é"),
            json!({"kind":"text","value":"é"}),
            json!("é"),
        ),
        (
            "memo_id",
            json!(0),
            json!({"kind":"id","value":"0"}),
            json!(0),
        ),
        (
            "memo_id",
            json!(u64::MAX),
            json!({"kind":"id","value":"18446744073709551615"}),
            json!(u64::MAX),
        ),
        (
            "memo_hash_hex",
            json!("ab".repeat(32)),
            json!({"kind":"hash","value":vec![171;32]}),
            json!("ab".repeat(32)),
        ),
        (
            "memo_return_hex",
            json!("ab".repeat(32)),
            json!({"kind":"return","value":vec![171;32]}),
            json!("ab".repeat(32)),
        ),
    ] {
        let mut args = json!({"chain_id":"stellar:testnet", "source":h.source,
            "destination":DEST,"asset":"native","amount_in_stroops":"60000000","fee":"177"});
        args[field] = value;
        let response = result_json(&h.prepare_pay_route(args, toolset).await.unwrap());
        assert_eq!(response["ok"], true, "{response}");
        let data = &response["data"];
        let approval = &data["approval"];
        let summary = &approval["summary"];
        assert_eq!(summary["memo_details"], details);
        assert_eq!(summary["memo"], legacy);
        assert_eq!(summary["to"], DEST);
        assert_eq!(summary["amount_stroops"], "60000000");
        assert_eq!(summary["asset"], "XLM");
        assert_eq!(summary["simulated_fee_stroops"], "177");
        assert_eq!(summary["simulated_seq_num"], 43);
        let store =
            PendingApprovalStore::open(h.approval_dir.path().join(format!("{}.toml", h.name)))
                .unwrap();
        let entry = store
            .get(approval["approval_nonce"].as_str().unwrap())
            .unwrap();
        let ApprovalKind::PaymentSimulated {
            envelope_xdr_b64,
            summary_memo,
            summary_simulated_seq_num,
            ..
        } = &entry.kind
        else {
            panic!("payment")
        };
        assert_eq!(envelope_xdr_b64, data["envelope_xdr"].as_str().unwrap());
        assert!(summary_memo.is_none());
        assert_eq!(*summary_simulated_seq_num, 43);
        let facts = classic_entry_summary(&entry.kind).unwrap().unwrap();
        assert_eq!(summary["source"], facts.source);
        assert_eq!(serde_json::to_value(facts.memo).unwrap(), details);
    }
    assert_eq!(h.signer_reads.load(Ordering::SeqCst), 0);
    assert!(h.sends.lock().unwrap().is_empty());
    assert_eq!(h.window().pending, 0);
}

/// Persistence delay keeps the captured end to the millisecond and expired calls mint no token.
#[tokio::test]
#[serial]
async fn payment_approval_delay_keeps_the_captured_end() {
    for toolset in [true, false] {
        payment_approval_delay_on_route(toolset).await;
    }
}

async fn payment_approval_delay_on_route(toolset: bool) {
    use stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test;
    let mut h = Harness::with_approval_fields(
        "payment-delay",
        "require_approval",
        Outcome::Success,
        "ttl_secs = 2\nreason = \"review\"",
    )
    .await;
    h.install_payment_toolset();
    let evaluated = now_unix_ms().unwrap();
    let policy_clock = set_query_time_for_test(evaluated);
    let end = evaluated + 2_000;
    for remaining in [1, 999, 1_000, 1_001] {
        h.server
            .set_clock_for_test(Arc::new(MockClock::new(move || Ok(end - remaining))));
        let response = h.simulate_pay_route(AMOUNT, toolset).await;
        assert_eq!(response["ok"], true, "{response}");
        let approval = &response["data"]["approval"];
        let store =
            PendingApprovalStore::open(h.approval_dir.path().join(format!("{}.toml", h.name)))
                .unwrap();
        let entry = store
            .get(approval["approval_nonce"].as_str().unwrap())
            .unwrap();
        assert_eq!(entry.created_at_unix_ms, evaluated);
        assert_eq!(entry.expires_at_unix_ms, end);
        stellar_agent_core::approval::fixtures::assert_approval_expiry(approval, end);
        assert_eq!(entry.reason.as_deref(), Some("review"));
    }
    let path = h.approval_dir.path().join(format!("{}.toml", h.name));
    let before = std::fs::read(&path).unwrap();
    let nonce_reads = h.nonce_reads.load(Ordering::SeqCst);
    h.server
        .set_clock_for_test(Arc::new(MockClock::new(move || Ok(end))));
    let refused = h.prepare_pay_route(json!({"chain_id":"stellar:testnet", "source":h.source,"destination":DEST,"asset":"native","amount_in_stroops":"60000000"}), toolset).await;
    assert_eq!(
        result_json(&refused.unwrap())["error"]["code"],
        "policy.approval_required"
    );
    // Off mainnet the binding's retention ends with the interval, so the
    // elapsed retry finds no binding and writes nothing.
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(h.nonce_reads.load(Ordering::SeqCst), nonce_reads);
    policy_clock.set(u64::MAX - 1);
    let overflow = h.prepare_pay_route(json!({"chain_id":"stellar:testnet", "source":h.source,"destination":DEST,"asset":"native","amount_in_stroops":"60000000"}), toolset).await;
    assert!(overflow.is_ok(), "overflow returns a typed policy refusal");
    let overflow = result_json(&overflow.unwrap());
    assert_eq!(overflow["error"]["code"], "policy.unexpected_decision");
    assert_eq!(h.nonce_reads.load(Ordering::SeqCst), nonce_reads);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(h.signer_reads.load(Ordering::SeqCst), 0);
    assert!(h.sends.lock().unwrap().is_empty());
}

/// A lost preparation reply and concurrent fresh processes retain one approval.
#[tokio::test]
#[serial]
async fn payment_recovery_public_process_retry() {
    use stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test;
    if let Ok(root) = std::env::var("PAYMENT_QUEUE_ROOT") {
        let mut h = Harness::new("queue-retry", "require_approval", Outcome::Success).await;
        let root = std::path::PathBuf::from(root);
        h.profile.rpc_url = std::env::var("PAYMENT_QUEUE_RPC").unwrap();
        h.server =
            WalletServer::new_with_policy_dir_for_test(h.profile.clone(), h.policy_dir.path())
                .unwrap();
        h.server.set_approval_dir_for_test(root.clone());
        let start: u64 = std::env::var("PAYMENT_QUEUE_TIME")
            .unwrap()
            .parse()
            .unwrap();
        let _clock = set_query_time_for_test(start);
        h.server
            .set_clock_for_test(Arc::new(MockClock::new(move || Ok(start))));
        let result = h.simulate_pay(AMOUNT).await;
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(h.signer_reads.load(Ordering::SeqCst), 0);
        let mode = std::env::var("PAYMENT_QUEUE_MODE").unwrap();
        if mode == "lost" {
            std::process::exit(81);
        }
        std::fs::write(
            root.join(format!("{mode}.json")),
            serde_json::to_vec(&result).unwrap(),
        )
        .unwrap();
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let rpc = MockServer::start().await;
    let source = stellar_strkey::ed25519::PublicKey(
        SigningKey::from_bytes(&[0x61; 32])
            .verifying_key()
            .to_bytes(),
    )
    .to_string();
    Mock::given(method("POST"))
        .respond_with(crate::common::TimeoutRpc::new(vec![
            (
                account_ledger_key_xdr(&source),
                account_entry_xdr_with_seq(&source, 500_000_000_000, 0, 42),
            ),
            (
                account_ledger_key_xdr(DEST),
                account_entry_xdr_with_seq(DEST, 500_000_000_000, 0, 42),
            ),
        ]))
        .mount(&rpc)
        .await;
    let start = now_unix_ms().unwrap();
    let command = |mode: &str| {
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.arg("--exact")
            .arg("approval_cap_integration::payment_recovery_public_process_retry")
            // The parent owns scratch files when the child exits without unwinding.
            .env("TMPDIR", root.path())
            .env("TMP", root.path())
            .env("TEMP", root.path())
            .env("PAYMENT_QUEUE_ROOT", root.path())
            .env("PAYMENT_QUEUE_RPC", rpc.uri())
            .env("PAYMENT_QUEUE_TIME", start.to_string())
            .env("PAYMENT_QUEUE_MODE", mode);
        cmd
    };
    let mut lost = command("lost");
    let lost = tokio::task::spawn_blocking(move || lost.output().unwrap())
        .await
        .unwrap();
    assert_eq!(
        lost.status.code(),
        Some(81),
        "preparation persisted before response loss: {}",
        String::from_utf8_lossy(&lost.stderr)
    );
    let path = root.path().join("queue-retry.toml");
    let store = PendingApprovalStore::open(path.clone()).unwrap();
    let original = store.snapshot(start);
    assert_eq!(original.len(), 1);
    let original = store.get(&original[0].approval_nonce).unwrap().clone();
    drop(store);
    let mut first = command("first");
    let mut second = command("second");
    let (a, b) = tokio::join!(
        tokio::task::spawn_blocking(move || first.output().unwrap()),
        tokio::task::spawn_blocking(move || second.output().unwrap()),
    );
    for result in [a.unwrap(), b.unwrap()] {
        assert!(
            result.status.success(),
            "fresh preparation: {} {}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let store = PendingApprovalStore::open(path.clone()).unwrap();
    assert_eq!(store.len(), 1, "one payload after process contention");
    assert_eq!(
        serde_json::to_value(store.get(&original.approval_nonce).unwrap()).unwrap(),
        serde_json::to_value(&original).unwrap()
    );
    for mode in ["first", "second"] {
        let result: Value = serde_json::from_slice(
            &std::fs::read(root.path().join(format!("{mode}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(
            result["data"]["approval"]["approval_nonce"],
            original.approval_nonce
        );
        assert_eq!(
            result["data"]["approval"]["expires_at_unix_ms"],
            original.expires_at_unix_ms
        );
        if let stellar_agent_core::approval::ApprovalKind::PaymentSimulated {
            envelope_xdr_b64,
            ..
        } = &original.kind
        {
            assert_eq!(result["data"]["envelope_xdr"], *envelope_xdr_b64);
        } else {
            panic!("payment approval");
        }
    }
    let file: toml_edit::DocumentMut = std::fs::read_to_string(path).unwrap().parse().unwrap();
    assert_eq!(
        file["payment_recovery"].as_array_of_tables().unwrap().len(),
        1
    );
    let requests = rpc.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(
                |r| serde_json::from_slice::<Value>(&r.body).unwrap()["method"]
                    == "sendTransaction"
            )
            .count(),
        0
    );
}

#[tokio::test]
#[serial]
async fn payment_recovery_public_terminal_statuses_survive_restart() {
    for toolset in [true, false] {
        payment_recovery_terminal_statuses_on_route(toolset).await;
    }
}

async fn payment_recovery_terminal_statuses_on_route(toolset: bool) {
    use stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test;
    // A one-day approval starting at 2026-04-29T12:34:55.123Z ends between seconds.
    const START_MS: u64 = 1_777_466_095_123;
    // The first whole second after the fractional cutoff.
    const RETRY_MS: u64 = 1_777_552_496_000;
    let start = Arc::new(MockClock::new(|| Ok(START_MS)));
    for (mode, code) in [
        ("expired", "policy.approval_required"),
        ("rejected", "policy.approval_rejected"),
        ("consumed", "policy.approval_consumed"),
        ("collected", "policy.approval_required"),
        ("inconsistent", "approval.entry_inconsistent"),
    ] {
        let mut h = Harness::new("queue-terminal", "require_approval", Outcome::Success).await;
        h.install_payment_toolset();
        let clock = set_query_time_for_test(START_MS);
        h.server.set_clock_for_test(start.clone());
        let sim = h.simulate_pay_route(AMOUNT, toolset).await;
        assert_eq!(sim["ok"], true, "{sim}");
        let approval = {
            // The store checks expiry on its own wall clock.
            let _wall = stellar_agent_core::timefmt::test_clock::install(start.clone());
            h.attest(&sim["data"])
        };
        let args = h.pay_args(&sim["data"], AMOUNT, Some(approval));
        let nonce = args.approval_nonce.as_ref().unwrap();
        let path = h.approval_dir.path().join(format!("{}.toml", h.name));
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let original = store.get(nonce).unwrap().clone();
        let end = original.expires_at_unix_ms;
        drop(clock);
        match mode {
            "rejected" => {
                store
                    .reject(nonce, original.created_at_unix_ms, 600_000)
                    .unwrap();
            }
            "consumed" => {
                store
                    .consume(
                        nonce,
                        &"ab".repeat(32),
                        stellar_agent_core::approval::ConsumedOutcome::Unknown,
                    )
                    .unwrap();
                store
                    .gc_expired_and_consumed(original.created_at_unix_ms)
                    .unwrap();
            }
            "collected" => {
                store.remove(nonce).unwrap();
            }
            _ => {}
        }
        drop(store);
        if mode == "inconsistent" {
            // A created instant that no longer matches the payload breaks
            // only this binding's link; the file still opens.
            let mut document: toml_edit::DocumentMut =
                std::fs::read_to_string(&path).unwrap().parse().unwrap();
            let binding = document["payment_recovery"]
                .as_array_of_tables_mut()
                .unwrap()
                .get_mut(0)
                .unwrap();
            let created = binding["created"].as_integer().unwrap();
            binding["created"] = toml_edit::value(created + 1);
            std::fs::write(&path, document.to_string()).unwrap();
        }
        if mode == "expired" {
            let _clock = set_query_time_for_test(end);
            h.server
                .set_clock_for_test(Arc::new(MockClock::new(move || Ok(end))));
            // Off mainnet the retention ends with the interval: the same
            // request receives fresh consent, and the old nonce stays dead.
            let expired = h.simulate_pay_route(AMOUNT, toolset).await;
            assert_eq!(expired["ok"], true, "{expired}");
            assert_ne!(
                expired["data"]["approval"]["approval_nonce"].as_str(),
                Some(nonce.as_str())
            );
        }
        h.server =
            WalletServer::new_with_policy_dir_for_test(h.profile.clone(), h.policy_dir.path())
                .unwrap();
        h.server
            .set_approval_dir_for_test(h.approval_dir.path().to_owned());
        h.bind_payment_toolset();
        let earlier = original.created_at_unix_ms + 1;
        h.server
            .set_clock_for_test(Arc::new(MockClock::new(move || Ok(earlier))));
        let _clock = set_query_time_for_test(earlier);
        let before = std::fs::read(&path).unwrap();
        let nonce_reads = h.nonce_reads.load(Ordering::SeqCst);
        let retried = h.simulate_pay_route(AMOUNT, !toolset).await;
        assert_eq!(retried["error"]["code"], code, "{mode}: {retried}");
        assert_eq!(h.nonce_reads.load(Ordering::SeqCst), nonce_reads);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let original_nonce = nonce.clone();
        let committed = h.commit_pay_route(args, !toolset).await;
        assert_eq!(
            committed["error"]["code"], code,
            "{mode}: public commit after rollback"
        );
        if mode == "rejected" {
            assert_eq!(
                retried["error"]["message"],
                "The owner rejected this payment. The same payment stays refused until 2026-04-30T12:34:56Z. Do not ask again unless the owner wants it."
            );
            assert_eq!(
                committed["error"]["message"],
                "The owner rejected this request. Do not ask again unless the owner wants it."
            );
            let other = h.simulate_pay_route(AMOUNT + 1, toolset).await;
            let changed = h.pay_args(&other["data"], AMOUNT + 1, Some(original_nonce.clone()));
            let wrong = h.commit_pay_route(changed, !toolset).await;
            assert_eq!(
                wrong["error"]["message"], committed["error"]["message"],
                "{wrong}"
            );
            _clock.set(RETRY_MS);
            h.server
                .set_clock_for_test(Arc::new(MockClock::new(|| Ok(RETRY_MS))));
            let fresh = h.simulate_pay_route(AMOUNT, toolset).await;
            assert_ne!(
                fresh["data"]["approval"]["approval_nonce"]
                    .as_str()
                    .unwrap(),
                original_nonce
            );
        }
        assert_eq!(h.sends.lock().unwrap().len(), 0);
        assert_eq!(h.signer_reads.load(Ordering::SeqCst), 0);
        assert_eq!(h.window().pending, 0);
    }
}

/// A store the receipt-length bound refuses at open keeps the uniform
/// `policy.approval_required` at commit; only an inconsistent recovery link
/// answers `approval.entry_inconsistent`.
#[tokio::test]
#[serial]
async fn receipt_length_refusal_at_commit_stays_approval_required() {
    let h = Harness::new("queue-receipt-length", "require_approval", Outcome::Success).await;
    let sim = h.simulate_pay(AMOUNT).await;
    let approval = h.attest(&sim["data"]);
    let args = h.pay_args(&sim["data"], AMOUNT, Some(approval));
    let path = h.approval_dir.path().join(format!("{}.toml", h.name));
    let mut document: toml_edit::DocumentMut =
        std::fs::read_to_string(&path).unwrap().parse().unwrap();
    let mut receipt = toml_edit::Table::new();
    receipt["request_id"] = toml_edit::value("r".repeat(17 * 1024));
    document["pending"]
        .as_array_of_tables_mut()
        .unwrap()
        .get_mut(0)
        .unwrap()
        .insert("mainnet_presence", toml_edit::Item::Table(receipt));
    std::fs::write(&path, document.to_string()).unwrap();
    assert!(matches!(
        PendingApprovalStore::open(path.clone()),
        Err(stellar_agent_core::approval::ApprovalError::InvalidEntry { .. })
    ));
    let committed = h.commit_pay(args).await;
    assert_eq!(
        committed["error"]["code"], "policy.approval_required",
        "receipt-length refusal keeps the uniform code"
    );
    assert_eq!(h.sends.lock().unwrap().len(), 0);
    assert_eq!(h.signer_reads.load(Ordering::SeqCst), 0);
}

/// An allowed submission records and spends no approval the gate did not verify.
#[tokio::test]
#[serial]
async fn allowed_submission_ignores_an_unverified_approval_nonce() {
    let h = Harness::new(
        "audit-decision-allow-stray-nonce",
        "allow",
        Outcome::Success,
    )
    .await;
    let simulation = h.simulate_pay(AMOUNT).await;
    let stray = Some("A".repeat(22));
    let result = h
        .commit_pay(h.pay_args(&simulation["data"], AMOUNT, stray))
        .await;
    assert_eq!(result["ok"], true, "{result}");
    let rows = crate::common::audit_rows(&h.profile);
    for kind in ["value_action_pending", "value_action_submitted"] {
        if kind == "value_action_submitted" {
            assert!(crate::common::rows_of_kind(&rows, kind).is_empty());
            continue;
        }
        let matching = crate::common::rows_of_kind(&rows, kind);
        assert_eq!(matching.len(), 1, "{kind}: {rows:?}");
        assert_eq!(matching[0]["policy_decision"], "allow", "{}", matching[0]);
        assert!(
            matching[0].get("approval_nonce").is_none(),
            "{}",
            matching[0]
        );
    }
}

/// A requiring rule's lifetime bounds both a recovered approval and a
/// legacy unbound approval with the default lifetime.
#[tokio::test]
#[serial]
async fn rule_ttl_bounds_toolset_queued_approval_at_commit() {
    const RULE_TTL_SECS: u64 = 600;
    const AMOUNT: i128 = 20_000_000;
    for (n, (age_ms, admitted, legacy_first)) in [
        (599_999, true, true),
        (600_000, false, true),
        (599_999, true, false),
        (600_000, false, false),
        (900_000, false, false),
        (60_000_000, false, false),
    ]
    .into_iter()
    .enumerate()
    {
        let mut h = Harness::with_approval_fields(
            &format!("cap-toolset-rule-ttl-{n}"),
            "require_approval",
            Outcome::Success,
            &format!("ttl_secs = {RULE_TTL_SECS}"),
        )
        .await;
        let tools = tempfile::tempdir().unwrap();
        stellar_agent_toolsets_install::write_toolset_for_test(
            tools.path(),
            "payment-toolset",
            &["sign-payment"],
            &[],
            "2026-06-02T00:00:00Z",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &crate::common::toolset_pin_key(),
        )
        .unwrap();
        let grant_path = tools.path().join("grants.toml");
        let now = now_unix_ms().unwrap();
        let grant = build_attested_grant(
            stellar_agent_core::approval::fixtures::approval_nonce(),
            "payment-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
            "sign-payment".to_owned(),
            DEST.to_owned(),
            "XLM".to_owned(),
            1,
            100_000_000,
            process_uid_for_attestation().unwrap(),
            now,
            TOOLSET_GRANT_DEFAULT_TTL_MS,
            &ATTESTATION_KEY,
            &stellar_agent_core::approval::AttestationBinding::new(&h.name, "stellar:testnet"),
        )
        .unwrap();
        ToolsetGrantStore::open(grant_path.clone(), now)
            .unwrap()
            .insert(grant)
            .unwrap();
        h.server.set_toolsets_root_for_test(tools.path().to_owned());
        h.server
            .set_toolset_pin_key_for_test(crate::common::toolset_pin_key());
        h.server.set_grant_store_path_for_test(grant_path);
        let created = now_unix_ms().unwrap();
        let now0 = created + age_ms;
        let _policy_clock =
            stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(created);
        h.server
            .set_clock_for_test(Arc::new(MockClock::new(move || Ok(created))));
        let sim = h.simulate_pay(AMOUNT).await;
        let rule_nonce = sim["data"]["approval"]["approval_nonce"]
            .as_str()
            .unwrap()
            .to_owned();
        let args = h.pay_args(&sim["data"], AMOUNT, None);
        let legacy_nonce = if legacy_first {
            let path = h.approval_dir.path().join(format!("{}.toml", h.name));
            // Serialize the old unbound shape; never edit a recovery binding's interval.
            std::fs::write(&path, "").unwrap();
            let entry = stellar_agent_core::approval::PendingApproval::new_payment_pending_until(
                args.envelope_xdr.clone().unwrap(),
                process_uid_for_attestation().unwrap(),
                created,
                created + stellar_agent_core::approval::DEFAULT_TTL_MS,
                created,
                None,
            )
            .unwrap();
            let nonce = entry.approval_nonce.clone();
            PendingApprovalStore::open(path)
                .unwrap()
                .insert(entry, created)
                .unwrap();
            Some(nonce)
        } else {
            None
        };
        let invoke = |params| StellarToolsetInvokeArgs {
            toolset: "payment-toolset".to_owned(),
            action: "stellar_pay_commit".to_owned(),
            chain_id: Some("stellar:testnet".to_owned()),
            args: params,
        };
        let mut prompt_args = pay_json(&args);
        if let Some(nonce) = &legacy_nonce {
            prompt_args["approval_nonce"] = nonce.clone().into();
        }
        let prompt = result_json(
            &h.server
                .call_stellar_toolset_invoke(invoke(prompt_args))
                .await
                .unwrap(),
        );
        assert_eq!(
            prompt["error"]["code"], "policy.approval_required",
            "{prompt}"
        );
        let nonce = {
            let path = h.approval_dir.path().join(format!("{}.toml", h.name));
            let store = PendingApprovalStore::open(path).unwrap();
            let queued = store.snapshot(created);
            assert_eq!(queued.len(), 1, "one original consent remains");
            let entry = store.get(&queued[0].approval_nonce).unwrap();
            assert_eq!(entry.created_at_unix_ms, created, "creation is immutable");
            let lifetime = if legacy_first {
                stellar_agent_core::approval::DEFAULT_TTL_MS
            } else {
                RULE_TTL_SECS * 1000
            };
            assert_eq!(entry.expires_at_unix_ms, created + lifetime);
            if let Some(legacy) = &legacy_nonce {
                assert_eq!(&entry.approval_nonce, legacy);
            } else {
                assert_eq!(
                    entry.approval_nonce, rule_nonce,
                    "routes reuse the bound consent"
                );
            }
            entry.approval_nonce.clone()
        };
        h.attest_nonce(&nonce, args.envelope_xdr.as_deref().unwrap());
        h.server
            .set_clock_for_test(Arc::new(MockClock::new(move || Ok(now0))));
        for repeated in [false, true] {
            let result = result_json(
                &drive_call(
                    h.server
                        .call_stellar_toolset_invoke(invoke(pay_json(&h.pay_args(
                            &sim["data"],
                            AMOUNT,
                            Some(nonce.clone()),
                        )))),
                    |_| async {},
                )
                .await
                .unwrap(),
            );
            let rows = crate::common::audit_rows(&h.profile);
            if admitted {
                if repeated {
                    assert_eq!(
                        result["error"]["code"], "policy.approval_consumed",
                        "{result}"
                    );
                } else {
                    assert_eq!(
                        result["ok"], true,
                        "age {age_ms}, legacy first {legacy_first}: {result}"
                    );
                }
                assert_eq!(h.sends.lock().unwrap().len(), 1);
                h.assert_legs("value_action_pending", "payment", Some(AMOUNT));
                let pending = crate::common::rows_of_kind(&rows, "value_action_pending");
                assert_eq!(pending.len(), 1);
                assert_eq!(pending[0]["policy_decision"], "require_approval");
                assert_eq!(pending[0]["approval_nonce"], nonce);
                assert_eq!(
                    crate::common::rows_of_kind(&rows, "value_action_submitted").len(),
                    0
                );
            } else {
                assert_eq!(
                    result["error"]["code"], "policy.approval_required",
                    "age {age_ms}, legacy first {legacy_first}: {result}"
                );
                assert!(
                    result["error"].get("details").is_none(),
                    "a presented nonce gets the uniform refusal: {result}"
                );
                assert!(h.sends.lock().unwrap().is_empty());
                assert!(
                    crate::common::rows_of_kind(&rows, "value_action_pending").is_empty(),
                    "{rows:?}"
                );
            }
            let store =
                PendingApprovalStore::open(h.approval_dir.path().join(format!("{}.toml", h.name)))
                    .unwrap();
            assert_eq!(
                matches!(
                    store.get(&nonce).expect("the approval remains stored").kind,
                    stellar_agent_core::approval::ApprovalKind::Consumed { .. }
                ),
                admitted,
                "age {age_ms}, repeated {repeated}: only an admitted approval is consumed"
            );
        }
    }
}

#[tokio::test]
#[serial]
async fn profile_chain_approval_preserves_nonce_and_consumes_attestation() {
    let h = Harness::with_policy_chain(
        "chain-approval",
        "require_approval",
        Outcome::Success,
        "",
        "stellar:testnet",
    )
    .await;
    let amount = 20_000_000;
    let sim = h.simulate_pay(amount).await;
    assert_eq!(sim["ok"], true, "{sim}");
    let data = &sim["data"];
    let approval_nonce = data["approval"]["approval_nonce"]
        .as_str()
        .expect("pending approval");
    let store_path = h.approval_dir.path().join(format!("{}.toml", h.name));
    let pending = PendingApprovalStore::open(store_path.clone()).expect("pending store");
    assert_eq!(pending.snapshot(now_unix_ms().expect("clock")).len(), 1);
    drop(pending);

    let args = h.pay_args(data, amount, None);
    let commit_nonce = args.nonce.clone();
    let reads_before_commit = h.signer_reads.load(Ordering::SeqCst);
    let refusal = h.commit_pay(args).await;
    assert_eq!(
        refusal["error"]["code"], "policy.approval_required",
        "{refusal}"
    );
    assert!(h.sends.lock().expect("sends").is_empty());
    assert_eq!(h.window().entries, 0);
    assert_eq!(h.signer_reads.load(Ordering::SeqCst), reads_before_commit);
    assert!(
        crate::common::rows_of_kind(
            &crate::common::audit_rows(&h.profile),
            "value_action_submitted"
        )
        .is_empty()
    );

    let approval = h.attest(data);
    let retry = h.pay_args(data, amount, Some(approval.clone()));
    assert_eq!(retry.nonce, commit_nonce);
    let result = h.commit_pay(retry).await;
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(h.window().amount, amount);
    assert!(h.signer_reads.load(Ordering::SeqCst) > reads_before_commit);
    h.assert_legs("value_action_pending", "payment", Some(amount));
    let rows = crate::common::audit_rows(&h.profile);
    assert!(crate::common::rows_of_kind(&rows, "value_action_submitted").is_empty());
    let submitted = crate::common::rows_of_kind(&rows, "value_action_pending");
    assert_eq!(submitted.len(), 1);
    assert_eq!(submitted[0]["chain_id"], h.profile.chain_id.caip2_str());
    assert_eq!(submitted[0]["policy_decision"], "require_approval");
    assert_eq!(submitted[0]["approval_nonce"], approval_nonce);
    assert_eq!(submitted[0]["legs"][0]["asset"], "native");
    assert_eq!(
        submitted[0]["legs"][0]["destination_redacted"],
        stellar_agent_core::observability::redact_strkey_first5_last5(DEST)
    );
    let consumed = PendingApprovalStore::open(store_path).expect("consumed approval store");
    assert!(matches!(
        consumed
            .get(approval_nonce)
            .expect("approval tombstone")
            .kind,
        stellar_agent_core::approval::ApprovalKind::Consumed { .. }
    ));

    drop(consumed);
    let second = h.simulate_pay(amount).await;
    assert_eq!(second["ok"], true, "cap headroom: {second}");
    let second_args = h.pay_args(&second["data"], amount, Some(approval));
    assert_ne!(second_args.nonce, commit_nonce);
    let refused = h.commit_pay(second_args).await;
    assert_eq!(
        refused["error"]["code"], "policy.approval_consumed",
        "{refused}"
    );
    assert_eq!(h.sends.lock().expect("sends").len(), 1);
}

#[tokio::test]
#[serial]
async fn profile_chain_payment_accounting_persists_cap() {
    let h = Harness::with_policy_chain(
        "chain-payment",
        "allow",
        Outcome::Success,
        "",
        "stellar:testnet",
    )
    .await;
    let sim = h.simulate_pay(AMOUNT).await;
    assert_eq!(sim["ok"], true, "{sim}");
    let result = h.commit_pay(h.pay_args(&sim["data"], AMOUNT, None)).await;
    assert_eq!(result["ok"], true, "{result}");
    h.assert_send_reserved();
    assert_eq!(
        h.window(),
        WindowSnapshot {
            amount: AMOUNT,
            entries: 1,
            pending: 1
        }
    );
    let second = h.simulate_pay(AMOUNT).await;
    assert_eq!(
        second["error"]["code"], "policy.deny.per_period_cap_exceeded",
        "{second}"
    );
    assert_eq!(h.sends.lock().expect("sends").len(), 1);
}

#[tokio::test]
#[serial]
async fn trustline_simulate_persists_each_limit() {
    use stellar_agent_core::approval::ApprovalKind;
    for (limit, expected_limit) in [
        (None, None),
        (Some(0), Some(0)),
        (Some(1_000_000_000_i64), Some(1_000_000_000)),
        (Some(i64::MAX), None),
    ] {
        let h = Harness::new(
            "trustline-limit-record",
            "require_approval",
            Outcome::Success,
        )
        .await;
        let mut args = json!({"chain_id":"stellar:testnet", "from":h.source, "asset":"USDC"});
        if let Some(limit) = limit {
            args["limit_stroops"] = json!(limit.to_string());
        }
        let sim = result_json(
            &h.server
                .call_stellar_trustline(serde_json::from_value(args).unwrap())
                .await
                .unwrap(),
        );
        assert_eq!(sim["ok"], true, "{sim}");
        let nonce = sim["data"]["approval"]["approval_nonce"].as_str().unwrap();
        let store =
            PendingApprovalStore::open(h.approval_dir.path().join(format!("{}.toml", h.name)))
                .unwrap();
        let ApprovalKind::TrustlineSimulated {
            summary_holder,
            summary_asset_code,
            summary_asset_issuer,
            summary_limit_stroops,
            envelope_sha256_hex,
            ..
        } = &store.get(nonce).unwrap().kind
        else {
            panic!("trustline record")
        };
        assert_eq!(summary_holder, &h.source);
        assert_eq!(summary_asset_code, "USDC");
        assert_eq!(summary_asset_issuer, USDC_ISSUER);
        assert_eq!(*summary_limit_stroops, expected_limit);
        assert_eq!(
            envelope_sha256_hex,
            &hex::encode(envelope_sha256(
                sim["data"]["envelope_xdr"].as_str().unwrap().as_bytes()
            ))
        );
    }
}

#[tokio::test]
#[serial]
async fn trustline_commit_refuses_payment_approval_for_same_envelope() {
    use stellar_agent_core::approval::{DEFAULT_TTL_MS, PendingApproval};
    let h = Harness::new(
        "trustline-payment-refusal",
        "require_approval",
        Outcome::Success,
    )
    .await;
    let mut args = json!({"chain_id":"stellar:testnet", "from":h.source, "asset":"USDC", "limit_stroops":"1000000000"});
    let sim = result_json(
        &h.server
            .call_stellar_trustline(serde_json::from_value(args.clone()).unwrap())
            .await
            .unwrap(),
    );
    assert_eq!(sim["ok"], true, "{sim}");
    let envelope = sim["data"]["envelope_xdr"].as_str().unwrap();
    let entry = PendingApproval::new_payment_pending(
        envelope.to_owned(),
        envelope.as_bytes(),
        h.source.clone(),
        1_000_000_000,
        format!("USDC:{USDC_ISSUER}"),
        None,
        100,
        1,
        process_uid_for_attestation().unwrap(),
        DEFAULT_TTL_MS,
    )
    .unwrap();
    let nonce = entry.approval_nonce.clone();
    {
        let mut store =
            PendingApprovalStore::open(h.approval_dir.path().join(format!("{}.toml", h.name)))
                .unwrap();
        store.insert(entry, now_unix_ms().unwrap()).unwrap();
    }
    h.attest_nonce(&nonce, envelope);
    for field in ["nonce", "expires_at_unix_ms", "envelope_xdr"] {
        args[field] = sim["data"][field].clone();
    }
    args["approval_nonce"] = json!(nonce);
    let result = result_json(
        &h.server
            .call_stellar_trustline_commit(serde_json::from_value(args).unwrap())
            .await
            .unwrap(),
    );
    assert_eq!(
        result["error"]["code"], "policy.approval_required",
        "{result}"
    );
    assert!(h.sends.lock().unwrap().is_empty());
}

#[derive(Clone, Copy, Debug)]
enum ClassicPair {
    Pay,
    CreateAccount,
    Trustline,
    Claim,
}

impl ClassicPair {
    fn tool(self) -> &'static str {
        match self {
            Self::Pay => "stellar_pay",
            Self::CreateAccount => "stellar_create_account",
            Self::Trustline => "stellar_trustline",
            Self::Claim => "stellar_claim",
        }
    }

    fn args(self, h: &Harness) -> Value {
        match self {
            Self::Pay => json!({"chain_id":"stellar:testnet", "source":h.source,
                "destination":DEST, "asset":"native", "amount_in_stroops":AMOUNT.to_string()}),
            Self::CreateAccount => json!({"chain_id":"stellar:testnet", "source":h.source,
                "destination":stellar_strkey::ed25519::PublicKey([0x62; 32]).to_string().to_string(),
                "starting_balance":"6 XLM"}),
            Self::Trustline => json!({"chain_id":"stellar:testnet", "from":h.source,
                "asset":"USDC", "limit_stroops":"1000000000"}),
            Self::Claim => json!({"chain_id":"stellar:testnet", "source_account":h.source,
                "balance_id":"ab".repeat(32)}),
        }
    }

    async fn simulate(self, h: &Harness) -> Value {
        let args = self.args(h);
        let result = match self {
            Self::Pay => {
                h.server
                    .call_stellar_pay(serde_json::from_value(args).unwrap())
                    .await
            }
            Self::CreateAccount => {
                h.server
                    .call_stellar_create_account(serde_json::from_value(args).unwrap())
                    .await
            }
            Self::Trustline => {
                h.server
                    .call_stellar_trustline(serde_json::from_value(args).unwrap())
                    .await
            }
            Self::Claim => {
                h.server
                    .call_stellar_claim(serde_json::from_value(args).unwrap())
                    .await
            }
        }
        .unwrap();
        result_json(&result)
    }

    async fn commit(self, h: &Harness, data: &Value, approval: Option<String>) -> Value {
        let mut args = self.args(h);
        for field in ["nonce", "expires_at_unix_ms", "envelope_xdr"] {
            args[field] = data[field].clone();
        }
        if let Some(nonce) = approval {
            args["approval_nonce"] = json!(nonce);
        }
        let result = match self {
            Self::Pay => {
                h.server
                    .call_stellar_pay_commit(serde_json::from_value(args).unwrap())
                    .await
            }
            Self::CreateAccount => {
                h.server
                    .call_stellar_create_account_commit(serde_json::from_value(args).unwrap())
                    .await
            }
            Self::Trustline => {
                h.server
                    .call_stellar_trustline_commit(serde_json::from_value(args).unwrap())
                    .await
            }
            Self::Claim => {
                h.server
                    .call_stellar_claim_commit(serde_json::from_value(args).unwrap())
                    .await
            }
        }
        .unwrap();
        result_json(&result)
    }

    fn assert_pending(self, h: &Harness, data: &Value, ttl: u64, reason: &str) {
        use stellar_agent_core::approval::ApprovalKind;
        let store =
            PendingApprovalStore::open(h.approval_dir.path().join(format!("{}.toml", h.name)))
                .unwrap();
        let approval = &data["approval"];
        let nonce = approval["approval_nonce"]
            .as_str()
            .expect("paired commit requests approval");
        let entry = store.get(nonce).expect("pending approval is durable");
        let digest = match (self, &entry.kind) {
            (
                Self::Pay | Self::CreateAccount,
                ApprovalKind::PaymentSimulated {
                    envelope_sha256_hex,
                    ..
                },
            )
            | (
                Self::Trustline,
                ApprovalKind::TrustlineSimulated {
                    envelope_sha256_hex,
                    ..
                },
            )
            | (
                Self::Claim,
                ApprovalKind::ClaimSimulated {
                    envelope_sha256_hex,
                    ..
                },
            ) => envelope_sha256_hex,
            _ => panic!("wrong approval kind for {self:?}: {:?}", entry.kind),
        };
        assert_eq!(
            digest,
            &hex::encode(envelope_sha256(
                data["envelope_xdr"].as_str().unwrap().as_bytes()
            ))
        );
        assert_eq!(entry.expires_at_unix_ms - entry.created_at_unix_ms, ttl);
        assert_eq!(entry.reason.as_deref(), Some(reason));
        assert_eq!(approval["reason"], reason);
        assert_eq!(approval["expires_at_unix_ms"], entry.expires_at_unix_ms);
        assert_eq!(approval["profile"], h.name);
        assert_eq!(approval["chain_id"], "stellar:testnet");
        assert!(approval["summary"].is_object());
    }
}

const CLASSIC_PAIRS: [ClassicPair; 4] = [
    ClassicPair::Pay,
    ClassicPair::CreateAccount,
    ClassicPair::Trustline,
    ClassicPair::Claim,
];
const CAP: &str =
    r#"{ kind = "per_period_cap", asset = "native", window = "1d", max_stroops = 100000000 }"#;

#[tokio::test]
#[serial]
async fn payment_short_code_uses_the_full_issuer_for_approval_and_limits() {
    let full = format!("USDC:{USDC_ISSUER}");
    for (name, allowed) in [
        ("pin-other", format!("USDC:{DEST}")),
        ("pin-usdc", full.clone()),
    ] {
        let criteria = format!(
            r#"{{ kind = "asset_allowlist", assets = ["{allowed}"] }}, {}"#,
            CAP.replace("native", &allowed)
        );
        let rules =
            split_rules(ClassicPair::Pay, "require_approval", "allow", CAP).replace(CAP, &criteria);
        let h = Harness::with_rules(name, Outcome::Success, &rules).await;
        let args = json!({"chain_id":"stellar:testnet", "source":h.source, "destination":DEST,
            "asset":"USDC", "amount_in_stroops":AMOUNT.to_string()});
        let prepared = result_json(&h.prepare_pay_route(args.clone(), false).await.unwrap());
        if allowed != full {
            assert_eq!(
                prepared["error"]["code"], "policy.deny.asset_not_allowlisted",
                "{prepared}"
            );
            continue;
        }
        let data = &prepared["data"];
        assert_eq!(data["approval"]["summary"]["asset"], full, "{prepared}");
        let mut commit = h.pay_args(data, AMOUNT, Some(h.attest(data)));
        commit.asset = "USDC".into();
        let paid = h.commit_pay(commit).await;
        assert_eq!(paid["ok"], true, "{paid}");
        let refused = result_json(&h.prepare_pay_route(args, false).await.unwrap());
        assert_eq!(
            refused["error"]["code"], "policy.deny.per_period_cap_exceeded",
            "{refused}"
        );
    }
}

fn split_rules(pair: ClassicPair, simulate: &str, commit: &str, commit_criteria: &str) -> String {
    let tool = pair.tool();
    let simulate_criteria = if matches!(pair, ClassicPair::Pay) {
        CAP
    } else {
        ""
    };
    let simulate_fields = if simulate == "require_approval" {
        "ttl_secs = 419\nreason = \"Simulate review\""
    } else {
        ""
    };
    let commit_fields = if commit == "require_approval" {
        "ttl_secs = 617\nreason = \"Commit review\""
    } else {
        ""
    };
    format!(
        r#"[[rules]]
match = {{ tool = "{tool}", chain = "stellar:testnet" }}
criteria = [{simulate_criteria}]
decision = "{simulate}"
{simulate_fields}
[[rules]]
match = {{ tool = "*", chain = "*" }}
criteria = [{commit_criteria}]
decision = "{commit}"
{commit_fields}
"#
    )
}

async fn split_approval_round_trip(pair: ClassicPair) {
    let h = Harness::with_rules(
        pair.tool(),
        Outcome::Success,
        &split_rules(pair, "allow", "require_approval", ""),
    )
    .await;
    let sim = pair.simulate(&h).await;
    assert_eq!(sim["ok"], true, "{sim}");
    let ttl = if matches!(pair, ClassicPair::Pay) {
        600_000
    } else {
        617_000
    };
    pair.assert_pending(&h, &sim["data"], ttl, "Commit review");
    assert_eq!(h.window().pending, 0);
    let data = &sim["data"];
    let nonce = data["approval"]["approval_nonce"].as_str().unwrap();
    let expired = "E".repeat(22);
    let envelope = data["envelope_xdr"].as_str().unwrap();
    h.attested_copy(envelope, nonce, &expired, true);
    let mut errors = Vec::new();
    for approval in [None, Some(nonce.to_owned()), Some(expired)] {
        let result = pair.commit(&h, data, approval).await;
        assert_eq!(
            result["error"]["code"], "policy.approval_required",
            "{result}"
        );
        assert_eq!(
            result["error"]["message"],
            format!(
                "This action needs a recorded, valid and unexpired approval; the owner runs `{}`, then repeat the call with approval_nonce",
                stellar_agent_core::approval::approve_hint("<APPROVAL_ID>", &h.name)
            )
        );
        assert!(result["error"].get("details").is_none(), "{result}");
        errors.push(result["error"].clone());
    }
    assert!(errors.windows(2).all(|adjacent| adjacent[0] == adjacent[1]));
    assert!(h.sends.lock().unwrap().is_empty());
    h.attest_nonce(nonce, envelope);
    let result = pair.commit(&h, data, Some(nonce.to_owned())).await;
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(
        *h.sends.lock().unwrap(),
        vec![WindowSnapshot {
            amount: 0,
            entries: 0,
            pending: 0
        }]
    );
    assert_eq!(h.window().pending, 0);
    let (action, amount) = match pair {
        ClassicPair::Pay => ("payment", Some(AMOUNT)),
        ClassicPair::CreateAccount => ("account_creation", Some(AMOUNT)),
        ClassicPair::Trustline => ("trustline", None),
        ClassicPair::Claim => ("claim", None),
    };
    h.assert_legs("value_action_pending", action, amount);
}

#[tokio::test]
#[serial]
async fn split_pay_approval_round_trip() {
    split_approval_round_trip(ClassicPair::Pay).await;
}

#[tokio::test]
#[serial]
async fn split_create_account_approval_round_trip() {
    split_approval_round_trip(ClassicPair::CreateAccount).await;
}

#[tokio::test]
#[serial]
async fn split_trustline_approval_round_trip() {
    split_approval_round_trip(ClassicPair::Trustline).await;
}

#[tokio::test]
#[serial]
async fn split_claim_approval_round_trip() {
    split_approval_round_trip(ClassicPair::Claim).await;
}

#[tokio::test]
#[serial]
async fn split_pay_approval_commit_cap_reserves_and_settles() {
    let h = Harness::with_rules(
        "split-cap",
        Outcome::Success,
        &split_rules(ClassicPair::Pay, "allow", "require_approval", CAP),
    )
    .await;
    let sim = h.simulate_pay(AMOUNT).await;
    ClassicPair::Pay.assert_pending(&h, &sim["data"], 600_000, "Commit review");
    let result = h
        .commit_pay(h.pay_args(&sim["data"], AMOUNT, Some(h.attest(&sim["data"]))))
        .await;
    assert_eq!(result["ok"], true, "{result}");
    h.assert_send_reserved();
    assert_eq!(
        h.window(),
        WindowSnapshot {
            amount: AMOUNT,
            entries: 1,
            pending: 1
        }
    );
}

#[tokio::test]
#[serial]
async fn split_approval_verdict_matrix_preserves_simulate_precedence() {
    for pair in CLASSIC_PAIRS {
        for (simulate, commit) in [
            ("allow", "allow"),
            ("allow", "deny"),
            ("require_approval", "allow"),
            ("require_approval", "require_approval"),
            ("deny", "require_approval"),
        ] {
            let h = Harness::with_rules(
                "split-matrix",
                Outcome::Success,
                &split_rules(pair, simulate, commit, ""),
            )
            .await;
            let result = pair.simulate(&h).await;
            assert_eq!(
                result["ok"],
                simulate != "deny",
                "{pair:?} {simulate}/{commit}: {result}"
            );
            if simulate == "require_approval" {
                pair.assert_pending(&h, &result["data"], 419_000, "Simulate review");
            } else {
                assert!(result["data"].get("approval").is_none(), "{result}");
                let store = PendingApprovalStore::open(
                    h.approval_dir.path().join(format!("{}.toml", h.name)),
                )
                .unwrap();
                assert!(store.snapshot(now_unix_ms().unwrap()).is_empty());
            }
        }
    }
}

#[tokio::test]
#[serial]
async fn split_pay_approval_uses_destination_identity_view() {
    let h = Harness::with_rules(
        "split-identity",
        Outcome::Success,
        &split_rules(
            ClassicPair::Pay,
            "allow",
            "require_approval",
            r#"{ kind = "home_domain_resolved" }"#,
        ),
    )
    .await;
    let sim = h.simulate_pay(AMOUNT).await;
    assert_eq!(sim["ok"], true, "{sim}");
    ClassicPair::Pay.assert_pending(&h, &sim["data"], 600_000, "Commit review");

    // The source has no home domain and this destination has an unresolved one,
    // so only the destination's identity view makes the commit refuse.
    let mut args = ClassicPair::Pay.args(&h);
    args["destination"] = json!(DOMAIN_DEST);
    let sim = result_json(
        &h.server
            .call_stellar_pay(serde_json::from_value(args.clone()).unwrap())
            .await
            .unwrap(),
    );
    assert_eq!(sim["ok"], true, "{sim}");
    assert!(sim["data"].get("approval").is_none(), "{sim}");
    let store =
        PendingApprovalStore::open(h.approval_dir.path().join(format!("{}.toml", h.name))).unwrap();
    assert_eq!(store.snapshot(now_unix_ms().unwrap()).len(), 1);
    drop(store);
    for field in ["nonce", "expires_at_unix_ms", "envelope_xdr"] {
        args[field] = sim["data"][field].clone();
    }
    let result = result_json(
        &h.server
            .call_stellar_pay_commit(serde_json::from_value(args).unwrap())
            .await
            .unwrap(),
    );
    assert_eq!(
        result["error"]["code"], "policy.deny.home_domain_not_resolved",
        "{result}"
    );
    assert!(h.sends.lock().unwrap().is_empty());
}

#[tokio::test]
#[serial]
async fn split_trustline_approval_uses_decoded_issuer() {
    let criteria = format!(
        r#"{{ kind = "counterparty_allowlist", kinds = ["KNOWN_ISSUER"], allowlist = ["{USDC_ISSUER}"], gate_inflows = true }}"#
    );
    let h = Harness::with_rules(
        "split-issuer",
        Outcome::Success,
        &split_rules(
            ClassicPair::Trustline,
            "allow",
            "require_approval",
            &criteria,
        ),
    )
    .await;
    for issuer in [USDC_ISSUER, DEST] {
        let mut args = ClassicPair::Trustline.args(&h);
        args["asset"] = json!(format!("TEST:{issuer}"));
        let sim = result_json(
            &h.server
                .call_stellar_trustline(serde_json::from_value(args).unwrap())
                .await
                .unwrap(),
        );
        assert_eq!(sim["ok"], true, "{sim}");
        if issuer == USDC_ISSUER {
            ClassicPair::Trustline.assert_pending(&h, &sim["data"], 617_000, "Commit review");
        } else {
            assert!(sim["data"].get("approval").is_none(), "{sim}");
        }
    }
    let store =
        PendingApprovalStore::open(h.approval_dir.path().join(format!("{}.toml", h.name))).unwrap();
    assert_eq!(store.snapshot(now_unix_ms().unwrap()).len(), 1);
}

#[tokio::test]
#[serial]
async fn split_approval_reconciles_only_one_bounded_pass() {
    use stellar_agent_core::policy::v1::criteria::state_store::{WindowEntry, WindowLimit};
    use stellar_agent_network::policy_state::{RECONCILE_MIN_AGE_MS, SubmissionHold};
    let h = Harness::with_rules(
        "split-reconcile",
        Outcome::Success,
        &split_rules(ClassicPair::Pay, "allow", "require_approval", ""),
    )
    .await;
    let disk = PersistedWindowStore::for_profile(&h.name);
    let old = now_unix_ms().unwrap() - RECONCILE_MIN_AGE_MS - 1_000;
    let receipts = ReceiptStore::open(&h.name).unwrap();
    let hold = |index: i64, since: u64, max_time: u64, amount, secs, window: &str| {
        let id = format!("{index:064x}");
        let reservation = SubmissionHold {
            destinations: Default::default(),
            chain_scope: stellar_agent_network::policy_state::ChainScope::for_chain(
                h.profile.chain_id,
            ),
            id: id.clone(),
            tx_hash: id.clone(),
            source: h.source.clone(),
            sequence: 30 + index,
            max_time,
            pending_since_ms: since,
            submission_ledger: 1000,
            submission_anchor: None,
            operator_required: false,
        };
        let entry = WindowEntry::new(
            StateKey::new(&h.name, 1, "native", secs),
            since,
            amount,
            WindowLimit::Amount {
                asset: "native".to_owned(),
                window: window.to_owned(),
                max_stroops: 100_000_000,
            },
        );
        disk.record_pending(&h.profile, &[entry], &reservation)
            .unwrap();
        receipts
            .try_begin(&id, &id, &h.source, reservation.sequence, max_time, 1000)
            .unwrap();
    };
    for index in 0..6 {
        hold(index, old, 0, 1, 86_400, "1d");
    }
    let sim = h.simulate_pay(AMOUNT).await;
    assert_eq!(sim["ok"], true, "{sim}");
    ClassicPair::Pay.assert_pending(&h, &sim["data"], 600_000, "Commit review");
    let requests = h.rpc.received_requests().await.unwrap();
    let statuses = requests
        .iter()
        .filter(|request| {
            serde_json::from_slice::<Value>(&request.body).unwrap()["method"] == "getTransaction"
        })
        .count();
    assert_eq!(
        statuses, 5,
        "one simulate dispatch reconciles at most five reservations"
    );
    // A missing transaction does not release possible spending, so every
    // untimed reservation stands.
    assert_eq!(disk.pending_reservations(&h.profile).unwrap().len(), 6);

    // A hold of half the cap was admitted under a window of one minute, which
    // has ended. The window of one day in the policy would still count it.
    let oldest = old - 20_000;
    hold(6, oldest, oldest / 1000 + 60, 50_000_000, 60, "1m");
    let sim = h.simulate_pay(AMOUNT).await;
    assert_eq!(sim["ok"], true, "the pass expires the hold first: {sim}");
    assert_eq!(disk.pending_reservations(&h.profile).unwrap().len(), 6);
}

#[tokio::test]
#[serial]
async fn split_approval_commit_evaluation_error_leaves_simulate_allowed() {
    let pair = ClassicPair::CreateAccount;
    let h = Harness::with_rules(
        "split-eval-error",
        Outcome::Success,
        &split_rules(
            pair,
            "allow",
            "require_approval",
            r#"{ kind = "home_domain_resolved" }"#,
        ),
    )
    .await;
    let sim = pair.simulate(&h).await;
    assert_eq!(sim["ok"], true, "{sim}");
    assert!(sim["data"].get("approval").is_none(), "{sim}");
    let store =
        PendingApprovalStore::open(h.approval_dir.path().join(format!("{}.toml", h.name))).unwrap();
    assert!(store.snapshot(now_unix_ms().unwrap()).is_empty());
    drop(store);
    let result = pair.commit(&h, &sim["data"], None).await;
    assert_eq!(
        result["error"]["code"], "policy.engine_required",
        "{result}"
    );
}

// The approval cells of the release proof matrix on its MCP commit rows.
// Each test drives every row of its cell through the row's tool handler: the
// four classic commits through `Harness`, and both x402 payments through the
// approval fixture of `x402_audit_gate_integration`. A restart builds a new
// server over the same profile, policy directory and approval directory.

use crate::x402_audit_gate_integration as x402;

/// The x402 rows of the matrix.
const X402_TOOLS: [x402::Tool; 2] = [x402::Tool::CreatePayment, x402::Tool::AuthenticatedPayment];

/// The domain of the authenticated x402 session.
const X402_DOMAIN: &str = "merchant.example";

/// A classic harness of `pair` under a policy that allows its preparation and
/// requires approval for its commit.
async fn approval_harness(pair: ClassicPair, name: &str) -> Harness {
    Harness::with_rules(
        name,
        Outcome::Success,
        &split_rules(pair, "allow", "require_approval", ""),
    )
    .await
}

/// The approval nonce a preparation returned.
fn approval_nonce(prepared: &Value) -> String {
    prepared["data"]["approval"]["approval_nonce"]
        .as_str()
        .unwrap_or_else(|| panic!("the preparation requests approval: {prepared}"))
        .to_owned()
}

/// Every stored fact of the approval `nonce` at `path`: its kind, state,
/// lifetime and attestation.
fn stored_at(path: &std::path::Path, nonce: &str) -> String {
    let store = PendingApprovalStore::open(path.to_path_buf()).unwrap();
    format!("{:?}", store.get(nonce).expect("the approval is stored"))
}

/// Whether the approval `nonce` at `path` is a consumed tombstone.
fn consumed_at(path: &std::path::Path, nonce: &str) -> bool {
    matches!(
        PendingApprovalStore::open(path.to_path_buf())
            .unwrap()
            .get(nonce)
            .expect("the approval is stored")
            .kind,
        stellar_agent_core::approval::ApprovalKind::Consumed { .. }
    )
}

impl Harness {
    fn store_path(&self) -> std::path::PathBuf {
        self.approval_dir.path().join(format!("{}.toml", self.name))
    }

    fn reads(&self) -> i64 {
        self.signer_reads.load(Ordering::SeqCst)
    }

    /// Replaces the server with one built over the same profile, policy
    /// directory and approval directory.
    fn restart(&mut self) {
        let restarted = WalletServer::new_with_policy_dir_for_test(
            self.profile.clone(),
            self.policy_dir.path(),
        )
        .unwrap();
        drop(std::mem::replace(&mut self.server, restarted));
        self.server
            .set_approval_dir_for_test(self.approval_dir.path().to_owned());
    }

    /// Stores an attested copy of the approval `nonce` under the nonce
    /// `copy`, whose lifetime ends at its creation when `expired`, and
    /// returns its proof.
    fn attested_copy(&self, envelope: &str, nonce: &str, copy: &str, expired: bool) -> String {
        let mut store = PendingApprovalStore::open(self.store_path()).unwrap();
        let mut entry = store.get(nonce).unwrap().clone();
        entry.approval_nonce = copy.to_owned();
        if expired {
            entry.expires_at_unix_ms = entry.created_at_unix_ms;
        }
        let blob = compute_attestation_v4(
            &ATTESTATION_KEY,
            &stellar_agent_core::approval::AttestationBinding::new(&self.name, "stellar:testnet"),
            &entry.approval_nonce,
            &envelope_sha256(envelope.as_bytes()),
            &process_uid_for_attestation().unwrap(),
            &entry.attested_lifetime(),
            &stellar_agent_core::approval::AttestedApprover::Local,
        );
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(blob);
        entry.attestation_blob_b64 = Some(encoded.clone());
        entry.attested_approver = Some(stellar_agent_core::approval::AttestedApprover::Local);
        store.insert(entry, now_unix_ms().unwrap()).unwrap();
        encoded
    }
}

/// Calls the x402 `tool` of `approved` with `nonce` and returns the result.
async fn x402_call(
    approved: &x402::ApprovedFixture,
    tool: x402::Tool,
    nonce: Option<&str>,
) -> Value {
    x402::result_json(
        &x402::proof_call(
            &approved.fixture,
            tool,
            nonce,
            x402::payment_required(),
            None,
            X402_DOMAIN,
        )
        .await,
    )
}

/// Replaces the server of `approved` with one built over the same profile and
/// approval directory, with the fixture's policy engine and session.
fn restart_x402(approved: &mut x402::ApprovedFixture) {
    let session = stellar_strkey::ed25519::PublicKey(
        SigningKey::from_bytes(&[0x01; 32])
            .verifying_key()
            .to_bytes(),
    )
    .to_string()
    .to_string();
    let mut server = WalletServer::new(approved.fixture.profile.clone()).unwrap();
    server.set_x402_identity_session_for_test(
        "header.payload.signature".to_owned(),
        session,
        Vec::new(),
    );
    server.set_approval_dir_for_test(approved.store_path.parent().unwrap().to_owned());
    server.set_policy_engine_for_test(Arc::new(
        crate::common::policy_mock::MockPolicyEngine::require_approval(),
    ));
    drop(std::mem::replace(&mut approved.fixture.server, server));
}

/// The signed transmissions the x402 endpoint of `approved` received.
fn transmitted(approved: &x402::ApprovedFixture) -> usize {
    approved
        .fixture
        .rpc
        .observed
        .lock()
        .unwrap()
        .transmitted
        .len()
}

fn payer_reads(approved: &x402::ApprovedFixture) -> usize {
    approved.signer_reads.load(Ordering::SeqCst)
}

/// Under a decision that requires approval, every MCP commit row withholds
/// its commit for each proof that is not a valid attestation. A classic
/// commit refuses `policy.approval_required` without a nonce. An x402
/// payment without a nonce answers `ok: true` with the approval it queues and
/// no payment signature. On every row, a recorded zero attestation, the
/// recorded attestation of another approval, an unrecorded nonce, and, on a
/// classic row, an undecided and an expired attested approval refuse
/// `policy.approval_required`. No call reads the signing key or sends
/// anything, and the attested approval of the same preparation commits.
#[tokio::test]
#[serial]
async fn every_commit_row_refuses_without_a_valid_attestation_before_key_access() {
    let zero = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0; 32]);
    for pair in CLASSIC_PAIRS {
        let h = approval_harness(pair, "cell-required").await;
        let first = pair.simulate(&h).await;
        let nonce = approval_nonce(&first);
        let data = &first["data"];
        let envelope = data["envelope_xdr"].as_str().unwrap();
        let other = h.attested_copy(envelope, &nonce, &"O".repeat(22), false);
        let expired_nonce = "E".repeat(22);
        h.attested_copy(envelope, &nonce, &expired_nonce, true);
        let unapproved = std::fs::read(h.store_path()).unwrap();
        let reads = h.reads();
        for (case, presented, recorded) in [
            ("no nonce", None, None),
            ("undecided", Some(nonce.clone()), None),
            ("zero attestation", Some(nonce.clone()), Some(&zero)),
            (
                "another approval's attestation",
                Some(nonce.clone()),
                Some(&other),
            ),
            ("unrecorded nonce", Some("U".repeat(22)), None),
            ("expired approval", Some(expired_nonce), None),
        ] {
            let context = format!("{pair:?} {case}");
            if let Some(recorded) = recorded {
                h.attest_nonce(&nonce, envelope);
                replace_recorded_attestation(&h.store_path(), &nonce, Some(recorded));
            }
            let result = pair.commit(&h, data, presented).await;
            std::fs::write(h.store_path(), &unapproved).unwrap();
            assert_eq!(
                result["error"]["code"], "policy.approval_required",
                "{context}: {result}"
            );
            assert_eq!(h.reads(), reads, "{context}: the signing key stays unread");
            assert!(h.sends.lock().unwrap().is_empty(), "{context}: no send");
        }
        h.attest_nonce(&nonce, envelope);
        let result = pair.commit(&h, data, Some(nonce)).await;
        assert_eq!(result["ok"], true, "{pair:?} attested: {result}");
        assert!(h.reads() > reads, "{pair:?}: the attested commit signs");
        assert_eq!(h.sends.lock().unwrap().len(), 1, "{pair:?}");
    }
    for tool in X402_TOOLS {
        let approved = x402::approval_fixture(tool, |_| {}).await;
        let queued = x402_call(&approved, tool, None).await;
        // The x402 routes answer a call without a proof with the approval
        // they queue, not with a refusal code.
        assert_eq!(queued["ok"], true, "{tool:?} no proof: {queued}");
        assert!(queued.get("error").is_none(), "{tool:?} no proof: {queued}");
        assert!(
            queued["data"]["approval"]["approval_nonce"].is_string(),
            "{tool:?} no proof: {queued}"
        );
        assert!(
            queued["data"].get("paymentSignature").is_none(),
            "{tool:?} no proof: {queued}"
        );
        assert_eq!(
            payer_reads(&approved),
            0,
            "{tool:?} no proof: the payer key stays unread"
        );
        assert_eq!(
            transmitted(&approved),
            0,
            "{tool:?} no proof: nothing transmitted"
        );
        let other_nonce = approval_nonce(&queued);
        let other = x402::attest_pending(&approved.fixture, &approved.store_path, &other_nonce);
        let nonce = approved.nonce.as_str();
        let recorded = std::fs::read(&approved.store_path).unwrap();
        for (case, presented, altered) in [
            ("no attestation", nonce, None),
            ("zero attestation", nonce, Some(zero.as_str())),
            (
                "another approval's attestation",
                nonce,
                Some(other.as_str()),
            ),
            ("unrecorded nonce", "absent", Some(zero.as_str())),
        ] {
            let context = format!("{tool:?} {case}");
            replace_recorded_attestation(&approved.store_path, nonce, altered);
            let result = x402_call(&approved, tool, Some(presented)).await;
            std::fs::write(&approved.store_path, &recorded).unwrap();
            assert_eq!(
                result["error"]["code"], "policy.approval_required",
                "{context}: {result}"
            );
            assert!(
                result["data"].get("paymentSignature").is_none(),
                "{context}"
            );
            assert_eq!(
                payer_reads(&approved),
                0,
                "{context}: the payer key stays unread"
            );
            assert_eq!(transmitted(&approved), 0, "{context}: nothing transmitted");
        }
        let result = x402::result_json(&approved.pay(tool).await);
        assert!(
            result["data"]["paymentSignature"].is_string(),
            "{tool:?} attested: {result}"
        );
        assert!(
            payer_reads(&approved) > 0,
            "{tool:?}: the attested call signs"
        );
        assert_eq!(transmitted(&approved), 1, "{tool:?}");
    }
}

/// A commit spends its approval, and a second commit under the spent
/// approval refuses `policy.approval_consumed` without reading the signing
/// key or sending anything, on every MCP commit row. A classic row presents
/// the spent approval with a fresh preparation; an x402 row repeats its
/// call.
#[tokio::test]
#[serial]
async fn every_commit_row_refuses_a_second_commit_under_a_consumed_approval() {
    for pair in CLASSIC_PAIRS {
        let h = approval_harness(pair, "cell-single-use").await;
        let first = pair.simulate(&h).await;
        let approval = h.attest(&first["data"]);
        let result = pair
            .commit(&h, &first["data"], Some(approval.clone()))
            .await;
        assert_eq!(result["ok"], true, "{pair:?} first commit: {result}");
        assert!(
            consumed_at(&h.store_path(), &approval),
            "{pair:?}: the commit spends its approval"
        );
        let second = pair.simulate(&h).await;
        assert_eq!(second["ok"], true, "{pair:?}: {second}");
        let reads = h.reads();
        let refused = pair.commit(&h, &second["data"], Some(approval)).await;
        assert_eq!(
            refused["error"]["code"], "policy.approval_consumed",
            "{pair:?} second commit: {refused}"
        );
        assert_eq!(h.reads(), reads, "{pair:?}: the signing key stays unread");
        assert_eq!(h.sends.lock().unwrap().len(), 1, "{pair:?}: one send");
    }
    for tool in X402_TOOLS {
        let approved = x402::approval_fixture(tool, |_| {}).await;
        let result = x402::result_json(&approved.pay(tool).await);
        assert!(
            result["data"]["paymentSignature"].is_string(),
            "{tool:?} first call: {result}"
        );
        assert!(
            consumed_at(&approved.store_path, &approved.nonce),
            "{tool:?}: the call spends its approval"
        );
        let reads = payer_reads(&approved);
        let refused = x402::result_json(&approved.pay(tool).await);
        assert_eq!(
            refused["error"]["code"], "policy.approval_consumed",
            "{tool:?} second call: {refused}"
        );
        assert!(
            refused["data"].get("paymentSignature").is_none(),
            "{tool:?}"
        );
        assert_eq!(
            payer_reads(&approved),
            reads,
            "{tool:?}: the payer key stays unread"
        );
        assert_eq!(transmitted(&approved), 1, "{tool:?}: one transmission");
    }
}

/// An approval keeps its state and its lifetime window across a restart on
/// every MCP commit row. A pending approval stays pending and refuses a
/// commit without proof; an attested approval stays attested, refuses at the
/// end of its stored window under the restarted server, and commits inside
/// it after another restart; a consumed approval stays consumed and refuses
/// a second commit. Each restart leaves every stored fact of the approval
/// unchanged.
#[tokio::test]
#[serial]
async fn every_commit_row_keeps_its_approval_state_and_window_across_restart() {
    for pair in CLASSIC_PAIRS {
        let mut h = approval_harness(pair, "cell-durable").await;
        let first = pair.simulate(&h).await;
        let nonce = approval_nonce(&first);
        let path = h.store_path();

        let pending = stored_at(&path, &nonce);
        h.restart();
        assert_eq!(
            stored_at(&path, &nonce),
            pending,
            "{pair:?}: pending across restart"
        );
        let refused = pair.commit(&h, &first["data"], None).await;
        assert_eq!(
            refused["error"]["code"], "policy.approval_required",
            "{pair:?} pending after restart: {refused}"
        );

        let approval = h.attest(&first["data"]);
        let attested = stored_at(&path, &nonce);
        h.restart();
        assert_eq!(
            stored_at(&path, &nonce),
            attested,
            "{pair:?}: attested across restart"
        );
        let end = PendingApprovalStore::open(path.clone())
            .unwrap()
            .get(&nonce)
            .unwrap()
            .expires_at_unix_ms;
        h.server
            .set_clock_for_test(Arc::new(MockClock::new(move || Ok(end))));
        let refused = pair
            .commit(&h, &first["data"], Some(approval.clone()))
            .await;
        assert_eq!(
            refused["error"]["code"], "policy.approval_required",
            "{pair:?} at the end of the stored window: {refused}"
        );
        assert!(h.sends.lock().unwrap().is_empty(), "{pair:?}: no send");
        assert_eq!(
            stored_at(&path, &nonce),
            attested,
            "{pair:?}: nothing spent"
        );

        h.restart();
        let result = pair
            .commit(&h, &first["data"], Some(approval.clone()))
            .await;
        assert_eq!(result["ok"], true, "{pair:?} inside the window: {result}");
        let consumed = stored_at(&path, &approval);
        assert!(consumed_at(&path, &approval), "{pair:?}");
        h.restart();
        assert_eq!(
            stored_at(&path, &approval),
            consumed,
            "{pair:?}: consumed across restart"
        );
        let third = pair.simulate(&h).await;
        let refused = pair.commit(&h, &third["data"], Some(approval)).await;
        assert_eq!(
            refused["error"]["code"], "policy.approval_consumed",
            "{pair:?} consumed after restart: {refused}"
        );
        assert_eq!(h.sends.lock().unwrap().len(), 1, "{pair:?}: one send");
    }
    for tool in X402_TOOLS {
        let mut approved = x402::approval_fixture(tool, |_| {}).await;
        let queued = x402_call(&approved, tool, None).await;
        let ending = approval_nonce(&queued);
        let path = approved.store_path.clone();
        let nonces = [approved.nonce.clone(), ending.clone()];
        let snapshot = |nonces: &[String; 2]| nonces.clone().map(|nonce| stored_at(&path, &nonce));

        let before = snapshot(&nonces);
        restart_x402(&mut approved);
        assert_eq!(snapshot(&nonces), before, "{tool:?}: across restart");
        let refused = x402_call(&approved, tool, Some(&ending)).await;
        assert_eq!(
            refused["error"]["code"], "policy.approval_required",
            "{tool:?} pending after restart: {refused}"
        );

        let end = PendingApprovalStore::open(path.clone())
            .unwrap()
            .get(&approved.nonce)
            .unwrap()
            .expires_at_unix_ms;
        approved
            .fixture
            .server
            .set_clock_for_test(Arc::new(MockClock::new(move || Ok(end))));
        let refused = x402::result_json(&approved.pay(tool).await);
        assert_eq!(
            refused["error"]["code"], "policy.approval_required",
            "{tool:?} at the end of the stored window: {refused}"
        );
        assert_eq!(transmitted(&approved), 0, "{tool:?}: nothing transmitted");
        assert_eq!(snapshot(&nonces), before, "{tool:?}: nothing spent");

        restart_x402(&mut approved);
        let result = x402::result_json(&approved.pay(tool).await);
        assert!(
            result["data"]["paymentSignature"].is_string(),
            "{tool:?} inside the window: {result}"
        );
        let consumed = stored_at(&path, &approved.nonce);
        assert!(consumed_at(&path, &approved.nonce), "{tool:?}");
        restart_x402(&mut approved);
        assert_eq!(
            stored_at(&path, &approved.nonce),
            consumed,
            "{tool:?}: consumed across restart"
        );
        let refused = x402::result_json(&approved.pay(tool).await);
        assert_eq!(
            refused["error"]["code"], "policy.approval_consumed",
            "{tool:?} consumed after restart: {refused}"
        );
        assert_eq!(transmitted(&approved), 1, "{tool:?}: one transmission");
    }
}

// The toolset payment commit row, stellar_toolset_invoke/stellar_pay_commit.
#[path = "approval_cap_toolset_rows.rs"]
mod toolset_rows;

// Payment clock boundaries and the strict outer toolset rule.
#[path = "payment_clock_outer_floor.rs"]
mod payment_clock_outer_floor;
