//! A mocked Stellar RPC endpoint for the command tests, answering by JSON-RPC
//! method. The module also holds the observations the endpoint tests make
//! and the zero-config setup those tests run under. Its runner gives a test
//! body the stack the binary gives a command body.
//!
//! The endpoint reports one network passphrase, which a test can change
//! between calls. It answers `getLedgerEntries` for the accounts and the
//! extra ledger entries it was given, quotes fixed fee statistics, accepts
//! every send with the hash of the transaction it was handed, and confirms
//! every transaction in a ledger that closed at the time of the request, so a
//! confirmed spend counts in the current policy window. Every send it accepts
//! advances the sequence number of the accounts it funds, as the network does
//! for the source account. `getHealth` and `getLedgers` describe a ledger
//! range that covers every submission the tests make; the latest ledger
//! closed at the time of the request unless a test makes the endpoint stale
//! or unhealthy.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only fixture; a malformed request panics the calling test"
)]

use std::future::Future;
pub(crate) mod bounds {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test assertions"
    )]
    use sha2::{Digest as _, Sha256};
    use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
    use stellar_xdr::{
        Hash, Limits, Preconditions, ReadXdr, TransactionEnvelope, TransactionSignaturePayload,
        TransactionSignaturePayloadTaggedTransaction, WriteXdr,
    };

    pub const NOW: u64 = 1_800_000_000_123;
    pub fn source() -> String {
        stellar_strkey::ed25519::PublicKey([1; 32])
            .to_string()
            .as_str()
            .to_owned()
    }
    pub fn destination() -> String {
        stellar_strkey::ed25519::PublicKey([2; 32])
            .to_string()
            .as_str()
            .to_owned()
    }
    pub fn decode(xdr: &str) -> TransactionEnvelope {
        TransactionEnvelope::from_xdr_base64(xdr, Limits::none()).unwrap()
    }

    pub fn profile(
        protected: bool,
        source: &str,
        rpc: &str,
    ) -> stellar_agent_core::profile::Profile {
        use stellar_agent_core::profile::{Profile, ProtectionSetting};
        let mut profile = Profile::builder_testnet_named("bounds", "s", source, "n", "a")
            .with_noop_engine()
            .rpc_url(rpc)
            .protections(if protected {
                ProtectionSetting::MainnetEquivalent
            } else {
                ProtectionSetting::Standard
            })
            .build();
        profile.classic_max_fee_per_op_stroops = Some(1000);
        profile
    }

    pub fn build_profile(
        mut profile: stellar_agent_core::profile::Profile,
    ) -> stellar_agent_core::profile::Profile {
        use stellar_agent_core::approval::protected_fixtures::policy_body_for;
        use stellar_agent_core::profile::schema::PolicyEngineKind;
        use stellar_agent_test_support::webauthn::fixture_authenticator;

        profile.policy.engine = PolicyEngineKind::V1;
        let mut policy = policy_body_for("bounds", "rpc.example", 1, &[&fixture_authenticator()])
            .parse::<toml_edit::DocumentMut>()
            .unwrap();
        policy["protections"] = policy.remove("mainnet").unwrap();
        policy["protections"]["chain"] = toml_edit::value("stellar:testnet");
        let rules = policy["rules"].as_array_of_tables_mut().unwrap();
        rules.retain(|rule| rule["match"]["tool"].as_str() == Some("stellar_claim"));
        let rule = rules.get_mut(0).unwrap();
        rule["match"]["chain"] = toml_edit::value("stellar:testnet");
        rule["decision"] = toml_edit::value("allow");
        rule.remove("ttl_secs");
        super::install_signed_policy(&profile, "bounds", &policy.to_string());
        profile
    }

    pub fn bounds(xdr: &str, max: u64) {
        let TransactionEnvelope::Tx(tx) = decode(xdr) else {
            panic!("classic")
        };
        let Preconditions::Time(bounds) = tx.tx.cond else {
            panic!("protected bounds required")
        };
        assert_eq!((bounds.min_time.0, bounds.max_time.0), (0, max));
        assert_eq!(tx.tx.operations.len(), 1);
        assert!(tx.signatures.is_empty());
    }
    fn hash(envelope: &TransactionEnvelope) -> [u8; 32] {
        let TransactionEnvelope::Tx(tx) = envelope else {
            panic!("classic")
        };
        let payload = TransactionSignaturePayload {
            network_id: Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into()),
            tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(tx.tx.clone()),
        };
        Sha256::digest(payload.to_xdr(Limits::none()).unwrap()).into()
    }
    pub fn terms(standard: &str, protected: &str) {
        bounds(protected, NOW / 1000 + 120);
        let standard = decode(standard);
        let protected = decode(protected);
        let actual = stellar_agent_network::submit::compute_local_tx_hash_hex(
            &protected,
            TESTNET_PASSPHRASE,
        )
        .unwrap();
        let expected: String = hash(&protected)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(actual, expected);
        assert_ne!(
            actual,
            stellar_agent_network::submit::compute_local_tx_hash_hex(
                &protected,
                MAINNET_PASSPHRASE
            )
            .unwrap()
        );
        let TransactionEnvelope::Tx(mut bounded) = protected else {
            panic!("classic")
        };
        bounded.tx.cond = Preconditions::None;
        assert_eq!(TransactionEnvelope::Tx(bounded), standard);
    }
}
use std::sync::{Arc, Mutex, PoisonError, atomic::Ordering};
use stellar_agent_network::clock::TestClockGuard;
/// Holds the mainnet clock, the calling thread's wall clock and the close
/// times of every [`ClassicRpc`] at one instant until dropped.
///
/// Policy evaluations and approvals take their time from the wall clock, and
/// the resolver refuses either when it lies after its own now. One instant
/// for both keeps a test independent of the time its steps take.
pub(crate) struct PinnedClock {
    _wall: stellar_agent_core::timefmt::test_clock::Guard,
    /// Moves the clocks. An endpoint script holds it weakly, because the
    /// pooled mock server outlives the test.
    pub(crate) hand: Arc<ClockHand>,
}

/// Moves the clocks of a [`PinnedClock`] from any thread, and nothing once
/// that clock is dropped.
pub(crate) struct ClockHand {
    /// The mainnet override, `None` after the drop. Its lock orders each move
    /// against the drop.
    authorization: Mutex<Option<TestClockGuard>>,
}

impl ClockHand {
    /// Moves every pinned clock to `now_ms`.
    pub(crate) fn set(&self, now_ms: u64) {
        self.update(|| now_ms);
    }

    /// Moves every pinned clock to the instant `next_ms` returns. The clock's
    /// drop waits for `next_ms`, so it can read the state of the test. It must
    /// not move the clocks itself, because the lock is held.
    pub(crate) fn update(&self, next_ms: impl FnOnce() -> u64) {
        if let Some(mainnet) = &*self.authorization.lock().unwrap() {
            let now_ms = next_ms();
            mainnet.set(now_ms);
            PINNED_WALL_MS.store(now_ms, Ordering::SeqCst);
        }
    }

    /// Moves the mainnet clock alone to `now_ms`.
    #[cfg(feature = "mainnet-write")]
    pub(crate) fn set_authorization(&self, now_ms: u64) {
        if let Some(mainnet) = &*self.authorization.lock().unwrap() {
            mainnet.set(now_ms);
        }
    }
}

impl PinnedClock {
    pub(crate) fn new(now_ms: u64) -> Self {
        let mainnet = stellar_agent_network::clock::set_now_ms_for_test(now_ms);
        PINNED_WALL_MS.store(now_ms, Ordering::SeqCst);
        Self {
            _wall: stellar_agent_core::timefmt::test_clock::install(Arc::new(
                stellar_agent_core::timefmt::MockClock::new(|| {
                    Ok(PINNED_WALL_MS.load(Ordering::SeqCst))
                }),
            )),
            hand: Arc::new(ClockHand {
                authorization: Mutex::new(Some(mainnet)),
            }),
        }
    }
}

impl Drop for PinnedClock {
    fn drop(&mut self) {
        // A panic inside `update` poisons the lock; the clocks still end here.
        let mut mainnet = self
            .hand
            .authorization
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        PINNED_WALL_MS.store(0, Ordering::SeqCst);
        *mainnet = None;
    }
}

use serde_json::{Value, json};
use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
use stellar_agent_core::profile::loader::ProfileLoadError;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_network::policy_state::RecoveryInclusion;
use stellar_agent_test_support::signed_envelope::{get_network_result, send_transaction_hash_hex};
use stellar_agent_test_support::xdr_fixtures::{
    account_entry_xdr_with_seq, account_ledger_key_xdr, sac_payment_answer,
};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// The native balance every account the endpoint reports holds: 10 000 XLM.
pub(crate) use crate::common::classic_rows::ACCOUNT_BALANCE as ACCOUNT_BALANCE_STROOPS;

/// The sequence number of every account [`ClassicRpc::testnet`] reports. An
/// oracle fixture that agrees with such a primary builds its account entry
/// with [`account_xdr`] at this sequence.
pub(crate) const ACCOUNT_SEQUENCE: i64 = 100;

/// Answers one request in place of the endpoint's own answer: called with
/// the JSON-RPC method, how many earlier requests of that method the endpoint
/// received, and the request body. `Some(result)` is the `result` member
/// returned; `None` keeps the endpoint's answer.
pub(crate) type Script = Arc<dyn Fn(&str, usize, &Value) -> Option<Value> + Send + Sync>;

/// The resource fee [`ClassicRpc`] simulates for a payment to a contract.
pub(crate) const RESOURCE_FEE: u32 = 40_000;

/// A mocked endpoint for the classic value verbs, which also runs the asset
/// contract of a payment to a contract address.
#[derive(Clone)]
pub(crate) struct ClassicRpc {
    network: Arc<Mutex<String>>,
    /// The passphrase a sent transaction's hash is computed under.
    send_passphrase: &'static str,
    /// `(ledger key XDR, entry XDR)` per answerable ledger entry.
    entries: Arc<Vec<(String, String)>>,
    /// The accounts the endpoint funds.
    accounts: Arc<Vec<String>>,
    /// Per funded account, the sends from it the endpoint accepted with its
    /// own answer; each advances the account's sequence number.
    accepted_sends: Arc<Mutex<std::collections::HashMap<String, i64>>>,
    /// The answers that replace the endpoint's own.
    script: Option<Script>,
    /// Requests received per method.
    counts: Arc<Mutex<std::collections::HashMap<String, usize>>>,
    /// `(method, first delayed index, delay)`: the answers to that method
    /// from that request on arrive after the delay.
    stall: Arc<Mutex<Option<(String, usize, std::time::Duration)>>>,
    /// How many seconds before the request the latest ledger closed.
    close_age_secs: Arc<Mutex<u64>>,
    close_clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// How many seconds after the request the latest ledger closed in the
    /// `getHealth` answers; `getLedgers` keeps the unshifted clock.
    health_lead_secs: Arc<Mutex<u64>>,
    /// The status `getHealth` reports.
    health_status: Arc<Mutex<String>>,
    /// The latest ledger `getLedgerEntries` reports.
    entries_ledger: Arc<std::sync::atomic::AtomicU32>,
    /// The `[oldest, latest]` ledgers whose history a test makes readable:
    /// `getHealth` reports the range, and `getLedgers` answers a page with the
    /// requested ledger. `None` reports [`LEDGER_RANGE`] and empty pages.
    pub(crate) history: Arc<Mutex<Option<[u32; 2]>>>,
}

impl ClassicRpc {
    /// An endpoint reporting testnet and answering for each of `accounts`,
    /// funded and signed by its own master key.
    pub(crate) fn testnet(accounts: &[&str]) -> Self {
        Self::on_network(TESTNET_PASSPHRASE, accounts)
    }

    /// An endpoint reporting mainnet and answering for each of `accounts`,
    /// funded and signed by its own master key.
    #[cfg(feature = "mainnet-write")]
    pub(crate) fn mainnet(accounts: &[&str]) -> Self {
        Self::on_network(
            stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
            accounts,
        )
    }

    pub(crate) fn on_network(passphrase: &'static str, accounts: &[&str]) -> Self {
        Self {
            network: Arc::new(Mutex::new(passphrase.to_owned())),
            send_passphrase: passphrase,
            script: None,
            counts: Arc::default(),
            stall: Arc::default(),
            close_age_secs: Arc::default(),
            close_clock: Arc::new(now_secs),
            health_lead_secs: Arc::default(),
            health_status: Arc::new(Mutex::new("healthy".to_owned())),
            entries_ledger: Arc::new(std::sync::atomic::AtomicU32::new(1001)),
            history: Arc::default(),
            accounts: Arc::new(accounts.iter().map(|a| (*a).to_owned()).collect()),
            accepted_sends: Arc::default(),
            entries: Arc::new(crate::common::classic_rows::funded_entries(accounts)),
        }
    }

    /// Answers for the funded `account` with `balance_stroops`, `subentries`
    /// and the native `selling` liabilities until it sends.
    pub(crate) fn with_account(
        mut self,
        account: &str,
        balance_stroops: i64,
        subentries: u32,
        selling: i64,
    ) -> Self {
        use stellar_xdr::{
            AccountEntryExt, AccountEntryExtensionV1, AccountEntryExtensionV1Ext, LedgerEntryData,
            Liabilities, Limits, ReadXdr as _, WriteXdr as _,
        };
        let key = account_ledger_key_xdr(account);
        for (entry_key, entry) in Arc::make_mut(&mut self.entries) {
            if *entry_key == key {
                let mut data = LedgerEntryData::from_xdr_base64(
                    account_entry_xdr_with_seq(
                        account,
                        balance_stroops,
                        subentries,
                        ACCOUNT_SEQUENCE,
                    ),
                    Limits::none(),
                )
                .unwrap();
                let LedgerEntryData::Account(fields) = &mut data else {
                    panic!("the fixture builds an account entry")
                };
                fields.ext = AccountEntryExt::V1(AccountEntryExtensionV1 {
                    liabilities: Liabilities { buying: 0, selling },
                    ext: AccountEntryExtensionV1Ext::V0,
                });
                *entry = data.to_xdr_base64(Limits::none()).unwrap();
            }
        }
        self
    }

    /// Answers `getLedgerEntries` for `key` with `entry` as well.
    pub(crate) fn with_entry(mut self, key: String, entry: String) -> Self {
        Arc::make_mut(&mut self.entries).push((key, entry));
        self
    }

    /// Answers through `script` before the endpoint's own answers.
    pub(crate) fn with_script(
        mut self,
        script: impl Fn(&str, usize, &Value) -> Option<Value> + Send + Sync + 'static,
    ) -> Self {
        self.script = Some(Arc::new(script));
        self
    }

    /// Answers the next `prompt` requests of `rpc_method` at once and every
    /// later one after `delay`.
    pub(crate) fn stall_after(&self, rpc_method: &str, prompt: usize, delay: std::time::Duration) {
        let asked = self
            .counts
            .lock()
            .unwrap()
            .get(rpc_method)
            .copied()
            .unwrap_or(0);
        *self.stall.lock().unwrap() = Some((rpc_method.to_owned(), asked + prompt, delay));
    }

    /// Reports `account`'s sequence `sends` higher from now on, as accepted
    /// sends from another wallet would.
    pub(crate) fn advance_sequence(&self, account: &str, sends: i64) {
        *self
            .accepted_sends
            .lock()
            .unwrap()
            .entry(account.to_owned())
            .or_insert(0) += sends;
    }

    /// Reports `passphrase` from every later `getNetwork`.
    pub(crate) fn report(&self, passphrase: &str) {
        *self.network.lock().unwrap() = passphrase.to_owned();
    }

    /// Reports from every later `getLedgers` a latest ledger that closed
    /// `seconds` before the request.
    pub(crate) fn close_ledgers_ago(&self, seconds: u64) {
        *self.close_age_secs.lock().unwrap() = seconds;
    }

    /// Reports from every later `getHealth` a latest ledger that closed
    /// `seconds` after the request.
    #[cfg(feature = "mainnet-write")]
    pub(crate) fn close_health_ahead(&self, seconds: u64) {
        *self.health_lead_secs.lock().unwrap() = seconds;
    }

    /// Reports `status` from every later `getHealth`.
    pub(crate) fn report_health(&self, status: &str) {
        *self.health_status.lock().unwrap() = status.to_owned();
    }

    /// Starts a server answering every `POST` with this endpoint.
    pub(crate) async fn serve(&self) -> MockServer {
        let server = MockServer::start().await;
        self.mount(&server).await;
        server
    }
    pub(crate) async fn mount(&self, server: &MockServer) {
        Mock::given(method("POST"))
            .respond_with(self.clone())
            .mount(server)
            .await;
    }
    /// Share ledger fixtures but isolate request counts and sequence advances.
    pub(crate) fn fresh(&self) -> Self {
        Self {
            accepted_sends: Arc::default(),
            counts: Arc::default(),
            ..self.clone()
        }
    }

    /// Answers `getLedgerEntries` at the readiness ledger 2000, as an
    /// endpoint whose account reads cover its readiness report does.
    pub(crate) fn entries_at_readiness_ledger(self) -> Self {
        self.report_entries_ledger(2000);
        self
    }

    /// Answers every later `getLedgerEntries` at `ledger`.
    pub(crate) fn report_entries_ledger(&self, ledger: u32) {
        self.entries_ledger
            .store(ledger, std::sync::atomic::Ordering::SeqCst);
    }

    /// Uses the test's clock for readiness ledger close times.
    pub(crate) fn with_close_clock(
        mut self,
        clock: impl Fn() -> u64 + Send + Sync + 'static,
    ) -> Self {
        self.close_clock = Arc::new(clock);
        self
    }

    /// The close time of the latest ledger this endpoint reports now.
    fn close_secs(&self) -> u64 {
        (self.close_clock)() - *self.close_age_secs.lock().unwrap()
    }

    /// The endpoint's own answer to the `getLedgerEntries` request `body`.
    pub(crate) fn ledger_entries(&self, body: &Value) -> Value {
        let requested: Vec<&str> = body["params"]["keys"]
            .as_array()
            .map(|keys| keys.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let accepted = self.accepted_sends.lock().unwrap().clone();
        let entries: Vec<Value> = self
            .entries
            .iter()
            .filter(|(key, _)| requested.contains(&key.as_str()))
            .map(|(key, entry)| {
                let entry = self
                    .accounts
                    .iter()
                    .find(|account| account_ledger_key_xdr(account) == *key)
                    .and_then(|account| accepted.get(account).map(|sends| (account, *sends)))
                    .map_or_else(
                        || entry.clone(),
                        |(account, sends)| {
                            account_entry_xdr_with_seq(
                                account,
                                ACCOUNT_BALANCE_STROOPS,
                                0,
                                ACCOUNT_SEQUENCE + sends,
                            )
                        },
                    );
                json!({ "key": key, "xdr": entry, "lastModifiedLedgerSeq": 1000 })
            })
            .collect();
        json!({
            "entries": entries,
            "latestLedger": self
                .entries_ledger
                .load(std::sync::atomic::Ordering::SeqCst)
        })
    }
}

impl Respond for ClassicRpc {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let fees = json!({
            "max": "100", "min": "100", "mode": "100", "p10": "100", "p20": "100",
            "p30": "100", "p40": "100", "p50": "100", "p60": "100", "p70": "100",
            "p80": "100", "p90": "100", "p95": "100", "p99": "100",
            "transactionCount": "10", "ledgerCount": 5
        });
        let method_name = body["method"].as_str().unwrap_or_default();
        let index = {
            let mut counts = self.counts.lock().unwrap();
            let count = counts.entry(method_name.to_owned()).or_insert(0);
            let index = *count;
            *count += 1;
            index
        };
        let delay = self
            .stall
            .lock()
            .unwrap()
            .as_ref()
            .filter(|(stalled, from, _)| stalled == method_name && index >= *from)
            .map_or(std::time::Duration::ZERO, |(_, _, delay)| *delay);
        if let Some(result) = self
            .script
            .as_ref()
            .and_then(|script| script(method_name, index, &body))
            .or_else(|| sac_payment_answer(method_name, &body, RESOURCE_FEE, LEDGER_RANGE[1]))
        {
            return ResponseTemplate::new(200)
                .set_body_json(json!({ "jsonrpc": "2.0", "id": body["id"], "result": result }))
                .set_delay(delay);
        }
        let history = *self.history.lock().unwrap();
        let range = history.unwrap_or(LEDGER_RANGE);
        let result = match method_name {
            "getNetwork" => get_network_result(&self.network.lock().unwrap()),
            "getLedgerEntries" => self.ledger_entries(&body),
            "getFeeStats" => json!({
                "sorobanInclusionFee": fees, "inclusionFee": fees, "latestLedger": 1001
            }),
            "sendTransaction" => {
                *self
                    .accepted_sends
                    .lock()
                    .unwrap()
                    .entry(sent_source(&body))
                    .or_insert(0) += 1;
                json!({
                "hash": send_transaction_hash_hex(&body, self.send_passphrase),
                "status": "PENDING",
                "latestLedger": 1001,
                "latestLedgerCloseTime": "1700000000"
                })
            }
            "getTransaction" => json!({
                "status": "SUCCESS",
                "txHash": body["params"]["hash"],
                "ledger": 1005,
                "createdAt": ledger_close_now(),
                "latestLedger": 1006,
                "oldestLedger": 1
            }),
            "getHealth" => health_result(
                &self.health_status.lock().unwrap(),
                self.close_secs() + *self.health_lead_secs.lock().unwrap(),
                range,
            ),
            "getLedgers" => ledgers_result(
                self.close_secs(),
                range,
                history.map(|_| &body["params"]["startLedger"]),
            ),
            "getLatestLedger" => json!({
                "id": "00".repeat(32),
                "protocolVersion": 23,
                "sequence": 2000
            }),
            other => panic!("unexpected RPC method {other}"),
        };
        ResponseTemplate::new(200)
            .set_body_json(json!({ "jsonrpc": "2.0", "id": body["id"], "result": result }))
            .set_delay(delay)
    }
}

/// The answer of a healthy endpoint whose latest ledger closed at the time
/// of the request, to the `getHealth` or `getLedgers` request of the
/// operational check; `None` for every other method. The command tests' own
/// mocks answer those two methods with it.
pub(crate) fn operational_result(rpc_method: &str) -> Option<Value> {
    match rpc_method {
        "getHealth" => Some(health_result("healthy", now_secs(), LEDGER_RANGE)),
        "getLedgers" => Some(ledgers_result(now_secs(), LEDGER_RANGE, None)),
        _ => None,
    }
}

/// The `[oldest, latest]` ledgers an endpoint reports by default.
const LEDGER_RANGE: [u32; 2] = [1, 2000];

/// A `getHealth` answer reporting `status` with the ledger range given.
fn health_result(status: &str, close_secs: u64, [oldest, latest]: [u32; 2]) -> Value {
    json!({
        "status": status,
        "latestLedger": latest,
        "oldestLedger": oldest,
        "ledgerRetentionWindow": latest - oldest,
        "oldestLedgerCloseTime": 1,
        "latestLedgerCloseTime": close_secs
    })
}

/// A `getLedgers` answer whose latest ledger closed at `close_secs`. With
/// `ledger`, the page holds that one ledger, closed at the same time.
fn ledgers_result(close_secs: u64, [oldest, latest]: [u32; 2], ledger: Option<&Value>) -> Value {
    let page: Vec<Value> = ledger
        .map(|sequence| {
            json!({
                "hash": "00".repeat(32),
                "sequence": sequence,
                "ledgerCloseTime": close_secs.to_string(),
                "headerXdr": "",
                "metadataXdr": ""
            })
        })
        .into_iter()
        .collect();
    json!({
        "latestLedger": latest,
        "oldestLedger": oldest,
        "latestLedgerCloseTime": close_secs.to_string(),
        "oldestLedgerCloseTime": 1,
        "cursor": latest.to_string(),
        "ledgers": page
    })
}

/// The current Unix time in seconds as the decimal string `getTransaction`
/// reports a ledger close time in.
fn ledger_close_now() -> String {
    now_secs().to_string()
}

/// The wall clock of a test that pins it, in milliseconds, for the endpoints'
/// own threads; 0 keeps the host clock. Every test that pins the clock and
/// every test that builds a [`ClassicRpc`] shares the plain `serial` lock, so
/// no other test reads a pinned value.
pub(crate) static PINNED_WALL_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// The current Unix time in seconds.
fn now_secs() -> u64 {
    let pinned_ms = PINNED_WALL_MS.load(std::sync::atomic::Ordering::SeqCst);
    if pinned_ms != 0 {
        return pinned_ms / 1_000;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The G-strkey of the source account of the transaction a
/// `sendTransaction` request carries.
fn sent_source(body: &Value) -> String {
    use stellar_xdr::{Limits, MuxedAccount, ReadXdr as _, TransactionEnvelope};
    let envelope = TransactionEnvelope::from_xdr_base64(
        body["params"]["transaction"].as_str().unwrap(),
        Limits::none(),
    )
    .unwrap();
    let source = match envelope {
        TransactionEnvelope::Tx(v1) => v1.tx.source_account,
        TransactionEnvelope::TxFeeBump(bump) => match bump.tx.inner_tx {
            stellar_xdr::FeeBumpTransactionInnerTx::Tx(inner) => inner.tx.source_account,
        },
        TransactionEnvelope::TxV0(v0) => MuxedAccount::Ed25519(v0.tx.source_account_ed25519),
    };
    let key = match source {
        MuxedAccount::Ed25519(key) => key.0,
        MuxedAccount::MuxedEd25519(muxed) => muxed.ed25519.0,
    };
    stellar_strkey::ed25519::PublicKey(key)
        .to_string()
        .to_string()
}

/// The `getTransaction` answers of `[primary, oracle]`; `None` keeps
/// the endpoint's own answer.
pub(crate) type Answers = Arc<Mutex<[Option<Value>; 2]>>;

/// The wallet clock in seconds, fixed or not, as the close time of
/// each endpoint's latest ledger.
pub(crate) fn wallet_close_secs() -> u64 {
    stellar_agent_network::clock::now_ms().expect("clock") / 1_000
}

/// Close the latest ledger at wallet time and answer transaction
/// queries with the armed response for this endpoint.
pub(crate) fn scripted(base: ClassicRpc, answers: &Answers, role: usize) -> ClassicRpc {
    let answers = Arc::clone(answers);
    base.with_close_clock(wallet_close_secs)
        .with_script(move |method, _, _| {
            if method == "getTransaction" {
                answers.lock().expect("answers")[role].clone()
            } else {
                None
            }
        })
}

/// The including ledger both endpoints report.
pub(crate) const INCLUDED_LEDGER: u32 = 1005;
/// The fee a successful result charges, equal to the envelope's cap.
const FEE_CHARGED: i64 = 100;
/// The fee a failed result charges, below the envelope's cap.
pub(crate) const FAILED_FEE_CHARGED: i64 = 60;
/// The answer that reports the inclusion with `outcome` in
/// [`INCLUDED_LEDGER`].
pub(crate) fn included(
    outcome: RecoveryInclusion,
    hash: &str,
    envelope: &str,
    close: u64,
    latest: u32,
) -> Value {
    let status = match outcome {
        RecoveryInclusion::Success => "SUCCESS",
        RecoveryInclusion::Failed => "FAILED",
    };
    json!({
        "status": status,
        "txHash": hash,
        "ledger": INCLUDED_LEDGER,
        "createdAt": close.to_string(),
        "envelopeXdr": envelope,
        "resultXdr": included_result(outcome),
        "latestLedger": latest,
        "oldestLedger": 1,
    })
}

/// The transaction result of an inclusion with `outcome`: a success charging
/// [`FEE_CHARGED`], or a failure of the one underfunded payment charging
/// [`FAILED_FEE_CHARGED`].
pub(crate) fn included_result(outcome: RecoveryInclusion) -> String {
    use stellar_xdr::{
        OperationResult, OperationResultTr, PaymentResult, TransactionResultResult, WriteXdr as _,
    };
    let (fee_charged, result) = match outcome {
        RecoveryInclusion::Success => (
            FEE_CHARGED,
            TransactionResultResult::TxSuccess(stellar_xdr::VecM::default()),
        ),
        RecoveryInclusion::Failed => {
            let payment =
                OperationResult::OpInner(OperationResultTr::Payment(PaymentResult::Underfunded));
            (
                FAILED_FEE_CHARGED,
                TransactionResultResult::TxFailed(
                    vec![payment].try_into().expect("one operation result"),
                ),
            )
        }
    };
    stellar_xdr::TransactionResult {
        fee_charged,
        result,
        ext: stellar_xdr::TransactionResultExt::V0,
    }
    .to_xdr_base64(stellar_xdr::Limits::none())
    .expect("result XDR")
}

/// The JSON-RPC methods `server` received, in order.
pub(crate) async fn methods(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .expect("request recording is enabled")
        .iter()
        .map(|request| {
            serde_json::from_slice::<Value>(&request.body).unwrap()["method"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

/// How many `getNetwork` requests `methods` holds.
pub(crate) fn network_checks(methods: &[String]) -> usize {
    methods
        .iter()
        .filter(|m| m.as_str() == "getNetwork")
        .count()
}

/// Runs `call` and returns its output with the number of `StellarRpcClient`
/// values it built.
///
/// The command tests run on a current-thread runtime, so every client the
/// call builds is built on the test's thread and counted here.
pub(crate) async fn clients_built_by<F: Future>(call: F) -> (F::Output, usize) {
    let before = stellar_agent_network::client::constructions_on_this_thread();
    let output = call.await;
    let built = stellar_agent_network::client::constructions_on_this_thread() - before;
    (output, built)
}

/// Isolation every zero-config run needs, as one value.
///
/// The synthesized profile is named by the resolved name, which with no flag
/// and no variable is the literal `default`. Its audit log path and its audit
/// chain-root keyring coordinate are therefore the real `default` profile's.
/// Without this value a test would read and write the operator's own audit
/// log. On a host where `stellar-agent-audit-default` exists, it would also
/// acquire a writer instead of exercising the fail-open branch.
///
/// Bundles the redirected data root, the in-memory keyring store, and a
/// cleared `STELLAR_AGENT_PROFILE`. The resolver reads the ambient
/// environment, so an exported value would make the name explicit and the run
/// refuse. Callers are `#[serial]`: all three are process-global.
pub(crate) struct ZeroConfig {
    _home: stellar_agent_test_support::StellarAgentHomeGuard,
    _profile_var: stellar_agent_test_support::ProfileEnvVarGuard,
    _dir: stellar_agent_test_support::sandbox::StateSandbox,
}

/// Sets up the isolation of [`ZeroConfig`] for the lifetime of the value.
pub(crate) fn zero_config() -> ZeroConfig {
    let dir = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
    assert!(
        dir.path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
    let profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
    stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
    ZeroConfig {
        _home: home,
        _profile_var: profile_var,
        _dir: dir,
    }
}

/// An injected loader reporting that the profile file does not exist.
///
/// Whether that becomes a synthesized profile or a refusal is decided by the
/// caller of the injected closure, keyed on the resolved name's provenance.
pub(crate) fn absent_profile_file(_: &str) -> Result<Profile, ProfileLoadError> {
    Err(ProfileLoadError::NotFound)
}

/// The signer of a zero-config run: the account of `seed`, whose secret sits
/// in the environment variable `var` for the lifetime of the value.
pub(crate) struct EnvSigner {
    /// The signer's G-strkey.
    pub(crate) g: String,
    /// The environment variable that holds the signer's S-strkey.
    pub(crate) var: &'static str,
}

impl EnvSigner {
    /// Puts the secret of `seed` into `var`. The variable name is unique to
    /// its test, and the caller is `#[serial]`.
    #[allow(
        unsafe_code,
        reason = "test-only process environment mutation; serialised by #[serial]"
    )]
    pub(crate) fn new(seed: [u8; 32], var: &'static str) -> Self {
        let secret = stellar_strkey::ed25519::PrivateKey(seed)
            .as_unredacted()
            .to_string()
            .to_string();
        // SAFETY: serialised by #[serial]; the variable name is unique to its
        // test.
        unsafe {
            std::env::set_var(var, secret);
        }
        Self {
            g: stellar_agent_test_support::signed_envelope::account_id_for_seed(seed),
            var,
        }
    }
}

impl Drop for EnvSigner {
    #[allow(unsafe_code, reason = "test-only env cleanup")]
    fn drop(&mut self) {
        // SAFETY: same as `new`.
        unsafe {
            std::env::remove_var(self.var);
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Cross-check witness fixtures
// ─────────────────────────────────────────────────────────────────────────────

/// A testnet profile named `name`, reading through `primary` and witnessing
/// through `oracle`.
///
/// The audit log lives in `audit_dir`, and the profile's audit chain-root key
/// is minted in the mock keyring [`zero_config`] installed, so a stage
/// acquires its audit writer and records its pending rows. The
/// audit writer registry is process-wide and keyed by profile name, so each
/// test names its own profile.
pub(crate) fn witness_profile(
    name: &str,
    primary: &str,
    oracle: Option<&str>,
    audit_dir: &std::path::Path,
) -> Profile {
    let profile = Profile::builder_testnet_named(
        name,
        "stellar-agent-signer",
        name,
        "stellar-agent-nonce",
        name,
    )
    .policy_engine(stellar_agent_core::profile::schema::PolicyEngineKind::Noop)
    .wallet({
        let mut wallet = stellar_agent_core::profile::schema::WalletConfig::default();
        wallet.mlock_required = stellar_agent_core::wallet::MlockRequired::Warn;
        wallet.unlock_ttl_seconds = stellar_agent_core::wallet::DEFAULT_TTL_SECONDS;
        wallet
    })
    .rpc_url(primary)
    .oracle_provider_url(oracle.map(|url| url::Url::parse(url).unwrap()))
    .audit_log_path(audit_dir.join("audit.jsonl"))
    .build();
    mint_audit_key(&profile);
    profile
}

/// Mints the audit chain-root key of `profile`, which a profile that a file
/// stores has, in the mock keyring [`zero_config`] installed.
pub(crate) fn mint_audit_key(profile: &Profile) {
    let key = &profile.audit_log_hash_chain_key_id;
    stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account).unwrap();
}

/// The audit rows of `kind` in `profile`'s audit log.
pub(crate) fn audit_rows(profile: &Profile, kind: &str) -> Vec<Value> {
    crate::common::classic_rows::audit_rows(profile)
        .into_iter()
        .filter(|row| row["kind"] == kind)
        .collect()
}

/// Asserts that the pending row carries the witness of `oracle` at the
/// fixture ledger, and that the reported success wrote no submitted row: the
/// pending row stays open.
pub(crate) fn assert_pending_row_carries_witness(profile: &Profile, oracle: &str) {
    let pending = audit_rows(profile, "value_action_pending");
    let submitted = audit_rows(profile, "value_action_submitted");
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert!(submitted.is_empty(), "{submitted:?}");
    let row = &pending[0];
    assert_eq!(row["witness"]["provider"], oracle, "{row}");
    assert_eq!(row["witness"]["ledger"], 1001, "{row}");
    assert_eq!(row["witness"]["inputs_digest"].as_str().unwrap().len(), 64);
}

/// The envelope a command printed last on this thread.
pub(crate) fn last_rendered() -> Value {
    crate::common::render::take_rendered_for_test()
        .pop()
        .expect("the command printed an envelope")
}

pub(crate) fn replace_policy_on_audit(profile: &Profile, name: &str, body: &str) {
    use stellar_agent_test_support::keyring_mock::{ReadHook, install_with_read_hooks};
    // Audit acquisition falls between the decision and record on both paths.
    let (path, _) =
        install_signed_policy(profile, name, &body.replace("sequence = 1", "sequence = 2"));
    let replacement = path.with_extension("next");
    std::fs::rename(&path, &replacement).unwrap();
    let key = &profile.audit_log_hash_chain_key_id;
    install_with_read_hooks(vec![ReadHook::new(
        &key.service,
        &key.account,
        Arc::new(move || {
            if replacement.exists() {
                std::fs::rename(&replacement, &path).unwrap();
            }
        }),
    )])
    .unwrap();
    stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account).unwrap();
}

/// The policy body of the profile `name` that allows `tool` twice a day.
pub(crate) fn rate_limit_policy(name: &str, tool: &str) -> String {
    format!(
        "version = 2\nsequence = 1\nscope = \"profile:{name}\"\n[[rules]]\n\
         match = {{tool = \"{tool}\", chain = \"*\"}}\n\
         criteria = [{{ kind = \"rate_limit\", window = \"1d\", max_calls = 2 }}]\n\
         decision = \"allow\"\n"
    )
}

/// Installs `body` as the policy `name`, signed by an owner key it enrolls for
/// `profile`. Returns the policy file and the owner's public key.
pub(crate) fn install_signed_policy(
    profile: &Profile,
    name: &str,
    body: &str,
) -> (std::path::PathBuf, [u8; 32]) {
    use stellar_agent_core::policy::v1::{canonical::canonical_bytes, signature};
    let owner = ed25519_dalek::SigningKey::from_bytes(&[0x57; 32]);
    let owner_key = owner.verifying_key().to_bytes();
    let entry = &profile.policy_owner_key_id;
    keyring_core::Entry::new(&entry.service, &entry.account)
        .unwrap()
        .set_password(&stellar_agent_core::profile::owner_key::encode_owner_public_key(&owner_key))
        .unwrap();
    let digest = signature::digest(&canonical_bytes(body).unwrap());
    let signed = format!(
        "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
        stellar_strkey::ed25519::PublicKey(owner_key),
        hex::encode(signature::sign(&digest, &owner)),
    );
    let directory = stellar_agent_core::profile::schema::default_policy_dir().unwrap();
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join(format!("{name}.toml"));
    std::fs::write(&path, signed).unwrap();
    (path, owner_key)
}

#[cfg(feature = "mainnet-write")]
pub(crate) fn last_rendered_raw() -> String {
    crate::common::render::take_rendered_raw_for_test()
        .pop()
        .expect("the command printed an envelope")
}

#[cfg(feature = "mainnet-write")]
pub(crate) fn normalize_request_id(text: &str) -> String {
    let value: Value = serde_json::from_str(text.trim_end()).unwrap();
    let id = value["request_id"].as_str().unwrap();
    assert_eq!(uuid::Uuid::parse_str(id).unwrap().get_version_num(), 4);
    text.replace(id, "REQUEST_ID")
}

/// Account entry XDR with the fields a witness compares set explicitly.
pub(crate) fn account_xdr(account: &str, seq: i64, flags: u32, home_domain: &str) -> String {
    use stellar_xdr::{
        AccountEntry, AccountEntryExt, AccountId, LedgerEntryData, Limits, PublicKey,
        SequenceNumber, Thresholds, Uint256, WriteXdr,
    };
    let pk = stellar_strkey::ed25519::PublicKey::from_string(account).unwrap();
    LedgerEntryData::Account(AccountEntry {
        account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk.0))),
        balance: ACCOUNT_BALANCE_STROOPS,
        seq_num: SequenceNumber(seq),
        num_sub_entries: 0,
        inflation_dest: None,
        flags,
        home_domain: home_domain.as_bytes().to_vec().try_into().unwrap(),
        thresholds: Thresholds([1, 0, 0, 0]),
        signers: vec![].try_into().unwrap(),
        ext: AccountEntryExt::V0,
    })
    .to_xdr_base64(Limits::none())
    .unwrap()
}

/// The ledger key of `account`'s account entry.
pub(crate) fn account_key(account: &str) -> String {
    account_ledger_key_xdr(account)
}

/// Trustline `(key, entry)` XDR of `account` for `code:issuer`.
pub(crate) fn trustline_xdr(
    account: &str,
    code: &str,
    issuer: &str,
    balance: i64,
    limit: i64,
    flags: u32,
) -> (String, String) {
    use stellar_xdr::{
        AccountId, AlphaNum4, AssetCode4, LedgerEntryData, LedgerKey, LedgerKeyTrustLine, Limits,
        PublicKey, TrustLineAsset, TrustLineEntry, TrustLineEntryExt, Uint256, WriteXdr,
    };
    let id = |g: &str| {
        AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            stellar_strkey::ed25519::PublicKey::from_string(g)
                .unwrap()
                .0,
        )))
    };
    let mut bytes = [0u8; 4];
    bytes[..code.len()].copy_from_slice(code.as_bytes());
    let asset = TrustLineAsset::CreditAlphanum4(AlphaNum4 {
        asset_code: AssetCode4(bytes),
        issuer: id(issuer),
    });
    let key = LedgerKey::Trustline(LedgerKeyTrustLine {
        account_id: id(account),
        asset: asset.clone(),
    });
    let entry = LedgerEntryData::Trustline(TrustLineEntry {
        account_id: id(account),
        asset,
        balance,
        limit,
        flags,
        ext: TrustLineEntryExt::V0,
    });
    (
        key.to_xdr_base64(Limits::none()).unwrap(),
        entry.to_xdr_base64(Limits::none()).unwrap(),
    )
}

/// The `config.memo_required = "1"` data entry `(key, entry)` of `account`.
pub(crate) fn memo_required_xdr(account: &str) -> (String, String) {
    use stellar_xdr::{
        AccountId, DataEntry, DataEntryExt, LedgerEntryData, LedgerKey, LedgerKeyData, Limits,
        PublicKey, String64, StringM, Uint256, WriteXdr,
    };
    let id = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
        stellar_strkey::ed25519::PublicKey::from_string(account)
            .unwrap()
            .0,
    )));
    let name: String64 = StringM::<64>::try_from(b"config.memo_required".to_vec())
        .unwrap()
        .into();
    let key = LedgerKey::Data(LedgerKeyData {
        account_id: id.clone(),
        data_name: name.clone(),
    });
    let entry = LedgerEntryData::Data(DataEntry {
        account_id: id,
        data_name: name,
        data_value: b"1".to_vec().try_into().unwrap(),
        ext: DataEntryExt::V0,
    });
    (
        key.to_xdr_base64(Limits::none()).unwrap(),
        entry.to_xdr_base64(Limits::none()).unwrap(),
    )
}

/// A threshold table holding `threshold` base units for `asset`.
pub(crate) fn thresholds(
    asset: &str,
    threshold: i128,
) -> stellar_agent_core::cross_check::CrossCheckThresholds {
    stellar_agent_core::cross_check::CrossCheckThresholds::new(
        [(
            stellar_agent_core::asset_id::CanonicalAsset::parse_threshold_key(asset).unwrap(),
            threshold,
        )]
        .into_iter()
        .collect(),
    )
    .unwrap()
}

/// Mounts, ahead of `server`'s other answers, an HTTP 503 for a
/// `getLedgerEntries` request whose only key is `key`.
pub(crate) async fn fail_read_of(server: &MockServer, key: &str) {
    Mock::given(method("POST"))
        .and(wiremock::matchers::body_partial_json(json!({
            "method": "getLedgerEntries", "params": {"keys": [key]}
        })))
        .respond_with(ResponseTemplate::new(503))
        .with_priority(1)
        .mount(server)
        .await;
}

/// The credential [`credential_primary`] configures for the primary endpoint.
pub(crate) const PRIMARY_CREDENTIAL: &str = "Bearer cli-rpc-credential-0123456789";

/// The part of [`PRIMARY_CREDENTIAL`] that names the secret.
pub(crate) const PRIMARY_CREDENTIAL_TOKEN: &str = "cli-rpc-credential-0123456789";

/// Names a keyring credential with a header placement for `profile`'s primary
/// endpoint and stores [`PRIMARY_CREDENTIAL`] there in the installed mock
/// keyring store.
pub(crate) fn credential_primary(profile: &mut Profile) {
    use stellar_agent_core::profile::schema::{
        KeyringEntryRef, PrimaryProviderRecord, Providers, RpcCredentialPlacement,
    };
    let entry = KeyringEntryRef::new("stellar-agent-rpc-cli-test", "primary");
    profile
        .providers
        .get_or_insert_with(Providers::default)
        .primary = Some(
        PrimaryProviderRecord::new("Primary RPC", "127.0.0.1").with_credential(
            entry.clone(),
            RpcCredentialPlacement::Header {
                name: "X-API-Key".to_owned(),
            },
        ),
    );
    keyring_core::Entry::new(&entry.service, &entry.account)
        .unwrap()
        .set_password(PRIMARY_CREDENTIAL)
        .unwrap();
}

/// Answers with a JSON-RPC error object whose `message` is the given server
/// text, under the request's own id.
struct RpcErrorText(String);

impl Respond for RpcErrorText {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let id = serde_json::from_slice::<Value>(&request.body)
            .ok()
            .and_then(|body| body.get("id").cloned())
            .unwrap_or_else(|| json!(1));
        ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32000, "message": self.0},
        }))
    }
}

/// Mounts, ahead of `server`'s other answers, a JSON-RPC error object whose
/// `message` is `text` for a `getLedgerEntries` request whose only key is
/// `key`.
pub(crate) async fn fail_read_of_with_text(server: &MockServer, key: &str, text: String) {
    Mock::given(method("POST"))
        .and(wiremock::matchers::body_partial_json(json!({
            "method": "getLedgerEntries", "params": {"keys": [key]}
        })))
        .respond_with(RpcErrorText(text))
        .with_priority(1)
        .mount(server)
        .await;
}

/// Runs the async test body that `make` returns on a fresh thread.
///
/// The thread has the [`crate::BODY_STACK_SIZE`] stack the binary gives a
/// command body. The body runs to completion on a current-thread Tokio
/// runtime of its own, with the IO and time drivers enabled. The call returns
/// once that thread ends.
///
/// The test harness gives a test thread the Rust default stack of 2 MiB. A
/// command body that fits the binary's stack can overflow that thread. The
/// body thread carries the calling thread's name, so a crash report names the
/// test. A panic in the body resumes on the calling thread, so the test
/// reports the original assertion.
pub(crate) fn on_body_stack<F>(make: impl FnOnce() -> F + Send + 'static)
where
    F: Future<Output = ()>,
{
    let mut builder = std::thread::Builder::new().stack_size(crate::BODY_STACK_SIZE);
    if let Some(name) = std::thread::current().name() {
        builder = builder.name(name.to_owned());
    }
    let thread = builder
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("test runtime")
                .block_on(make());
        })
        .expect("test body thread");
    thread
        .join()
        .unwrap_or_else(|payload| std::panic::resume_unwind(payload));
}

/// The profile name a witness test derives from its signer's variable.
pub(crate) fn profile_name_for(signer: &EnvSigner) -> String {
    signer.var.to_ascii_lowercase().replace('_', "-")
}

/// How many signing keys a call resolved, with its output.
pub(crate) async fn signers_resolved_by<F: Future>(call: F) -> (F::Output, usize) {
    let before = crate::common::signer_ceremony::signer_resolutions_on_this_thread();
    let output = call.await;
    let resolved = crate::common::signer_ceremony::signer_resolutions_on_this_thread() - before;
    (output, resolved)
}

/// The envelopes `server` was asked to send, base64.
pub(crate) async fn sent_envelopes(server: &MockServer) -> Vec<String> {
    use crate::common::classic_rows;
    classic_rows::sent_envelopes(&classic_rows::rpc_requests(server).await)
        .map(str::to_owned)
        .collect()
}

/// Whether `server` received a `sendTransaction`.
pub(crate) async fn sent(server: &MockServer) -> bool {
    methods(server).await.iter().any(|m| m == "sendTransaction")
}

/// How a test names a mainnet profile without `--profile`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ImplicitSource {
    /// `STELLAR_AGENT_PROFILE` names the profile.
    Env,
    /// Neither the flag nor the variable names a profile, so the name is
    /// `default`.
    Default,
}

/// The isolation of an implicit mainnet selection: a temporary home and a
/// cleared `STELLAR_AGENT_PROFILE`, which the `Env` case sets to the
/// profile's name. Callers are `#[serial]`.
pub(crate) struct ImplicitSelection {
    /// The name the resolver selects.
    pub(crate) name: &'static str,
    _profile_var: stellar_agent_test_support::ProfileEnvVarGuard,
    _home: stellar_agent_test_support::StellarAgentHomeGuard,
    _dir: stellar_agent_test_support::sandbox::StateSandbox,
}

impl ImplicitSelection {
    /// Sets up the selection of `source`.
    #[allow(
        unsafe_code,
        reason = "test-only process environment mutation; serialised by #[serial]"
    )]
    pub(crate) fn new(source: ImplicitSource) -> Self {
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let profile_var = stellar_agent_test_support::ProfileEnvVarGuard::cleared();
        let name = match source {
            ImplicitSource::Env => {
                // SAFETY: serialised by #[serial]; the guard restores the
                // variable when it drops.
                unsafe {
                    std::env::set_var("STELLAR_AGENT_PROFILE", "implicit-mainnet");
                }
                "implicit-mainnet"
            }
            ImplicitSource::Default => "default",
        };
        Self {
            name,
            _profile_var: profile_var,
            _home: home,
            _dir: dir,
        }
    }

    /// A loader answering every name with a mainnet profile of that name
    /// whose endpoint is `rpc_url`.
    pub(crate) fn loader(
        rpc_url: &str,
    ) -> impl Fn(&str) -> Result<Profile, ProfileLoadError> + use<> {
        let rpc_url = rpc_url.to_owned();
        move |name| {
            Ok(
                Profile::builder_mainnet_named(name, rpc_url.clone(), "s", "default", "n", "a")
                    .build(),
            )
        }
    }
}

/// A keyring initializer that succeeds and counts its calls in `calls`.
pub(crate) fn counting_initializer(
    calls: &std::rc::Rc<std::cell::Cell<usize>>,
) -> impl Fn() -> Result<(), stellar_agent_core::error::WalletError> + use<> {
    let calls = std::rc::Rc::clone(calls);
    move || {
        calls.set(calls.get() + 1);
        Ok(())
    }
}

/// Shared end-to-end fixture for CLI classic balance-floor refusal tests.
pub(crate) mod classic_floor_fixture {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use base64::Engine as _;
    use serde_json::{Value, json};
    use stellar_agent_core::{
        policy::v1::{
            PolicyStateStore,
            verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
        },
        profile::{
            caip2::TESTNET_PASSPHRASE,
            schema::{PolicyEngineKind, Profile, WalletConfig, default_approval_dir},
        },
        wallet::{DEFAULT_TTL_SECONDS, MlockRequired},
    };
    use stellar_agent_network::policy_state::PersistedWindowStore;
    use stellar_agent_test_support::{
        StellarAgentHomeGuard, keyring_mock,
        sandbox::StateSandbox,
        signed_envelope::{get_network_result, send_transaction_hash_hex},
        xdr_fixtures::{account_entry_xdr_with_seq, account_ledger_key_xdr},
    };
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate, matchers::method};

    use super::{
        ACCOUNT_SEQUENCE, LEDGER_RANGE, health_result, ledger_close_now, ledgers_result, now_secs,
    };

    /// Which classic floor refusal a CLI verb test exercises.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum FloorCase {
        /// The endpoint reports unhealthy once the verb's account read has run,
        /// failing `read_floor_source` with `network.endpoint_not_ready`.
        ReadUnhealthy,
        /// The endpoint stays healthy and covered, and the source balance
        /// (`40_000_000`) sits below the signed floor (`50_000_000`), refusing
        /// with `account.floor_refused`.
        FloorRefused,
    }

    impl FloorCase {
        pub(crate) const ALL: [Self; 2] = [Self::ReadUnhealthy, Self::FloorRefused];

        pub(crate) const fn label(self) -> &'static str {
            match self {
                Self::ReadUnhealthy => "read-unhealthy",
                Self::FloorRefused => "floor-refused",
            }
        }

        pub(crate) const fn expected_code(self) -> &'static str {
            match self {
                Self::ReadUnhealthy => "network.endpoint_not_ready",
                Self::FloorRefused => "account.floor_refused",
            }
        }
    }

    /// Source native balance: above the 1 XLM protocol reserve, below the 5 XLM floor.
    pub(crate) const SOURCE_BALANCE_STROOPS: i64 = 40_000_000;
    /// Signed `balance_floor` minimum in stroops (5 XLM).
    const FLOOR_MIN_STROOPS: i64 = 50_000_000;

    /// Mock RPC responder for classic floor verb tests.
    #[derive(Clone)]
    struct FloorRpc {
        entries: Arc<Vec<(String, String)>>,
        case: FloorCase,
        ledger_reads: Arc<AtomicUsize>,
    }

    impl Respond for FloorRpc {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let method_name = body["method"].as_str().unwrap_or_default();
            let fees = json!({
                "max": "100", "min": "100", "mode": "100", "p10": "100", "p20": "100",
                "p30": "100", "p40": "100", "p50": "100", "p60": "100", "p70": "100",
                "p80": "100", "p90": "100", "p95": "100", "p99": "100",
                "transactionCount": "10", "ledgerCount": 5
            });
            let result = match method_name {
                "getNetwork" => get_network_result(TESTNET_PASSPHRASE),
                "getHealth" => {
                    let status = if self.case == FloorCase::ReadUnhealthy
                        && self.ledger_reads.load(Ordering::SeqCst) >= 1
                    {
                        "unhealthy"
                    } else {
                        "healthy"
                    };
                    health_result(status, now_secs(), LEDGER_RANGE)
                }
                "getLedgers" => ledgers_result(now_secs(), LEDGER_RANGE, None),
                "getFeeStats" => json!({
                    "sorobanInclusionFee": fees,
                    "inclusionFee": fees,
                    "latestLedger": 2000
                }),
                "getLedgerEntries" => {
                    self.ledger_reads.fetch_add(1, Ordering::SeqCst);
                    let requested: Vec<&str> = body["params"]["keys"]
                        .as_array()
                        .map(|keys| keys.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    let entries: Vec<Value> = self
                        .entries
                        .iter()
                        .filter(|(key, _)| requested.contains(&key.as_str()))
                        .map(|(key, entry)| {
                            json!({
                                "key": key,
                                "xdr": entry,
                                "lastModifiedLedgerSeq": 1999
                            })
                        })
                        .collect();
                    json!({ "entries": entries, "latestLedger": 2000 })
                }
                "sendTransaction" => json!({
                    "hash": send_transaction_hash_hex(&body, TESTNET_PASSPHRASE),
                    "status": "PENDING",
                    "latestLedger": 2000,
                    "latestLedgerCloseTime": now_secs().to_string()
                }),
                "getTransaction" => json!({
                    "status": "SUCCESS",
                    "txHash": body["params"]["hash"],
                    "ledger": 2001,
                    "createdAt": ledger_close_now(),
                    "latestLedger": 2002,
                    "oldestLedger": 1
                }),
                other => panic!("unexpected RPC method {other}"),
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": result,
            }))
        }
    }

    /// Snapshot of every effect surface a refused verb must leave untouched.
    pub(crate) struct EffectSnapshot {
        signer_resolutions: usize,
        signing_reads: usize,
        audit: Option<Vec<u8>>,
        window: Option<Vec<u8>>,
        receipts: Option<Vec<u8>>,
        approvals: Option<Vec<u8>>,
        keyring: Vec<keyring_mock::KeyringMutation>,
        rpc_requests: usize,
    }

    /// Isolated Testnet profile, signed V2 floor policy, covered window store,
    /// audit chain key, signer hook, and recording mock RPC for one CLI verb run.
    pub(crate) struct CliFloorFixture {
        sandbox: StateSandbox,
        _home: StellarAgentHomeGuard,
        pub(crate) name: String,
        pub(crate) profile: Profile,
        pub(crate) rpc: MockServer,
        signing_reads: Arc<AtomicUsize>,
        mutations: keyring_mock::MutationLog,
    }

    impl CliFloorFixture {
        pub(crate) async fn new(
            name: String,
            source: &str,
            other_accounts: &[&str],
            extra_entries: Vec<(String, String)>,
            case: FloorCase,
            keyring_signer_seed: Option<[u8; 32]>,
        ) -> Self {
            let sandbox = StateSandbox::new().unwrap();
            let home = StellarAgentHomeGuard::new(sandbox.path());

            let signer_service = format!("cli-floor-signer-{name}");
            let signer_account = name.clone();
            let signing_reads = Arc::new(AtomicUsize::new(0));
            let reads = Arc::clone(&signing_reads);
            keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
                &signer_service,
                &signer_account,
                Arc::new(move || {
                    reads.fetch_add(1, Ordering::SeqCst);
                }),
            )])
            .unwrap();

            let mut entries = vec![(
                account_ledger_key_xdr(source),
                account_entry_xdr_with_seq(source, SOURCE_BALANCE_STROOPS, 0, ACCOUNT_SEQUENCE),
            )];
            for account in other_accounts {
                entries.push((
                    account_ledger_key_xdr(account),
                    account_entry_xdr_with_seq(account, 100_000_000_000, 0, ACCOUNT_SEQUENCE),
                ));
            }
            entries.extend(extra_entries);

            let rpc = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(FloorRpc {
                    entries: Arc::new(entries),
                    case,
                    ledger_reads: Arc::new(AtomicUsize::new(0)),
                })
                .mount(&rpc)
                .await;

            let mut wallet = WalletConfig::default();
            wallet.mlock_required = MlockRequired::Warn;
            wallet.unlock_ttl_seconds = DEFAULT_TTL_SECONDS;
            let profile = Profile::builder_testnet_named(
                &name,
                &signer_service,
                &signer_account,
                "cli-floor-nonce",
                &name,
            )
            .policy_engine(PolicyEngineKind::V1)
            .wallet(wallet)
            .rpc_url(rpc.uri())
            .audit_log_path(sandbox.path().join("audit.jsonl"))
            .build();

            // Seed a working audit chain key so bypassing a floor refusal reaches
            // audit + signing + RPC send instead of failing early on audit setup.
            keyring_core::Entry::new(
                &profile.audit_log_hash_chain_key_id.service,
                &profile.audit_log_hash_chain_key_id.account,
            )
            .unwrap()
            .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x3a; 32]))
            .unwrap();

            if let Some(seed) = keyring_signer_seed {
                keyring_core::Entry::new(
                    &profile.mcp_signer_default.service,
                    &profile.mcp_signer_default.account,
                )
                .unwrap()
                .set_password(
                    stellar_strkey::ed25519::PrivateKey(seed)
                        .as_unredacted()
                        .to_string()
                        .as_str(),
                )
                .unwrap();
                crate::common::identity_fixture::store_signer_identity_of_seed(
                    &name, &profile, seed,
                );
            }

            let policy_body = format!(
                "version = 2\nscope = \"profile:{name}\"\nsequence = 1\n\n\
                 [[rules]]\nmatch = {{ tool = \"*\", chain = \"stellar:testnet\" }}\n\
                 criteria = [{{ kind = \"balance_floor\", min_stroops = \"{FLOOR_MIN_STROOPS}\" }}]\n\
                 decision = \"allow\"\n"
            );
            let (policy_path, owner_key) =
                super::install_signed_policy(&profile, &name, &policy_body);

            // Pre-advance the pin and seed covered window/ledger state so the verb
            // run itself must produce zero keyring or file mutations on refusal.
            let store = PersistedWindowStore::for_profile(&name);
            if let Some(parent) = store.path().parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            load_verified_policy(
                &PolicyLoad {
                    path: &policy_path,
                    profile: &profile,
                    profile_name: &name,
                    owner_pubkey: &owner_key,
                    owner_source: OwnerKeySource::Keyring,
                    window_path: store.path(),
                },
                PolicyStateStore::new(),
                PinMode::Advance,
            )
            .unwrap();
            let now = stellar_agent_network::clock::now_ms().unwrap();
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(now - 600_000);
            store.record_and_persist(&profile, &[]).unwrap();
            drop(_clock);

            let mutations = keyring_mock::record_mutations().unwrap();
            Self {
                sandbox,
                _home: home,
                name,
                profile,
                rpc,
                signing_reads,
                mutations,
            }
        }

        pub(crate) async fn snapshot(&self) -> EffectSnapshot {
            let store = PersistedWindowStore::for_profile(&self.name);
            EffectSnapshot {
                signer_resolutions:
                    crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
                signing_reads: self.signing_reads.load(Ordering::SeqCst),
                audit: std::fs::read(&self.profile.audit_log_path).ok(),
                window: std::fs::read(store.path()).ok(),
                receipts: std::fs::read(
                    self.sandbox
                        .path()
                        .join("receipts")
                        .join(format!("{}.json", self.name)),
                )
                .ok(),
                approvals: std::fs::read(
                    default_approval_dir()
                        .unwrap()
                        .join(format!("{}.toml", self.name)),
                )
                .ok(),
                keyring: self.mutations.mutations(),
                rpc_requests: self.rpc.received_requests().await.unwrap().len(),
            }
        }

        pub(crate) async fn assert_zero_effects(&self, before: &EffectSnapshot) {
            let after = self.snapshot().await;
            assert_eq!(
                after.signer_resolutions, before.signer_resolutions,
                "floor refusal must not resolve any signer"
            );
            assert_eq!(
                after.signing_reads, before.signing_reads,
                "floor refusal must not read any keyring signing key"
            );
            assert_eq!(
                after.audit, before.audit,
                "floor refusal must not append to the audit log"
            );
            assert_eq!(
                after.window, before.window,
                "floor refusal must leave window and ledger state bytes unchanged"
            );
            assert_eq!(
                after.receipts, before.receipts,
                "floor refusal must leave receipt state bytes unchanged"
            );
            assert_eq!(
                after.approvals, before.approvals,
                "floor refusal must leave approval state bytes unchanged"
            );
            assert_eq!(
                after.keyring, before.keyring,
                "floor refusal must not write to the keyring"
            );
            let requests = self.rpc.received_requests().await.unwrap();
            let mut saw_health = false;
            for request in &requests[before.rpc_requests..] {
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                let rpc_method = body["method"].as_str().unwrap_or_default();
                if rpc_method == "getHealth" {
                    saw_health = true;
                }
                assert!(
                    matches!(
                        rpc_method,
                        "getNetwork"
                            | "getHealth"
                            | "getLedgers"
                            | "getFeeStats"
                            | "getLedgerEntries"
                    ),
                    "floor refusal must perform RPC reads only, saw {rpc_method}: {body}"
                );
            }
            assert!(
                saw_health,
                "floor refusal must have reached the classic floor readiness check"
            );
        }
    }
}

mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::on_body_stack;

    /// Fills 4 MiB of the calling thread's stack: more than the 2 MiB a test
    /// thread has, less than [`crate::BODY_STACK_SIZE`].
    #[inline(never)]
    fn fill_stack() {
        let bytes = [0x5a_u8; 4 * 1024 * 1024];
        std::hint::black_box(&bytes);
    }

    #[test]
    fn on_body_stack_runs_the_body_with_the_binary_stack_and_runtime_drivers() {
        let ran = std::sync::Arc::new(AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&ran);
        let caller = std::thread::current().id();
        on_body_stack(move || async move {
            assert_ne!(std::thread::current().id(), caller, "a thread of its own");
            assert_eq!(
                tokio::runtime::Handle::current().runtime_flavor(),
                tokio::runtime::RuntimeFlavor::CurrentThread
            );
            fill_stack();
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            assert!(listener.local_addr().unwrap().ip().is_loopback());
            flag.store(true, Ordering::SeqCst);
        });
        assert!(ran.load(Ordering::SeqCst), "the body ran to completion");
    }

    #[test]
    fn on_body_stack_names_the_body_thread_after_the_calling_thread() {
        let caller = std::thread::current().name().map(str::to_owned);
        assert!(caller.is_some(), "the harness names a test thread");
        on_body_stack(move || async move {
            assert_eq!(std::thread::current().name(), caller.as_deref());
        });
        std::thread::spawn(|| {
            on_body_stack(|| async {
                assert_eq!(std::thread::current().name(), None);
            });
        })
        .join()
        .unwrap();
    }

    #[test]
    fn on_body_stack_resumes_a_body_panic_on_the_calling_thread() {
        let payload = std::panic::catch_unwind(|| {
            on_body_stack(|| async { panic!("the original assertion") });
        })
        .expect_err("the body panic reaches the caller");
        assert_eq!(
            payload.downcast_ref::<&str>(),
            Some(&"the original assertion")
        );
    }
}
