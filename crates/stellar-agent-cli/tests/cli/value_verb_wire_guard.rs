//! Exact JSON wire text of the four value verbs on testnet, run through the
//! `stellar-agent` binary without a business id.
//!
//! Wire cases provision isolated data roots with signed policies on testnet.
//! [`ClassicLedger`] serves reads and records submissions.
//! Success and refusal fixtures compare whole stdout, including key order.
//! Refusal cases assert that no signature or submission occurs.
//! [`normalize`] masks the request id, which varies between invocations.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use std::sync::Arc;

use serde_json::Value;
use serial_test::serial;
use stellar_agent_core::policy::v1::criteria::state_store::POLICY_NOW_ENV;
use stellar_agent_core::profile::halt;
use stellar_agent_core::profile::receipt::default_receipts_dir;
use stellar_agent_core::profile::schema::{
    default_approval_dir, default_policy_window_state_path_for,
};
use stellar_agent_headless_keyring::{crypto::ProtectionMode, store::HeadlessStore};
use stellar_agent_network::clock::AUTHORIZATION_NOW_ENV;
use stellar_agent_network::policy_state::PersistedWindowStore;
use stellar_agent_test_support::window_file::body_without_coverage;
use stellar_agent_test_support::xdr_fixtures::{
    account_entry_xdr, account_ledger_key_xdr, trustline_entry_xdr, trustline_ledger_key_xdr,
};
use stellar_agent_test_support::{StellarAgentHomeGuard, keyring_mock::DefaultStoreGuard};
use stellar_xdr::{
    AccountId, Asset, ClaimPredicate, ClaimableBalanceEntry, ClaimableBalanceEntryExt,
    ClaimableBalanceId, Claimant, ClaimantV0, Hash, LedgerEntryData, LedgerKey,
    LedgerKeyClaimableBalance, Limits, PublicKey, Uint256, WriteXdr as _,
};

use super::output_failure_exit_code::assert_output_failure;
use crate::classic_ledger::{ACCOUNT_BALANCE, ClassicLedger, now_unix};
use crate::v1_ceremony::{IsolatedHome, Keypair, policy_document, policy_rule};

const SIGNER_SEED: [u8; 32] = [0x14; 32];
const OWNER_SEED: [u8; 32] = [0x24; 32];
const ISSUER_SEED: [u8; 32] = [0x34; 32];

/// The variable the value verbs read the signer secret from.
const SIGNER_ENV: &str = "VALUE_VERB_GUARD_SIGNER_SECRET";

const COUNT_SIGNS_ENV: &str = "STELLAR_AGENT_TEST_COUNT_SIGNS";

// Past the unexported 300 s native-coverage establishment allowance so an observation now is covered.
const NATIVE_OBSERVATION_COVERAGE_BACKDATE_MS: u64 = 310_000;

// 1 ms past MAX_OBSERVATION_AGE_MS so the staleness threshold rejects the observation.
const STALE_OBSERVATION_AGE_MS: u64 =
    stellar_agent_core::policy::v1::criteria::balance_floor::MAX_OBSERVATION_AGE_MS + 1;

/// The payment destination, funded on the mock ledger.
const DESTINATION: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

/// The account `accounts create` opens; the mock ledger does not hold it.
const NEW_ACCOUNT: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

/// The hash of the claimable balance the mock holds.
const BALANCE_ID_HEX64: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

const PROFILE: &str = "value-verb-guard";

/// A value verb the guard pins.
#[derive(Clone, Copy)]
enum Verb {
    Pay,
    Claim,
    Trustline,
    Create,
}

impl Verb {
    fn tool(self) -> &'static str {
        match self {
            Self::Pay => "stellar_pay",
            Self::Claim => "stellar_claim",
            Self::Trustline => "stellar_trustline",
            Self::Create => "stellar_create_account",
        }
    }

    fn expected(self) -> &'static str {
        match self {
            Self::Pay => include_str!("value_verb_wire_guard/pay.json"),
            Self::Claim => include_str!("value_verb_wire_guard/claim.json"),
            Self::Trustline => include_str!("value_verb_wire_guard/trustline.json"),
            Self::Create => include_str!("value_verb_wire_guard/create.json"),
        }
    }

    /// The verb's arguments before the profile and output flags.
    fn args(self, signer: &str, issuer: &str) -> Vec<String> {
        let owned = |items: &[&str]| items.iter().map(|item| (*item).to_owned()).collect();
        match self {
            Self::Pay => owned(&[
                "pay",
                DESTINATION,
                "1 XLM",
                "--source",
                signer,
                "--secret-env",
                SIGNER_ENV,
                "--output",
                "json",
            ]),
            Self::Claim => owned(&[
                "claim",
                BALANCE_ID_HEX64,
                "--source",
                signer,
                "--secret-env",
                SIGNER_ENV,
                "--output",
                "json",
            ]),
            Self::Trustline => vec![
                "trustline".to_owned(),
                "--from".to_owned(),
                signer.to_owned(),
                "--asset".to_owned(),
                format!("USD:{issuer}"),
            ],
            Self::Create => owned(&[
                "accounts",
                "create",
                NEW_ACCOUNT,
                "--sponsor",
                signer,
                "--starting-balance",
                "2 XLM",
                "--secret-env",
                SIGNER_ENV,
                "--output",
                "json",
            ]),
        }
    }
}

/// The ledger key and entry of an unconditional 10 XLM native claimable
/// balance with id [`BALANCE_ID_HEX64`] whose one claimant is `claimant`.
fn claimable_entry(claimant: &str) -> (String, String) {
    let balance_id = ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([0xcd; 32]));
    let key = LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
        balance_id: balance_id.clone(),
    })
    .to_xdr_base64(Limits::none())
    .unwrap();
    let destination = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
        stellar_strkey::ed25519::PublicKey::from_string(claimant)
            .unwrap()
            .0,
    )));
    let entry = LedgerEntryData::ClaimableBalance(ClaimableBalanceEntry {
        balance_id,
        claimants: vec![Claimant::ClaimantTypeV0(ClaimantV0 {
            destination,
            predicate: ClaimPredicate::Unconditional,
        })]
        .try_into()
        .unwrap(),
        asset: Asset::Native,
        amount: 100_000_000,
        ext: ClaimableBalanceEntryExt::V0,
    })
    .to_xdr_base64(Limits::none())
    .unwrap();
    (key, entry)
}

/// A home with an enabled policy for `verb`, the endpoint it uses and the
/// arguments of one run.
async fn provisioned(
    verb: Verb,
) -> (
    IsolatedHome,
    ClassicLedger,
    wiremock::MockServer,
    Vec<String>,
) {
    let signer = Keypair::from_seed(SIGNER_SEED);
    let owner = Keypair::from_seed(OWNER_SEED);
    let issuer = Keypair::from_seed(ISSUER_SEED);
    let ledger = ClassicLedger::new(
        &[signer.public(), DESTINATION, issuer.public()],
        &[claimable_entry(signer.public())],
    );
    let rpc = ledger.serve().await;
    let home = IsolatedHome::new();
    home.provision_v1_profile(
        PROFILE,
        &["--rpc-url", &rpc.uri()],
        &signer,
        &owner,
        &policy_document(
            PROFILE,
            &[policy_rule(verb.tool(), "stellar:testnet", "[]", "allow")],
        ),
    );
    let mut args = verb.args(signer.public(), issuer.public());
    args.extend(["--profile".to_owned(), PROFILE.to_owned()]);
    (home, ledger, rpc, args)
}

/// Masks the one value that varies between invocations: the generated
/// correlation id. The signer keys are fixed and a testnet envelope carries
/// no time bound, so the envelope and its hash are stable.
fn normalize(text: &str) -> String {
    let value: Value = serde_json::from_str(text.trim_end()).unwrap();
    let id = value["request_id"].as_str().unwrap();
    assert_eq!(uuid::Uuid::parse_str(id).unwrap().get_version_num(), 4);
    text.replace(id, "REQUEST_ID")
}

async fn check(verb: Verb) {
    let signer = Keypair::from_seed(SIGNER_SEED);
    let (home, ledger, _rpc, args) = provisioned(verb).await;
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let run = home.run(
        &argv,
        &[(SIGNER_ENV, signer.secret()), (COUNT_SIGNS_ENV, "1")],
    );
    assert_eq!(run.code, 0, "{} stderr={}", run.stdout, run.stderr);
    assert_eq!(home.sign_requests(), 1, "the transaction is signed once");
    assert_eq!(ledger.sends(), 1, "the transaction is sent once");
    let actual = normalize(&run.stdout);
    assert_eq!(actual, verb.expected(), "{actual}");
}

/// A sent transaction whose table line cannot be written exits `1` and names
/// the output failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sent_transaction_without_a_written_line_exits_one() {
    let signer = Keypair::from_seed(SIGNER_SEED);
    for verb in [Verb::Pay, Verb::Create] {
        let (home, ledger, _rpc, mut args) = provisioned(verb).await;
        let format = args.iter_mut().find(|arg| *arg == "json").unwrap();
        *format = "table".to_owned();
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        assert_output_failure(home.command(&argv).env(SIGNER_ENV, signer.secret()));
        assert_eq!(ledger.sends(), 1, "the transaction is sent once");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pay_wire_text() {
    check(Verb::Pay).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claim_wire_text() {
    check(Verb::Claim).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trustline_wire_text() {
    check(Verb::Trustline).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_account_wire_text() {
    check(Verb::Create).await;
}

#[derive(Clone, Copy)]
enum PayRefusal {
    TotalBudgetExhausted,
    UnlistedBudgetExceeded,
    MemoBindingMismatch,
    AccountFloorRefused,
    AccountUnread,
    AccountStale,
}

impl PayRefusal {
    fn expected(self) -> &'static str {
        match self {
            Self::TotalBudgetExhausted => {
                include_str!("value_verb_wire_guard/pay_total_budget_exhausted.json")
            }
            Self::UnlistedBudgetExceeded => {
                include_str!("value_verb_wire_guard/pay_unlisted_budget_exceeded.json")
            }
            Self::MemoBindingMismatch => {
                include_str!("value_verb_wire_guard/pay_memo_binding_mismatch.json")
            }
            Self::AccountFloorRefused => {
                include_str!("value_verb_wire_guard/pay_account_floor_refused.json")
            }
            Self::AccountUnread => include_str!("value_verb_wire_guard/pay_account_unread.json"),
            Self::AccountStale => include_str!("value_verb_wire_guard/pay_account_stale.json"),
        }
    }

    fn criteria(self) -> String {
        match self {
            Self::TotalBudgetExhausted => {
                r#"[{ kind = "total_budget", asset = "native", max_stroops = "5000000" }]"#.to_owned()
            }
            Self::UnlistedBudgetExceeded => r#"[{ kind = "counterparty_allowlist", kinds = ["G_ACCOUNT"], allowlist = [], unlisted = { mode = "budget", asset = "native", per_tx_stroops = "5000000", per_period_stroops = "20000000", window = "1d" } }]"#.to_owned(),
            Self::MemoBindingMismatch => format!(
                r#"[{{"kind" = "memo_binding", "bindings" = [{{"destination" = "{DESTINATION}", "kind" = "id", "value" = "42"}}] }}]"#
            ),
            Self::AccountFloorRefused => {
                format!(r#"[{{"kind" = "balance_floor", "min_stroops" = "{ACCOUNT_BALANCE}"}}]"#)
            }
            Self::AccountUnread | Self::AccountStale => {
                r#"[{ kind = "balance_floor", min_stroops = "1" }]"#.to_owned()
            }
        }
    }

    fn covers_native_history(self) -> bool {
        matches!(self, Self::AccountFloorRefused | Self::AccountStale)
    }

    fn stale_observation(self) -> bool {
        matches!(self, Self::AccountStale)
    }
}

fn v2_policy_document(profile: &str, rules: &[String]) -> String {
    let mut document = format!("version = 2\nscope = \"profile:{profile}\"\nsequence = 1\n");
    for rule in rules {
        document.push('\n');
        document.push_str(rule);
    }
    document
}

fn with_home_store<T>(home: &IsolatedHome, f: impl FnOnce() -> T) -> T {
    let _home_guard = StellarAgentHomeGuard::new(home.path());
    let store: Arc<keyring_core::CredentialStore> = Arc::new(HeadlessStore::new(
        home.keyring_path(),
        ProtectionMode::EnvKey(Arc::new(zeroize::Zeroizing::new(home.headless_key()))),
    ));
    let _store_guard = DefaultStoreGuard::install(store);
    f()
}

/// Marks the native coverage of the profile long enough before `now_ms`, the
/// instant of the child and of the ledger.
fn cover_native_history(home: &IsolatedHome, now_ms: u64) {
    with_home_store(home, || {
        let profile = home.load_profile(PROFILE);
        let _clock = stellar_agent_network::clock::set_now_ms_for_test(
            now_ms - NATIVE_OBSERVATION_COVERAGE_BACKDATE_MS,
        );
        PersistedWindowStore::for_profile(PROFILE)
            .record_and_persist(&profile, &[])
            .unwrap();
    });
}

fn assert_refusal_wrote_nothing(
    home: &IsolatedHome,
    ledger: &ClassicLedger,
    window_path: &std::path::Path,
    window_before: Option<&[u8]>,
    marked: bool,
) {
    assert_eq!(home.sign_requests(), 0);
    assert_eq!(ledger.sends(), 0);
    assert!(home.audit_rows(PROFILE, "value_action_pending").is_empty());
    let window = std::fs::read(window_path).ok();
    if marked {
        assert_eq!(window_before, None);
        let mut body = body_without_coverage(&window.unwrap());
        body["chain_scope"].take();
        assert_eq!(
            body,
            serde_json::json!({"chain_scope": null, "entries": []}),
            "the first refusal writes the coverage marker and nothing else"
        );
    } else {
        assert_eq!(window.as_deref(), window_before);
    }
    with_home_store(home, || {
        let approval_path = default_approval_dir()
            .unwrap()
            .join(format!("{PROFILE}.toml"));
        assert!(
            !approval_path.exists(),
            "unexpected approval store file at {}",
            approval_path.display()
        );
        let receipt_path = default_receipts_dir()
            .unwrap()
            .join(format!("{PROFILE}.json"));
        assert!(
            !receipt_path.exists(),
            "unexpected receipt store file at {}",
            receipt_path.display()
        );
        let profile = home.load_profile(PROFILE);
        assert!(
            PersistedWindowStore::for_profile(PROFILE)
                .pending_reservations(&profile)
                .unwrap()
                .is_empty()
        );
    });
}

/// `text`, whose message ends with the advice of a refusal that `marked` the
/// window.
fn with_retry_hint(text: &str, marked: bool) -> String {
    if marked {
        text.replace(
            "of the account balance",
            "of the account balance; repeat the operation after about 310 seconds",
        )
    } else {
        text.to_owned()
    }
}

/// How far the fixed authorization clock of the unread case is behind the host.
/// A child that ignores the variable then names another wait. The lag is well
/// below the age at which a balance reading becomes stale.
const AUTHORIZATION_CLOCK_LAG_SECS: u64 = 20;

async fn check_refusal(refusal: PayRefusal) {
    let marked = matches!(refusal, PayRefusal::AccountUnread);
    // The authorization clock of the child and the close time of the ledger are
    // one instant.
    let close_secs = if marked {
        now_unix() - AUTHORIZATION_CLOCK_LAG_SECS
    } else {
        now_unix()
    };
    let signer = Keypair::from_seed(SIGNER_SEED);
    let owner = Keypair::from_seed(OWNER_SEED);
    let issuer = Keypair::from_seed(ISSUER_SEED);
    let ledger = ClassicLedger::new(
        &[signer.public(), DESTINATION, issuer.public()],
        &[claimable_entry(signer.public())],
    )
    .closed_at(close_secs);
    let rpc = ledger.serve().await;
    let home = IsolatedHome::new();
    let document = v2_policy_document(
        PROFILE,
        &[policy_rule(
            Verb::Pay.tool(),
            "stellar:testnet",
            &refusal.criteria(),
            "allow",
        )],
    );
    home.provision_v1_profile(
        PROFILE,
        &["--rpc-url", &rpc.uri()],
        &signer,
        &owner,
        &document,
    );
    if refusal.covers_native_history() {
        cover_native_history(&home, close_secs * 1_000);
    }
    let (window_path, window_before) = with_home_store(&home, || {
        let path = default_policy_window_state_path_for(PROFILE);
        let before = std::fs::read(&path).ok();
        (path, before)
    });
    let mut args = Verb::Pay.args(signer.public(), issuer.public());
    args.extend(["--profile".to_owned(), PROFILE.to_owned()]);
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let now_ms = (close_secs * 1_000).to_string();
    let stale_now = (close_secs * 1_000 + STALE_OBSERVATION_AGE_MS).to_string();
    let mut envs = vec![
        (SIGNER_ENV, signer.secret()),
        (COUNT_SIGNS_ENV, "1"),
        (AUTHORIZATION_NOW_ENV, now_ms.as_str()),
    ];
    if refusal.stale_observation() {
        envs.push((POLICY_NOW_ENV, stale_now.as_str()));
    }
    let run = home.run(&argv, &envs);
    assert_eq!(run.code, 1, "{} stderr={}", run.stdout, run.stderr);
    let actual = normalize(&run.stdout);
    assert_eq!(
        actual,
        with_retry_hint(refusal.expected(), marked),
        "{actual}"
    );
    assert_refusal_wrote_nothing(
        &home,
        &ledger,
        &window_path,
        window_before.as_deref(),
        marked,
    );
    if matches!(&refusal, PayRefusal::UnlistedBudgetExceeded) {
        // A denied payment issued no approval nonce. Confirmation cannot
        // create authority for it, and retrying still applies the budget.
        let confirmation = home.run(
            &[
                "approve",
                "--id",
                "denied-unlisted-payment",
                "--profile",
                PROFILE,
                "--yes",
            ],
            &[(COUNT_SIGNS_ENV, "1")],
        );
        assert_eq!(confirmation.code, 1, "{}", confirmation.stdout);
        let response: Value = serde_json::from_str(&confirmation.stdout).unwrap();
        assert_eq!(response["error"]["code"], "approval.not_found");
        assert!(response.get("data").is_none());
        let retried = home.run(&argv, &envs);
        assert_eq!(retried.code, 1, "{}", retried.stdout);
        assert_eq!(normalize(&retried.stdout), refusal.expected());
        assert_refusal_wrote_nothing(
            &home,
            &ledger,
            &window_path,
            window_before.as_deref(),
            false,
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn pay_total_budget_exhausted_wire_text() {
    check_refusal(PayRefusal::TotalBudgetExhausted).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn pay_unlisted_budget_exceeded_wire_text() {
    check_refusal(PayRefusal::UnlistedBudgetExceeded).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn pay_memo_binding_mismatch_wire_text() {
    check_refusal(PayRefusal::MemoBindingMismatch).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn pay_account_floor_refused_wire_text() {
    check_refusal(PayRefusal::AccountFloorRefused).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn pay_account_unread_wire_text() {
    check_refusal(PayRefusal::AccountUnread).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn pay_account_stale_wire_text() {
    check_refusal(PayRefusal::AccountStale).await;
}

#[derive(Clone, Copy)]
enum FloorRoute {
    PayBuildOnly,
    PaySignOnly,
    PaySubmitOnly,
    Claim,
    ClaimBuildOnly,
    ClaimSignOnly,
    ClaimSubmitOnly,
    Trustline,
    Create,
}

#[derive(Clone, Copy)]
enum FloorKind {
    FloorRefused,
    Unread,
}

impl FloorRoute {
    fn tool(self) -> &'static str {
        match self {
            Self::PayBuildOnly => "stellar_pay",
            Self::PaySignOnly | Self::PaySubmitOnly => "stellar_pay_commit",
            Self::Claim | Self::ClaimBuildOnly => "stellar_claim",
            Self::ClaimSignOnly | Self::ClaimSubmitOnly => "stellar_claim_commit",
            Self::Trustline => "stellar_trustline",
            Self::Create => "stellar_create_account",
        }
    }

    fn expected(self, kind: FloorKind) -> &'static str {
        match (self, kind) {
            (
                Self::PayBuildOnly | Self::PaySignOnly | Self::PaySubmitOnly,
                FloorKind::FloorRefused,
            ) => include_str!("value_verb_wire_guard/pay_account_floor_refused.json"),
            (Self::PayBuildOnly | Self::PaySignOnly | Self::PaySubmitOnly, FloorKind::Unread) => {
                include_str!("value_verb_wire_guard/pay_account_unread.json")
            }
            (Self::Claim | Self::ClaimBuildOnly, FloorKind::FloorRefused) => {
                include_str!("value_verb_wire_guard/claim_account_floor_refused.json")
            }
            (Self::Claim | Self::ClaimBuildOnly, FloorKind::Unread) => {
                include_str!("value_verb_wire_guard/claim_account_unread.json")
            }
            (Self::ClaimSignOnly | Self::ClaimSubmitOnly, FloorKind::FloorRefused) => {
                include_str!("value_verb_wire_guard/staged_claim_account_floor_refused.json")
            }
            (Self::ClaimSignOnly | Self::ClaimSubmitOnly, FloorKind::Unread) => {
                include_str!("value_verb_wire_guard/staged_claim_account_unread.json")
            }
            (Self::Trustline, FloorKind::FloorRefused) => {
                include_str!("value_verb_wire_guard/trustline_account_floor_refused.json")
            }
            (Self::Trustline, FloorKind::Unread) => {
                include_str!("value_verb_wire_guard/trustline_account_unread.json")
            }
            (Self::Create, FloorKind::FloorRefused) => {
                include_str!("value_verb_wire_guard/create_account_floor_refused.json")
            }
            (Self::Create, FloorKind::Unread) => {
                include_str!("value_verb_wire_guard/create_account_unread.json")
            }
        }
    }
}

fn stage_pay_envelope(rpc_uri: &str, signer: &Keypair, owner: &Keypair, signed: bool) -> String {
    let setup = IsolatedHome::new();
    let doc = policy_document(
        PROFILE,
        &[
            policy_rule("stellar_pay", "stellar:testnet", "[]", "allow"),
            policy_rule("stellar_pay_commit", "stellar:testnet", "[]", "allow"),
        ],
    );
    setup.provision_v1_profile(PROFILE, &["--rpc-url", rpc_uri], signer, owner, &doc);
    let built = setup.run_ok(
        &[
            "pay",
            DESTINATION,
            "1 XLM",
            "--source",
            signer.public(),
            "--build-only",
            "--output",
            "json",
            "--profile",
            PROFILE,
        ],
        &[],
    );
    let unsigned = built["data"]["envelope_xdr"].as_str().unwrap().to_owned();
    if !signed {
        return unsigned;
    }
    let out = setup.run_ok(
        &[
            "pay",
            DESTINATION,
            "1 XLM",
            "--source",
            signer.public(),
            "--sign-only",
            &unsigned,
            "--secret-env",
            SIGNER_ENV,
            "--output",
            "json",
            "--profile",
            PROFILE,
        ],
        &[(SIGNER_ENV, signer.secret())],
    );
    out["data"]["envelope_xdr"].as_str().unwrap().to_owned()
}

fn stage_claim_envelope(rpc_uri: &str, signer: &Keypair, owner: &Keypair, signed: bool) -> String {
    let setup = IsolatedHome::new();
    let doc = policy_document(
        PROFILE,
        &[
            policy_rule("stellar_claim", "stellar:testnet", "[]", "allow"),
            policy_rule("stellar_claim_commit", "stellar:testnet", "[]", "allow"),
        ],
    );
    setup.provision_v1_profile(PROFILE, &["--rpc-url", rpc_uri], signer, owner, &doc);
    let built = setup.run_ok(
        &[
            "claim",
            BALANCE_ID_HEX64,
            "--source",
            signer.public(),
            "--build-only",
            "--output",
            "json",
            "--profile",
            PROFILE,
        ],
        &[],
    );
    let unsigned = built["data"]["envelope_xdr"].as_str().unwrap().to_owned();
    if !signed {
        return unsigned;
    }
    let out = setup.run_ok(
        &[
            "claim",
            BALANCE_ID_HEX64,
            "--source",
            signer.public(),
            "--sign-only",
            &unsigned,
            "--secret-env",
            SIGNER_ENV,
            "--output",
            "json",
            "--profile",
            PROFILE,
        ],
        &[(SIGNER_ENV, signer.secret())],
    );
    out["data"]["envelope_xdr"].as_str().unwrap().to_owned()
}

async fn check_route_floor(route: FloorRoute, kind: FloorKind) {
    // The clock of the child and the close time of the ledger are one instant.
    let close_secs = now_unix();
    let signer = Keypair::from_seed(SIGNER_SEED);
    let owner = Keypair::from_seed(OWNER_SEED);
    let issuer = Keypair::from_seed(ISSUER_SEED);
    let ledger = ClassicLedger::new(
        &[signer.public(), DESTINATION, issuer.public()],
        &[claimable_entry(signer.public())],
    )
    .closed_at(close_secs);
    let rpc = ledger.serve().await;
    let home = IsolatedHome::new();
    let criteria = match kind {
        FloorKind::FloorRefused => {
            format!(r#"[{{"kind" = "balance_floor", "min_stroops" = "{ACCOUNT_BALANCE}"}}]"#)
        }
        FloorKind::Unread => r#"[{ kind = "balance_floor", min_stroops = "1" }]"#.to_owned(),
    };
    let document = v2_policy_document(
        PROFILE,
        &[policy_rule(
            route.tool(),
            "stellar:testnet",
            &criteria,
            "allow",
        )],
    );
    home.provision_v1_profile(
        PROFILE,
        &["--rpc-url", &rpc.uri()],
        &signer,
        &owner,
        &document,
    );
    if matches!(kind, FloorKind::FloorRefused) {
        cover_native_history(&home, close_secs * 1_000);
    }
    let (window_path, window_before) = with_home_store(&home, || {
        let path = default_policy_window_state_path_for(PROFILE);
        let before = std::fs::read(&path).ok();
        (path, before)
    });
    let mut args = match route {
        FloorRoute::PayBuildOnly => vec![
            "pay".to_owned(),
            DESTINATION.to_owned(),
            "1 XLM".to_owned(),
            "--source".to_owned(),
            signer.public().to_owned(),
            "--build-only".to_owned(),
            "--output".to_owned(),
            "json".to_owned(),
        ],
        FloorRoute::PaySignOnly => {
            let xdr = stage_pay_envelope(&rpc.uri(), &signer, &owner, false);
            vec![
                "pay".to_owned(),
                DESTINATION.to_owned(),
                "1 XLM".to_owned(),
                "--source".to_owned(),
                signer.public().to_owned(),
                "--sign-only".to_owned(),
                xdr,
                "--secret-env".to_owned(),
                SIGNER_ENV.to_owned(),
                "--output".to_owned(),
                "json".to_owned(),
            ]
        }
        FloorRoute::PaySubmitOnly => {
            let xdr = stage_pay_envelope(&rpc.uri(), &signer, &owner, true);
            vec![
                "pay".to_owned(),
                DESTINATION.to_owned(),
                "1 XLM".to_owned(),
                "--source".to_owned(),
                signer.public().to_owned(),
                "--submit-only".to_owned(),
                xdr,
                "--output".to_owned(),
                "json".to_owned(),
            ]
        }
        FloorRoute::Claim => Verb::Claim.args(signer.public(), issuer.public()),
        FloorRoute::ClaimBuildOnly => vec![
            "claim".to_owned(),
            BALANCE_ID_HEX64.to_owned(),
            "--source".to_owned(),
            signer.public().to_owned(),
            "--build-only".to_owned(),
            "--output".to_owned(),
            "json".to_owned(),
        ],
        FloorRoute::ClaimSignOnly => {
            let xdr = stage_claim_envelope(&rpc.uri(), &signer, &owner, false);
            vec![
                "claim".to_owned(),
                BALANCE_ID_HEX64.to_owned(),
                "--source".to_owned(),
                signer.public().to_owned(),
                "--sign-only".to_owned(),
                xdr,
                "--secret-env".to_owned(),
                SIGNER_ENV.to_owned(),
                "--output".to_owned(),
                "json".to_owned(),
            ]
        }
        FloorRoute::ClaimSubmitOnly => {
            let xdr = stage_claim_envelope(&rpc.uri(), &signer, &owner, true);
            vec![
                "claim".to_owned(),
                BALANCE_ID_HEX64.to_owned(),
                "--source".to_owned(),
                signer.public().to_owned(),
                "--submit-only".to_owned(),
                xdr,
                "--output".to_owned(),
                "json".to_owned(),
            ]
        }
        FloorRoute::Trustline => Verb::Trustline.args(signer.public(), issuer.public()),
        FloorRoute::Create => Verb::Create.args(signer.public(), issuer.public()),
    };
    if matches!(route, FloorRoute::PayBuildOnly | FloorRoute::ClaimBuildOnly) {
        // A halted profile still builds, so the build reaches its floor read.
        halt::write_halt(home.path(), PROFILE, &halt::HaltMarker::now(None).unwrap()).unwrap();
    }
    args.extend(["--profile".to_owned(), PROFILE.to_owned()]);
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let run = home.run(
        &argv,
        &[
            (SIGNER_ENV, signer.secret()),
            (COUNT_SIGNS_ENV, "1"),
            (AUTHORIZATION_NOW_ENV, &(close_secs * 1_000).to_string()),
        ],
    );
    assert_eq!(run.code, 1, "{} stderr={}", run.stdout, run.stderr);
    let actual = normalize(&run.stdout);
    let marked = matches!(kind, FloorKind::Unread)
        && matches!(
            route,
            FloorRoute::Claim | FloorRoute::Trustline | FloorRoute::Create
        );
    assert_eq!(
        actual,
        with_retry_hint(route.expected(kind), marked),
        "{actual}"
    );
    assert_refusal_wrote_nothing(
        &home,
        &ledger,
        &window_path,
        window_before.as_deref(),
        marked,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn pay_sign_only_account_floor_refused_wire_text() {
    check_route_floor(FloorRoute::PaySignOnly, FloorKind::FloorRefused).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn pay_submit_only_account_floor_refused_wire_text() {
    check_route_floor(FloorRoute::PaySubmitOnly, FloorKind::FloorRefused).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn pay_sign_only_account_unread_wire_text() {
    check_route_floor(FloorRoute::PaySignOnly, FloorKind::Unread).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn claim_account_floor_refused_wire_text() {
    check_route_floor(FloorRoute::Claim, FloorKind::FloorRefused).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn claim_account_unread_wire_text() {
    check_route_floor(FloorRoute::Claim, FloorKind::Unread).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn claim_sign_only_account_floor_refused_wire_text() {
    check_route_floor(FloorRoute::ClaimSignOnly, FloorKind::FloorRefused).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn claim_submit_only_account_floor_refused_wire_text() {
    check_route_floor(FloorRoute::ClaimSubmitOnly, FloorKind::FloorRefused).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn claim_sign_only_account_unread_wire_text() {
    check_route_floor(FloorRoute::ClaimSignOnly, FloorKind::Unread).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn trustline_account_floor_refused_wire_text() {
    check_route_floor(FloorRoute::Trustline, FloorKind::FloorRefused).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn trustline_account_unread_wire_text() {
    check_route_floor(FloorRoute::Trustline, FloorKind::Unread).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn create_account_floor_refused_wire_text() {
    check_route_floor(FloorRoute::Create, FloorKind::FloorRefused).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn create_account_unread_wire_text() {
    check_route_floor(FloorRoute::Create, FloorKind::Unread).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn pay_build_only_account_floor_refused_wire_text() {
    check_route_floor(FloorRoute::PayBuildOnly, FloorKind::FloorRefused).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn pay_build_only_account_unread_wire_text() {
    check_route_floor(FloorRoute::PayBuildOnly, FloorKind::Unread).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn claim_build_only_account_unread_wire_text() {
    check_route_floor(FloorRoute::ClaimBuildOnly, FloorKind::Unread).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn claim_build_only_account_floor_refused_wire_text() {
    check_route_floor(FloorRoute::ClaimBuildOnly, FloorKind::FloorRefused).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn trustline_held_under_floor_and_reserve_passes_wire_text() {
    // The clock of the child and the close time of the ledger are one instant.
    let close_secs = now_unix();
    let signer = Keypair::from_seed(SIGNER_SEED);
    let owner = Keypair::from_seed(OWNER_SEED);
    let issuer = Keypair::from_seed(ISSUER_SEED);
    // 1.6 XLM with 1 subentry (the held USD trustline): passes 1.5 XLM reserve only when the floor read requests the trustline.
    let ledger = ClassicLedger::new(
        &[issuer.public()],
        &[
            (
                account_ledger_key_xdr(signer.public()),
                account_entry_xdr(signer.public(), 16_000_000, 1),
            ),
            (
                trustline_ledger_key_xdr(signer.public(), "USD", issuer.public()),
                trustline_entry_xdr(signer.public(), "USD", issuer.public(), 0),
            ),
        ],
    )
    .closed_at(close_secs);
    let rpc = ledger.serve().await;
    let home = IsolatedHome::new();
    let document = v2_policy_document(
        PROFILE,
        &[policy_rule(
            "stellar_trustline",
            "stellar:testnet",
            r#"[{ kind = "minimum_reserve", margin_stroops = 0 }, { kind = "balance_floor", min_stroops = "1" }]"#,
            "allow",
        )],
    );
    home.provision_v1_profile(
        PROFILE,
        &["--rpc-url", &rpc.uri()],
        &signer,
        &owner,
        &document,
    );
    cover_native_history(&home, close_secs * 1_000);
    let asset = format!("USD:{}", issuer.public());
    let run = home.run(
        &[
            "trustline",
            "--from",
            signer.public(),
            "--asset",
            &asset,
            "--limit-stroops",
            "0",
            "--profile",
            PROFILE,
        ],
        &[
            (COUNT_SIGNS_ENV, "1"),
            (AUTHORIZATION_NOW_ENV, &(close_secs * 1_000).to_string()),
        ],
    );
    assert_eq!(run.code, 0, "{} stderr={}", run.stdout, run.stderr);
    assert_eq!(home.sign_requests(), 1);
    assert_eq!(ledger.sends(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(clock)]
#[serial]
async fn sign_observer_panics_when_counter_path_is_directory() {
    let signer = Keypair::from_seed(SIGNER_SEED);
    let owner = Keypair::from_seed(OWNER_SEED);
    let issuer = Keypair::from_seed(ISSUER_SEED);
    let ledger = ClassicLedger::new(
        &[signer.public(), DESTINATION, issuer.public()],
        &[claimable_entry(signer.public())],
    );
    let rpc = ledger.serve().await;
    let home = IsolatedHome::new();
    home.provision_v1_profile(
        PROFILE,
        &["--rpc-url", &rpc.uri()],
        &signer,
        &owner,
        &policy_document(
            PROFILE,
            &[policy_rule(
                Verb::Pay.tool(),
                "stellar:testnet",
                "[]",
                "allow",
            )],
        ),
    );
    std::fs::create_dir(home.path().join("sign-requests")).unwrap();
    let mut args = Verb::Pay.args(signer.public(), issuer.public());
    args.extend(["--profile".to_owned(), PROFILE.to_owned()]);
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = home
        .command(&argv)
        .env(SIGNER_ENV, signer.secret())
        .env(COUNT_SIGNS_ENV, "1")
        .output()
        .unwrap();
    assert!(!output.status.success(), "observer open failure must abort");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("acceptance sign counter"),
        "expected observer open panic, got stderr={stderr}"
    );
    assert_eq!(ledger.sends(), 0);
}
