//! Checked classic writes through the command and tool boundaries.
#![allow(clippy::unwrap_used, clippy::panic, reason = "test assertions")]
use super::classic_rows::{
    self, commit_args, commit_prepared, prepare, rpc_requests, sent_envelopes,
};
use super::presence::driver;
use crate::commands::claim::tests::CLAIM_RPC_BALANCE_HEX64 as BALANCE_ID;
use std::rc::Rc;
use stellar_agent_test_support::webauthn::{
    FLAG_UP, FLAG_UV, TestAuthenticator, fixture_authenticator,
};
use wiremock::MockServer;
pub(super) const CLAIM_ADDRESS: &str = "BAAKXK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK6UVM";
use crate::test_rpc::ClassicRpc;
use serde_json::{Value, json};
use stellar_agent_core::approval::protected_fixtures::{
    ENDPOINT_HOST, ORACLE_HOST, ProtectedConsentFixture,
};
use stellar_agent_core::profile::caip2::Caip2;
/// The seed of the enrolled agent signer.
pub(crate) const AGENT_SEED: [u8; 32] = [0x41; 32];
/// The allowlisted payment destination.
pub(crate) const DESTINATION: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
/// The allowlisted account a sponsored create opens.
pub(crate) const NEW_ACCOUNT: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
/// The mainnet issuer the wallet pins for USDC.
pub(crate) const ISSUER: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
/// The pinned trustline asset.
pub(crate) const TRUSTLINE_ASSET: &str =
    "USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

/// The rule-lifetime line an approval rule needs; empty for other decisions.
pub(super) fn decision_lines(decision: &str) -> &'static str {
    if decision == "require_approval" {
        "ttl_secs = 300\n"
    } else {
        ""
    }
}

/// The minimal valid native-pay rule: one pinned asset, an allowlisted
/// destination, both caps and a rate limit, with `decision`.
pub(crate) fn pay_rule(decision: &str, extra: &str) -> String {
    format!(
        "[[rules]]\nmatch = {{ tool = \"stellar_pay\", chain = \"stellar:mainnet\" }}\n\
         criteria = [\n\
         {{ kind = \"asset_allowlist\", assets = [\"native\"] }},\n\
         {{ kind = \"counterparty_allowlist\", kinds = [\"G_ACCOUNT\"], allowlist = [\"{DESTINATION}\"] }},\n\
         {{ kind = \"per_tx_cap\", asset = \"native\", max_stroops = \"1000000000\" }},\n\
         {{ kind = \"per_period_cap\", window = \"1d\", asset = \"native\", max_stroops = \"10000000000\" }},\n\
         {{ kind = \"rate_limit\", window = \"1d\", max_calls = 100 }},\n\
         {extra}]\ndecision = \"{decision}\"\n{}",
        decision_lines(decision)
    )
}

/// The minimal valid sponsored-create rule, with `extra` criteria.
pub(crate) fn create_rule(decision: &str, extra: &str) -> String {
    format!(
        "[[rules]]\nmatch = {{ tool = \"stellar_create_account\", chain = \"stellar:mainnet\" }}\n\
         criteria = [\n\
         {{ kind = \"asset_allowlist\", assets = [\"native\"] }},\n\
         {{ kind = \"counterparty_allowlist\", kinds = [\"G_ACCOUNT\"], allowlist = [\"{NEW_ACCOUNT}\"] }},\n\
         {{ kind = \"per_tx_cap\", asset = \"native\", max_stroops = \"1000000000\" }},\n\
         {{ kind = \"per_period_cap\", window = \"1d\", asset = \"native\", max_stroops = \"10000000000\" }},\n\
         {{ kind = \"rate_limit\", window = \"1d\", max_calls = 100 }},\n\
         {extra}]\ndecision = \"{decision}\"\n{}",
        decision_lines(decision)
    )
}

/// The claim rule whose one window criterion is a rate limit, with `extra`
/// criteria.
pub(crate) fn claim_rule(decision: &str, extra: &str) -> String {
    format!(
        "[[rules]]\nmatch = {{ tool = \"stellar_claim\", chain = \"stellar:mainnet\" }}\n\
         criteria = [\n\
         {{ kind = \"rate_limit\", window = \"1d\", max_calls = 100 }},\n\
         {extra}]\ndecision = \"{decision}\"\n{}",
        decision_lines(decision)
    )
}

/// The trustline rule pinning [`TRUSTLINE_ASSET`] under a rate limit, with
/// `extra` criteria.
pub(crate) fn trustline_rule(decision: &str, extra: &str) -> String {
    format!(
        "[[rules]]\nmatch = {{ tool = \"stellar_trustline\", chain = \"stellar:mainnet\" }}\n\
         criteria = [\n\
         {{ kind = \"asset_allowlist\", assets = [\"{TRUSTLINE_ASSET}\"] }},\n\
         {{ kind = \"rate_limit\", window = \"1d\", max_calls = 100 }},\n\
         {extra}]\ndecision = \"{decision}\"\n{}",
        decision_lines(decision)
    )
}

/// Classic commands and their two-call MCP counterparts.
#[derive(Clone, Copy, Debug)]
pub(super) enum Verb {
    Pay,
    Claim,
    Create,
    Trustline,
}

impl Verb {
    pub(super) fn arguments(self, source: &str, starting_balance: &str, asset: &str) -> Value {
        match self {
            Self::Pay => json!({"source": source, "destination": DESTINATION,
                "amount_in_stroops": "10000000", "asset": "native"}),
            Self::Claim => json!({"source_account": source,
                "balance_id": BALANCE_ID}),
            Self::Create => json!({"source": source, "destination": NEW_ACCOUNT,
                "starting_balance": starting_balance}),
            Self::Trustline => json!({"from": source, "asset": asset}),
        }
    }

    pub(super) fn tool(self) -> &'static str {
        match self {
            Self::Pay => "stellar_pay",
            Self::Claim => "stellar_claim",
            Self::Create => "stellar_create_account",
            Self::Trustline => "stellar_trustline",
        }
    }
}

/// Records the operator's presence-verified consent to `nonce` through
/// `approve --id`.
pub(super) async fn approve_through_the_cli(name: &str, nonce: &str) {
    use clap::Parser as _;
    #[derive(clap::Parser)]
    struct Approve {
        #[command(flatten)]
        args: crate::commands::approve::ApproveArgs,
    }

    crate::common::render::take_rendered_for_test();
    let parsed = Approve::try_parse_from(["approve", "--id", nonce, "--profile", name]).unwrap();
    let exit = crate::commands::approve::dispatch(parsed.args).await;
    let rendered = crate::common::render::take_rendered_for_test();
    assert_eq!(exit, 0, "approve --id: {rendered:?}");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Success,
    Policy,
    Witness,
    Stop,
}
use Outcome::*;

#[derive(Clone, Copy)]
struct Row<'a> {
    op: Verb,
    mcp: bool,
    policy: &'static [&'static str],
    before_witness: &'static [&'static str],
    answer: &'a [(&'static str, &'a str)],
    records_before_witness: bool,
    replay: &'static [&'static str],
    sign: &'static [&'static str],
}
const NETWORK: &str = "getNetwork";
const HEALTH: &str = "getHealth";
const LEDGERS: &str = "getLedgers";
const SOURCE: &str = "getLedgerEntries: source";
const BALANCE: &str = "getLedgerEntries: balance";
const ISSUER_READ: &str = "getLedgerEntries: issuer";
const TRUST: &str = "getLedgerEntries: source, trustline";
const LINE: &str = "getLedgerEntries: trustline";
const MEMO: &str = "getLedgerEntries: destination memo_required";
const DEST: &str = "getLedgerEntries: destination";
const PAY_CHECK: &str = "getLedgerEntries: source, destination, destination memo_required";
const CLAIM_CHECK: &str = "getLedgerEntries: source, balance";
// Both surfaces report the single 1 XLM payment in stroops.
const PAY_ANSWER: &[(&str, &str)] = &[
    ("destination", DESTINATION),
    ("amount_stroops", "10000000"),
    ("asset", "XLM"),
];
const CLI_REPLAY: &[&str] = &[NETWORK, HEALTH, LEDGERS];
const SIGN: &[&str] = &[HEALTH, LEDGERS, SOURCE, NETWORK, SOURCE];

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn checked_classic_rows() {
    use Verb::*;
    use stellar_agent_core::build_info::MAINNET_WRITE;
    let key = ed25519_dalek::SigningKey::from_bytes(&AGENT_SEED).verifying_key();
    let source = format!("{}", stellar_strkey::ed25519::PublicKey(key.to_bytes()));
    let credential = Rc::new(fixture_authenticator());
    let (balance_key, entry) =
        crate::commands::claim::tests::claimable_entry_with(&source, 100_000_000);
    let balance_hex = format!("00000000{BALANCE_ID}");
    let mut totals = [0; 2];
    for (index, chain) in [Caip2::Mainnet, Caip2::Testnet].into_iter().enumerate() {
        if chain.is_mainnet() && !MAINNET_WRITE {
            use std::io::Write as _;
            writeln!(
                std::io::stderr(),
                "checked_classic_rows skipped mainnet without mainnet-write"
            )
            .unwrap();
            continue;
        }
        let issuer = if chain.is_mainnet() {
            ISSUER
        } else {
            stellar_agent_stablecoin::pins::USDC_TESTNET_ISSUER
        };
        let primary = MockServer::start().await;
        let oracle = MockServer::start().await;
        let ledger =
            ClassicRpc::on_network(chain.network_passphrase(), &[&source, DESTINATION, issuer])
                .with_entry(balance_key.clone(), entry.clone());
        let mut previous = None;
        let shared = ChainRows {
            chain,
            source: &source,
            issuer,
            credential: &credential,
            ledger,
            primary,
            oracle,
            balance_key: &balance_key,
            key: &key,
        };
        for row in [
            // CLI shows consent itself, echoes the subject and reruns readiness on replay.
            Row {
                op: Pay,
                mcp: false,
                policy: &[HEALTH, LEDGERS, SOURCE, MEMO, DEST],
                before_witness: &[],
                answer: PAY_ANSWER,
                records_before_witness: true,
                replay: CLI_REPLAY,
                sign: SIGN,
            },
            Row {
                op: Claim,
                mcp: false,
                policy: &[HEALTH, LEDGERS, BALANCE, SOURCE],
                before_witness: &[],
                answer: &[("balance_id_hex72", &balance_hex)],
                records_before_witness: false,
                replay: CLI_REPLAY,
                sign: &[HEALTH, LEDGERS, SOURCE, NETWORK, SOURCE, BALANCE],
            },
            Row {
                op: Create,
                mcp: false,
                policy: &[HEALTH, LEDGERS, SOURCE],
                before_witness: &[],
                answer: &[("account_id", NEW_ACCOUNT)],
                records_before_witness: true,
                replay: CLI_REPLAY,
                sign: SIGN,
            },
            Row {
                // CLI resolves the asset again even on replay. Each of its two
                // witnesses reads the trustline by itself.
                op: Trustline,
                mcp: false,
                policy: &[ISSUER_READ, TRUST],
                before_witness: &[LINE],
                answer: &[("code", "USDC")],
                records_before_witness: true,
                replay: &[NETWORK, HEALTH, LEDGERS, ISSUER_READ, TRUST],
                sign: &[HEALTH, LEDGERS, SOURCE, LINE, NETWORK, TRUST],
            },
            // MCP prepares a nonce then commits. Replay only checks the network.
            // Pay first witnesses at commit and returns the destination, amount, and asset.
            Row {
                op: Pay,
                mcp: true,
                policy: &[SOURCE, DEST],
                before_witness: &[
                    MEMO, NETWORK, HEALTH, LEDGERS, DEST, MEMO, HEALTH, LEDGERS, SOURCE,
                ],
                answer: PAY_ANSWER,
                records_before_witness: true,
                replay: &[NETWORK],
                sign: &[HEALTH, LEDGERS, NETWORK, SOURCE],
            },
            // Both claims need a witnessed balance to record. The commit only echoes common fields.
            Row {
                op: Claim,
                mcp: true,
                policy: &[BALANCE, SOURCE],
                before_witness: &[],
                answer: &[],
                records_before_witness: false,
                replay: &[NETWORK],
                sign: &[
                    NETWORK, HEALTH, LEDGERS, HEALTH, LEDGERS, BALANCE, SOURCE, HEALTH, LEDGERS,
                    NETWORK, SOURCE, BALANCE,
                ],
            },
            // Creation and trustline first witness at commit and return only the common fields.
            Row {
                op: Create,
                mcp: true,
                policy: &[SOURCE],
                before_witness: &[NETWORK, HEALTH, LEDGERS, HEALTH, LEDGERS, SOURCE],
                answer: &[],
                records_before_witness: true,
                replay: &[NETWORK],
                sign: &[HEALTH, LEDGERS, NETWORK, SOURCE],
            },
            Row {
                op: Trustline,
                mcp: true,
                policy: &[ISSUER_READ, TRUST],
                before_witness: &[
                    NETWORK,
                    HEALTH,
                    LEDGERS,
                    ISSUER_READ,
                    HEALTH,
                    LEDGERS,
                    TRUST,
                    LINE,
                ],
                answer: &[],
                records_before_witness: true,
                replay: &[NETWORK],
                sign: &[HEALTH, LEDGERS, NETWORK, TRUST],
            },
        ] {
            for case in [Success, Policy, Witness, Stop] {
                let surface = if row.mcp { "mcp" } else { "cli" };
                let name = format!("ck-{chain:?}-{:?}-{surface}-{case:?}", row.op).to_lowercase();
                let fixture =
                    ProtectedConsentFixture::without_policy(previous.take(), &name, |p| {
                        ProtectedConsentFixture::set_chain(p, chain);
                        p.mcp_signer_default.account = source.clone();
                    });
                totals[index] += Box::pin(checked_case(&shared, &fixture, row, case)).await;
                stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(&name);
                previous = Some(fixture);
            }
        }
    }
    assert_eq!(totals, [if MAINNET_WRITE { 40 } else { 0 }, 40]);
}

struct ChainRows<'a> {
    chain: Caip2,
    source: &'a str,
    issuer: &'a str,
    credential: &'a Rc<TestAuthenticator>,
    ledger: ClassicRpc,
    primary: MockServer,
    oracle: MockServer,
    balance_key: &'a str,
    key: &'a ed25519_dalek::VerifyingKey,
}
async fn checked_case(
    shared: &ChainRows<'_>,
    fixture: &ProtectedConsentFixture,
    row: Row<'_>,
    case: Outcome,
) -> usize {
    let Row { op, mcp, .. } = row;
    use Verb::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let chain = shared.chain;
    let source = shared.source;
    let issuer = shared.issuer;
    let name = fixture.name();
    let profile = fixture.profile();
    let primary = &shared.primary;
    let oracle = &shared.oracle;
    let key = shared.balance_key;
    let at_commit = mcp && !row.before_witness.is_empty();
    let witness_read = match op {
        Pay => PAY_CHECK,
        Claim => CLAIM_CHECK,
        Create => SOURCE,
        Trustline => "getLedgerEntries: source, trustline, issuer",
    };
    let asset = format!("USDC:{issuer}");
    let decision = if case == Policy {
        "deny"
    } else {
        "require_approval"
    };
    let starting_balance = "1001 XLM";
    let tool = op.tool();
    let (rule, words) = match op {
        Pay => (
            pay_rule(decision, ""),
            vec!["pay", DESTINATION, "1 XLM", "--source", source],
        ),
        Claim => (
            claim_rule(decision, ""),
            vec!["claim", BALANCE_ID, "--source", source],
        ),
        Create => (
            // A creation over 1,000 XLM requires a source witness.
            create_rule(decision, "")
                .replace(r#""1000000000""#, r#""20000000000""#)
                .replace(r#""10000000000""#, r#""20000000000""#),
            vec![
                "accounts",
                "create",
                NEW_ACCOUNT,
                "--sponsor",
                source,
                "--starting-balance",
                starting_balance,
            ],
        ),
        Trustline => (
            trustline_rule(decision, "").replace(ISSUER, issuer),
            vec!["trustline", "--from", source, "--asset", &asset],
        ),
    };
    let body = fixture.policy_body(1, &[shared.credential]);
    let (kind, payload, accounting): (_, _, &[(&str, &str)]) = match op {
        Pay => (
            "payment",
            json!({"pay":{"destination":DESTINATION,"asset":"native","amount_stroops":"10000000"}}),
            &[("native", "10000000"), ("rate_limit", "1")],
        ),
        Claim => (
            "claim",
            json!({"claim":{"claimant":source,"balance_id":format!("00000000{BALANCE_ID}"),"asset":"native","amount_stroops":"100000000"}}),
            &[("rate_limit", "1")],
        ),
        Create => (
            "payment",
            json!({"create_account":{"destination":NEW_ACCOUNT,"starting_balance_stroops":"10010000000"}}),
            &[("native", "10010000000"), ("rate_limit", "1")],
        ),
        Trustline => (
            "trustline",
            json!({"trustline":{"code":"USDC","issuer":issuer,"limit_stroops":"9223372036854775807"}}),
            &[("rate_limit", "1")],
        ),
    };
    let mut rules = rule.replace("stellar:mainnet", chain.caip2_str());
    if mcp {
        rules.push_str(&rules.replace(tool, &format!("{tool}_commit")));
    }
    rules.push_str(
        &crate::commands::tx::status::tests::STATUS_RULE
            .replace("stellar:mainnet", chain.caip2_str()),
    );
    fixture.write_signed(&format!(
        "{}{}",
        body.split_once("[[rules]]").unwrap().0.replace(
            "authorization_ttl_seconds = 60",
            "authorization_ttl_seconds = 120"
        ),
        rules
    ));
    fixture.pin_policy();
    fixture.enroll_agent(AGENT_SEED);
    for key in [
        &profile.audit_log_hash_chain_key_id,
        &profile.mcp_nonce_key_alias,
    ]
    .into_iter()
    .take(if mcp { 2 } else { 1 })
    {
        stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account)
            .unwrap();
    }
    primary.reset().await;
    oracle.reset().await;
    use crate::test_rpc::{Answers, PinnedClock, scripted};
    let now = stellar_agent_network::clock::now_ms().unwrap();
    let clock = PinnedClock::new(now);
    let answers = Answers::default();
    scripted(shared.ledger.fresh(), &answers, 0)
        .mount(primary)
        .await;
    let peer = shared.ledger.fresh();
    if case == Witness {
        peer.advance_sequence(source, 1);
    }
    if case == Stop {
        // Cross send_by during submission observation while the grant is valid.
        let hand = Arc::downgrade(&clock.hand);
        peer.with_close_clock(crate::test_rpc::wallet_close_secs)
            .with_script(move |method, _, _| {
                if method == "getLatestLedger" {
                    hand.upgrade().unwrap().set(now + 95_000);
                }
                None
            })
    } else {
        scripted(peer, &answers, 1)
    }
    .mount(oracle)
    .await;
    let routes = [(ENDPOINT_HOST, primary.uri()), (ORACLE_HOST, oracle.uri())];
    let routes = routes.each_ref().map(|(h, u)| (*h, u.as_str()));
    let _route = super::protected_write::set_test_routes(&routes);
    let _driver = driver::install(driver::credential(
        Rc::clone(shared.credential),
        FLAG_UP | FLAG_UV,
    ));
    let _tty = super::tty::tests::test_tty(true, true);
    let reads = Arc::new(AtomicUsize::new(0));
    let signer = &profile.mcp_signer_default;
    let _count = stellar_agent_test_support::keyring_mock::count_entry_constructions(
        &signer.service,
        &signer.account,
        reads.clone(),
    );
    let id = "checked-1";
    let before = super::signer_ceremony::signer_resolutions_on_this_thread();
    use stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread;
    let signs = sign_requests_on_this_thread();
    let mut commit = None;
    super::protected_confirm::clear_shown_summaries();
    let warnings =
        (case == Stop).then(|| stellar_agent_test_support::WarningCapture::capture(None));
    use clap::Parser as _;
    let cli = || {
        crate::Cli::try_parse_from(
            std::iter::once("stellar-agent")
                .chain(words.iter().copied())
                .chain(["--profile", name, "--business-id", id]),
        )
        .unwrap()
    };
    let result = if mcp {
        let server =
            stellar_agent_mcp::server::WalletServer::new_with_selection_and_routes_for_test(
                profile.clone(),
                stellar_agent_core::profile::name::ProfileNameSource::Flag,
                &fixture.home().join("profiles"),
                &routes,
            )
            .unwrap();
        let mut args = op.arguments(source, starting_balance, &asset);
        args["chain_id"] = json!(chain.caip2_str());
        args["business_id"] = json!(id);
        let prepared = Box::pin(prepare(&server, tool, &args)).await;
        if prepared["ok"] != true {
            prepared
        } else {
            let data = &prepared["data"];
            assert_eq!(data["business_id"], id);
            assert!(data["nonce"].as_str().is_some_and(|s| !s.is_empty()));
            let mut terms = match op {
                Pay => {
                    json!({"source":source,"to":DESTINATION,"amount_stroops":"10000000","asset":"XLM","memo":null,"memo_details":{"kind":"none"}})
                }
                Claim => {
                    json!({"source":source,"amount_stroops":"100000000","asset":"XLM","balance_id_hex72":format!("00000000{BALANCE_ID}"),"balance_id_strkey":CLAIM_ADDRESS})
                }
                Create => {
                    json!({"to":NEW_ACCOUNT,"amount_stroops":"10010000000","asset":"XLM","memo":null})
                }
                Trustline => {
                    json!({"asset_code":"USDC","asset_issuer":format!("{}...{}",&issuer[..5],&issuer[51..]),"limit_stroops":null})
                }
            };
            terms["simulated_fee_stroops"] = json!("100");
            terms["simulated_seq_num"] = json!(101);
            assert_eq!(data["approval"]["summary"], terms, "{name} approval terms");
            let nonce = data["approval"]["approval_nonce"].as_str().unwrap();
            Box::pin(approve_through_the_cli(name, nonce)).await;
            args = commit_args(args, data);
            args["approval_nonce"] = json!(nonce);
            let result = Box::pin(commit_prepared(&server, tool, args.clone())).await;
            commit = Some((server, args));
            result
        }
    } else {
        let (code, result) = Box::pin(dispatch(cli())).await;
        assert_eq!(code, i32::from(case != Success), "{name} {result}");
        result
    };
    let sent = case == Success;
    let signing = sent || case == Stop;
    assert_eq!(
        sign_requests_on_this_thread() - signs,
        usize::from(signing),
        "{name} authorized signatures"
    );
    let approved = signing || (case == Witness && at_commit);
    let recorded = signing || (case == Witness && row.records_before_witness);
    let error = match case {
        Success => None,
        Policy => Some("policy.deny.explicit_rule_deny"),
        Witness => Some("simulation.divergence"),
        Stop => Some("network.protected_authorization_refused"),
    };
    assert_eq!(result["ok"], sent, "{name} {result}");
    assert_eq!(result["error"]["code"].as_str(), error, "{name} {result}");
    assert_eq!(
        reads.load(Ordering::SeqCst),
        usize::from(signing),
        "{name} signer reads"
    );
    assert_eq!(
        driver::ceremonies().len(),
        usize::from(approved),
        "{name} consent"
    );
    if !mcp {
        assert_eq!(
            super::signer_ceremony::signer_resolutions_on_this_thread() - before,
            usize::from(signing),
            "{name} signer resolutions"
        );
    }

    let mut primary_log = vec![NETWORK, HEALTH, LEDGERS];
    primary_log.extend_from_slice(row.policy);
    let mut oracle_log = Vec::new();
    if case != Policy {
        primary_log.extend_from_slice(row.before_witness);
        oracle_log.extend([NETWORK, witness_read]);
    }
    if signing {
        primary_log.extend_from_slice(row.sign);
        if !at_commit {
            oracle_log.extend([NETWORK, witness_read]);
        }
        oracle_log.extend(["getLatestLedger", LEDGERS]);
    }
    if sent {
        primary_log.extend([NETWORK, SOURCE, "sendTransaction", "getTransaction"]);
    }
    let log = async |endpoint: &wiremock::MockServer| {
        classic_rows::request_log(
            &rpc_requests(endpoint).await,
            source,
            DESTINATION,
            NEW_ACCOUNT,
            issuer,
            key,
        )
    };
    let trace = async |primary_log: &[&str], oracle_log: &[&str]| {
        assert_eq!(log(primary).await, primary_log, "{name} primary requests");
        assert_eq!(log(oracle).await, oracle_log, "{name} oracle requests");
    };
    trace(&primary_log, &oracle_log).await;
    let path = stellar_agent_core::profile::schema::default_policy_window_state_path_for(name);
    let window = || -> Value {
        if path.exists() {
            serde_json::from_slice(&std::fs::read(&path).unwrap()[32..]).unwrap()
        } else {
            Value::Null
        }
    };
    let body = window();
    if !mcp {
        let summaries = super::protected_confirm::shown_summaries();
        assert_eq!(summaries.len(), usize::from(approved), "{name} summaries");
        if approved {
            let terms = match op {
                Pay => {
                    format!(
                        "Pay\nAmount: 1 XLM (10000000 stroops)\nAsset: XLM\nDestination: {DESTINATION}"
                    )
                }
                Claim => format!(
                    "Claim\nAmount (ledger entry): 10 XLM (100000000 stroops)\nAsset (ledger entry): XLM\nBalance ID (ledger entry): {CLAIM_ADDRESS}\nClaimant (selected source in ledger entry): {source}"
                ),
                Create => format!(
                    "Create account\nStarting balance: 1001 XLM (10010000000 stroops)\nAsset: XLM\nDestination: {NEW_ACCOUNT}"
                ),
                Trustline => format!("Trustline\nLimit: unlimited\nCode: USDC\nIssuer: {issuer}"),
            };
            let digest = body["authorizations"][0]["policy_digest"].as_str().unwrap();
            let short = format!("{}...{}", &digest[..8], &digest[56..]);
            let expected = format!(
                "Action: {terms}\nMemo: none\nChain: {}\nSource: {source}\nPolicy: {short}\nFee at most: 500 stroops\nReview this transaction in the local browser and approve with a pinned passkey.\n",
                chain.caip2_str()
            );
            assert_eq!(summaries[0], expected, "{name} owner terms");
        }
    }
    let records = &body["operations"]["records"];
    assert_eq!(
        records.as_array().map_or(0, Vec::len),
        usize::from(recorded),
        "{name} operations"
    );
    let record = &records[0];
    let approvals = &body["approvals"]["records"];
    assert_eq!(
        approvals.as_array().map_or(0, Vec::len),
        usize::from(approved),
        "{name} approvals"
    );
    let approval = &approvals[0];
    let attempts = &record["attempts"];
    assert_eq!(
        attempts.as_array().map_or(0, Vec::len),
        usize::from(signing),
        "{name} attempts"
    );
    let attempt = &attempts[0];
    let mut steps = vec!["audit_entry_tags_started"];
    if recorded {
        steps.push("prepared");
        assert_eq!(record["business_id"], id);
        assert_eq!(record["prepared_decision"], "require_approval");
        let intent = &record["intent"]["canonical"]["intent"];
        assert_eq!(intent["base"]["source"], source);
        assert_eq!(intent["base"]["chain_id"], chain.caip2_str());
        assert_eq!(intent["base"]["fee_bound_stroops"], "500");
        assert_eq!(intent["payload"], payload, "{name} policy subject");
    }
    if approved {
        steps.extend(["awaiting_approval", "approval_attested"]);
        let ceremony = &driver::ceremonies()[0];
        assert_eq!(ceremony.origin, "http://localhost:4100");
        assert_eq!(ceremony.rp_id, "localhost");
        assert_ne!(ceremony.challenge, [0; 32]);
        assert_eq!(approval["nonce"], ceremony.nonce);
        assert_eq!(approval["operation_id"], record["id"]);
        assert_eq!(approval["kind"], kind);
        assert_eq!(
            approval["state"],
            if signing { "consumed" } else { "pending" }
        );
    }
    if signing {
        steps.extend(["authorized", "sending"]);
        assert_eq!(
            attempt["authority"]["approval"]["approval_nonce"],
            approval["nonce"]
        );
        assert_eq!(attempt["index"], 1);
        assert_eq!(attempt["send_by_ms"], (now / 1000 + 90) * 1000);
    }
    if sent {
        steps.extend(["value_action_pending", "expose", "sent_outcome_unknown"]);
    } else if case == Stop {
        steps.push("not_sent");
    }
    if recorded {
        assert_eq!(
            record["state"],
            if signing {
                *steps.last().unwrap()
            } else if approved {
                "awaiting_approval"
            } else {
                "prepared"
            }
        );
    }
    let audit = || classic_rows::audit_rows(profile);
    let rows = audit();
    let check_audit = |rows: &[Value], steps: &[&str]| {
        let observed: Vec<_> = rows
            .iter()
            .map(|r| {
                if matches!(
                    r["kind"].as_str(),
                    Some("operation_transition" | "operation_evidence")
                ) {
                    assert_eq!(r["operation_id"], record["id"], "{name} audit operation");
                }
                if r["kind"] == "operation_transition" {
                    r["step"].as_str().unwrap()
                } else {
                    r["kind"].as_str().unwrap()
                }
            })
            .collect();
        assert_eq!(observed, steps, "{name} audit trail");
    };
    check_audit(&rows, &steps);
    let receipts = || {
        stellar_agent_core::profile::receipt::ReceiptStore::open(name)
            .unwrap()
            .all()
            .unwrap()
    };
    let holds = || {
        stellar_agent_network::policy_state::PersistedWindowStore::for_profile(name)
            .pending_reservations(profile)
            .unwrap()
    };
    let pending = holds();
    let saved = receipts();
    assert_eq!(pending.len(), usize::from(sent), "{name} reservation");
    assert_eq!(saved.len(), usize::from(sent), "{name} receipt");
    let max = now / 1000 + 120;
    if signing {
        let [auth] = body["authorizations"].as_array().unwrap().as_slice() else {
            panic!("{name} expected a single authorization")
        };
        assert_eq!(auth["approval_nonce"], approval["nonce"]);
        assert_eq!(auth["binding"]["transaction"]["max_time"], max);
        assert_eq!(auth["operation"]["operation_id"], record["id"]);
        let debit: i64 = match op {
            Pay => 10_000_000,
            Create => 10_010_000_000,
            Claim | Trustline => 0,
        };
        assert_eq!(
            auth["native_reservation"],
            json!({"debit_stroops":debit,"fee_stroops":100})
        );
        assert_eq!(auth["claimed_ms"], if sent { now } else { now + 95_000 });
    }
    if !sent {
        if let Some((capture, _guard)) = warnings {
            assert_eq!(
                refusal_warnings(&capture, "submit_authorized_transaction_and_wait"),
                [r#""deadline_within_margin""#],
                "{name} submit deadline"
            );
            let message = result["error"]["message"].as_str().unwrap();
            assert!(!message.contains("mainnet"), "{name} {result}");
            if !mcp {
                assert!(message.contains("after signing"), "{name} {result}");
            }
            // At expiry the sweep converts claimed holds to confirmed spend at claim time.
            let auth = &body["authorizations"][0];
            assert_eq!(auth["state"], "claimed");
            assert_eq!(auth["expires_ms"], max * 1000);
            let holds: Vec<_> = body["holds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|hold| {
                    assert_eq!(hold["authorization_id"], auth["id"]);
                    assert_eq!(hold["kind"], "value");
                    (
                        hold["bucket"].as_str().unwrap(),
                        hold["amount"].as_str().unwrap(),
                    )
                })
                .collect();
            assert_eq!(holds, accounting, "{name} claimed holds");
            assert_eq!(attempt["outcome"], "not_sent");
            assert!(attempt.get("exposure").is_none());
        }
        assert!(body["entries"].as_array().is_none_or(Vec::is_empty));
        return 1;
    }
    let data = &result["data"];
    for &(field, value) in row.answer {
        assert_eq!(data[field], value, "{name}: {field}");
    }
    if mcp {
        let fields = data.as_object().unwrap();
        let keys: std::collections::BTreeSet<&str> = fields.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "business_id",
                "ledger",
                "cross_check",
                "tx_hash",
                "next_step"
            ]
            .into_iter()
            .chain(row.answer.iter().map(|&(field, _)| field))
            .collect(),
            "{name}"
        );
    }
    assert_eq!(data["business_id"], id);
    assert_eq!(data["ledger"], 1005);
    assert_eq!(
        data["cross_check"],
        json!({"status":"passed","provider":"https://oracle.example.invalid","ledger":1001})
    );
    let requests = rpc_requests(primary).await;
    let xdr = sent_envelopes(&requests).next().unwrap();
    use stellar_agent_test_support::signed_envelope::{envelope_hash, transaction_hash_hex};
    let hash = transaction_hash_hex(xdr, chain.network_passphrase());
    let digest = envelope_hash(xdr);
    let tx = verified_transaction(xdr, chain, shared.key);
    use classic_rows::{account_id, key_bytes};
    use stellar_xdr::{
        AlphaNum4, Asset, AssetCode4, ChangeTrustAsset, ChangeTrustOp, ClaimClaimableBalanceOp,
        ClaimableBalanceId, CreateAccountOp, Hash, MuxedAccount, Operation, OperationBody,
        PaymentOp, Preconditions, TimeBounds, TimePoint, TransactionExt, Uint256,
    };
    assert_eq!(
        tx.source_account,
        MuxedAccount::Ed25519(Uint256(shared.key.to_bytes()))
    );
    assert_eq!(tx.fee, 100);
    assert_eq!(tx.seq_num.0, 101);
    assert_eq!(tx.memo, stellar_xdr::Memo::None);
    assert_eq!(tx.ext, TransactionExt::V0);
    assert_eq!(
        tx.cond,
        Preconditions::Time(TimeBounds {
            min_time: TimePoint(0),
            max_time: TimePoint(max)
        })
    );
    let expected = match op {
        Pay => OperationBody::Payment(PaymentOp {
            destination: MuxedAccount::Ed25519(key_bytes(DESTINATION)),
            asset: Asset::Native,
            amount: 10_000_000,
        }),
        Create => OperationBody::CreateAccount(CreateAccountOp {
            destination: account_id(NEW_ACCOUNT),
            starting_balance: 10_010_000_000,
        }),
        Claim => OperationBody::ClaimClaimableBalance(ClaimClaimableBalanceOp {
            balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([0xab; 32])),
        }),
        Trustline => OperationBody::ChangeTrust(ChangeTrustOp {
            line: ChangeTrustAsset::CreditAlphanum4(AlphaNum4 {
                asset_code: AssetCode4(*b"USDC"),
                issuer: account_id(issuer),
            }),
            limit: i64::MAX,
        }),
    };
    assert_eq!(
        tx.operations.as_slice(),
        [Operation {
            source_account: None,
            body: expected
        }],
        "{name} signed operation"
    );
    let poll = requests.last().unwrap();
    assert_eq!(poll["params"]["hash"], hash);
    assert_eq!(data["tx_hash"], hash);
    if mcp {
        let next_step = data["next_step"].as_str().unwrap();
        assert!(next_step.contains(&hash), "{name} {next_step}");
        assert!(
            next_step.contains("stellar_transaction_status"),
            "{name} {next_step}"
        );
    }
    assert_eq!(attempt["outcome"], "sent_outcome_unknown");
    let exp = &attempt["exposure"]["identity"]["classic"];
    assert_eq!(exp["tx_hash"], hash);
    assert_eq!(exp["envelope_sha256"], digest);
    assert_eq!(exp["sequence"], 101);
    assert_eq!(exp["max_time"], max);
    assert_eq!(
        body["authorizations"][0]["binding"]["transaction"]["tx_hash"],
        hash
    );
    let pending_row = &rows[6];
    let legs = match op {
        Pay => {
            json!([{"action":"payment","asset":"native","amount":"10000000","destination_redacted":"GBPXX...MWIVL","destination_sha256":"8419e4131cc68b0c89dc835394a978dc8cf090e5118e60af862c515c5b787483"}])
        }
        Create => {
            json!([{"action":"account_creation","asset":"native","amount":"10010000000","destination_redacted":"GBZXN...NMADI"}])
        }
        Claim => json!([{"action":"claim"}]),
        Trustline => json!([{"action":"trustline","asset":asset}]),
    };
    assert_eq!(pending_row["legs"], legs);
    assert_eq!(
        pending_row["transaction_hash_redacted"],
        format!("{}...{}", &hash[..8], &hash[56..])
    );
    assert_eq!(pending_row["sequence"], 101);
    assert_eq!(pending_row["approval_nonce"], approval["nonce"]);
    assert_eq!(
        pending_row["tool"],
        if mcp {
            format!("{tool}_commit")
        } else {
            tool.to_owned()
        }
    );
    assert_eq!(pending_row["policy_decision"], "require_approval");
    assert_eq!(pending_row["rule_index"], usize::from(mcp));
    assert_eq!(pending_row["envelope_hash"], digest);
    let buckets: Vec<_> = body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let [hold] = e["records"].as_array().unwrap().as_slice() else {
                panic!("{name} expected one hold per bucket")
            };
            assert_eq!(hold["status"], "exposure");
            assert_eq!(hold["id"], digest);
            assert_eq!(hold["tx_hash"], hash);
            (
                e["bucket"].as_str().unwrap(),
                hold["amount"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(buckets, accounting);
    assert_eq!(pending[0].id, digest);
    assert_eq!(pending[0].tx_hash, hash);
    assert_eq!(saved[0].tx_hash, hash);
    assert_eq!(saved[0].envelope_hash, digest);
    assert_eq!(saved[0].source, source);
    assert!(saved[0].submitted);
    use stellar_agent_core::profile::receipt::ReceiptStatus;
    assert_eq!(saved[0].status, ReceiptStatus::Pending);

    assert_eq!(pending[0].sequence, 101);
    assert_eq!(pending[0].max_time, max);
    assert_eq!(saved[0].sequence, 101);
    assert_eq!(saved[0].max_time, max);
    use stellar_agent_core::profile::receipt::PaymentDestinations;
    assert_eq!(saved[0].destinations, PaymentDestinations::None);
    assert_eq!(pending[0].destinations, PaymentDestinations::None);
    *answers.lock().unwrap() = [2001, 2002].map(|latest| {
        Some(crate::test_rpc::included(
            stellar_agent_network::policy_state::RecoveryInclusion::Success,
            &hash,
            xdr,
            max - 5,
            latest,
        ))
    });
    clock.hand.set((max + 6) * 1000);
    let (status_code, status) = Box::pin(crate::commands::tx::status::tests::cli_status_of(
        name, &hash,
    ))
    .await;
    assert_eq!(status_code, 0, "{name} {status}");
    assert_eq!(status["data"]["chain_status"], "SUCCESS");
    let settled = window();
    let history = audit();
    assert_eq!(settled["operations"]["records"][0]["state"], "succeeded");
    assert_eq!(status["data"]["record"]["reservation_open"], false);
    assert_eq!(status["data"]["ledger"], 1005);
    assert!(holds().is_empty());
    assert_eq!(
        settled["operations"]["records"][0]["attempts"][0]["outcome"],
        "succeeded"
    );
    steps.extend(["operation_evidence", "succeeded"]);
    check_audit(&history, &steps);
    assert_eq!(&history[..rows.len()], rows);
    let resolutions = super::signer_ceremony::signer_resolutions_on_this_thread();
    let retry = if let Some((server, args)) = commit {
        Box::pin(commit_prepared(&server, tool, args)).await
    } else {
        let (exit, result) = Box::pin(dispatch(cli())).await;
        assert_eq!(exit, 0);
        result
    };
    let status_reads = [NETWORK, HEALTH, "getTransaction"];
    primary_log.extend(status_reads);
    oracle_log.extend(status_reads);
    primary_log.extend_from_slice(row.replay);
    assert_eq!(retry["ok"], true);
    trace(&primary_log, &oracle_log).await;
    assert_eq!(retry["data"]["status"], "replayed", "{name} {retry}");
    assert_eq!(retry["data"]["business_id"], id);
    assert_eq!(retry["data"]["operation"]["state"], "succeeded");
    assert_eq!(retry["data"]["operation"]["tx_hash"], hash);
    let after = window();
    assert_eq!(after["operations"], settled["operations"]);
    assert_eq!(after["approvals"], settled["approvals"]);
    assert_eq!(after["entries"], settled["entries"]);
    assert_eq!(audit(), history);
    assert_eq!(
        super::signer_ceremony::signer_resolutions_on_this_thread(),
        resolutions
    );
    assert_eq!(sign_requests_on_this_thread() - signs, 1);
    assert_eq!(driver::ceremonies().len(), 1);
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert!(holds().is_empty());
    let final_receipts = receipts();
    assert_eq!(final_receipts.len(), 1);
    assert_eq!(final_receipts[0].status, ReceiptStatus::Success);
    assert_eq!(final_receipts[0].ledger, Some(1005));
    2 // Send and settled replay.
}

pub(super) async fn dispatch(cli: crate::Cli) -> (i32, Value) {
    use crate::Commands;
    super::render::take_rendered_for_test();
    let rendered = |code| {
        let raw = crate::common::render::take_rendered_raw_for_test();
        assert_eq!(raw.len(), 1);
        (
            code,
            crate::common::render::single_json_document(raw[0].as_bytes()),
        )
    };
    match cli.command {
        Commands::Pay(args) => rendered(crate::commands::pay::run(&args).await),
        Commands::Accounts(args) => rendered(crate::commands::accounts::run(&args).await),
        Commands::Claim(args) => crate::commands::claim::tests::run_capturing(&args).await,
        Commands::Trustline(args) => crate::commands::trustline::tests::run_capturing(&args).await,
        _ => unreachable!(),
    }
}
/// The `precondition` field of each warning whose message is the protected
/// refusal log line and whose `path` is `path`.
pub(crate) fn refusal_warnings(
    capture: &stellar_agent_test_support::WarningCapture,
    path: &str,
) -> Vec<String> {
    capture
        .seen()
        .into_iter()
        .filter(|event| {
            event.get("message").map(String::as_str) == Some("protected authorization refused")
                && event.get("path").map(String::as_str) == Some(&format!("{path:?}"))
        })
        .map(|event| event.get("precondition").cloned().unwrap_or_default())
        .collect()
}

pub(super) fn verified_transaction(
    envelope: &str,
    chain: Caip2,
    key: &ed25519_dalek::VerifyingKey,
) -> stellar_xdr::Transaction {
    use sha2::Digest as _;
    use stellar_xdr::{Limits, ReadXdr as _, TransactionEnvelope, WriteXdr as _};
    let TransactionEnvelope::Tx(v1) =
        TransactionEnvelope::from_xdr_base64(envelope, Limits::none()).unwrap()
    else {
        panic!("not a v1 envelope");
    };
    assert_eq!(v1.signatures.len(), 1, "one signature");
    let payload = stellar_xdr::TransactionSignaturePayload {
        network_id: stellar_xdr::Hash(sha2::Sha256::digest(chain.network_passphrase()).into()),
        tagged_transaction: stellar_xdr::TransactionSignaturePayloadTaggedTransaction::Tx(
            v1.tx.clone(),
        ),
    };
    let digest: [u8; 32] = sha2::Sha256::digest(payload.to_xdr(Limits::none()).unwrap()).into();

    let signature =
        ed25519_dalek::Signature::from_slice(v1.signatures[0].signature.0.as_slice()).unwrap();
    use ed25519_dalek::Verifier as _;
    key.verify(&digest, &signature).unwrap();
    assert_eq!(
        v1.signatures[0].hint.0,
        key.as_bytes()[28..32],
        "the hint is the agent key's"
    );
    v1.tx
}
