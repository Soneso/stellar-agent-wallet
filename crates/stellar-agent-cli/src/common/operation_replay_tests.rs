//! Business ids at the CLI value verbs.
//!
//! A mainnet value run names its operation with `--business-id`. The record
//! opens before the confirmation ceremony. A retry under a retained id
//! prints the stored state and runs no confirmation ceremony, signs nothing
//! and sends nothing. Another intent under the same id refuses, and a
//! mainnet run without an id refuses. Off mainnet the id is validated and
//! echoed, and no record exists. The rows drive `pay`, `claim`,
//! `accounts create` and `trustline` on the routed fixture.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only fixture construction and assertions"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Value, json};
use stellar_agent_core::profile::receipt::{ReceiptStore, SubmissionReceipt};
use stellar_agent_network::policy_state::{
    BusinessId, OperationId, OperationResult, OperationState, OperationView, SlotKind,
};
use stellar_agent_test_support::signed_envelope::{
    MAINNET_PASSPHRASE, envelope_hash, transaction_hash_hex,
};

use crate::commands::accounts::create::tests::mainnet_full as create;
use crate::commands::claim::tests::mainnet_full as claim;
use crate::commands::pay::tests::mainnet_full as pay;
use crate::commands::trustline::tests::mainnet_full as trustline;
use crate::common::business_entry::{
    fresh_business_id, replay_exit_code, take_printed_replays_for_test,
};
use crate::common::mainnet_write_fixture::{
    AGENT_SEED, AGENT_VAR, DESTINATION, ISSUER, MainnetFixture, PinnedClock, Spec, TRUSTLINE_ASSET,
    claim_rule, create_rule, pay_rule, trustline_rule,
};
use crate::common::signer_ceremony::signer_resolutions_on_this_thread;
use crate::test_rpc::ClassicRpc;

/// One of the four classic value verbs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verb {
    Pay,
    Claim,
    CreateAccount,
    Trustline,
}

/// Which test a fixture serves; every fixture names its own profile.
#[derive(Clone, Copy, Debug)]
enum Row {
    Process,
    Replay,
    Conflict,
    Required,
    Testnet,
    Facade,
    Ceremony,
    Delayed,
    DelayedDrift,
}

/// What a run asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Intent {
    /// The fixture's default action.
    Default,
    /// The default action with one fact changed.
    Other,
}

/// One run of a verb: its exit code and the envelope it printed.
struct VerbRun {
    code: i32,
    envelope: Value,
}

fn assert_receipt(receipts: &[SubmissionReceipt], hash: &str, digest: &str) {
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].tx_hash, hash);
    assert_eq!(receipts[0].envelope_hash, digest);
}

fn assert_receipt_and_hold(
    fixture: &MainnetFixture,
    receipts: &[SubmissionReceipt],
    hash: &str,
    digest: &str,
) {
    assert_receipt(receipts, hash, digest);
    let holds =
        stellar_agent_network::policy_state::PersistedWindowStore::for_profile(fixture.name)
            .pending_reservations(&fixture.profile())
            .unwrap();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].tx_hash, hash);
    assert_eq!(holds[0].id, digest);
}

/// A child loses its response after durable exposure; a fresh process replays it.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn payment_process_lost_response_replays_without_effects() {
    use crate::Commands;
    use crate::commands::tx::status::tests::{
        STATUS_RULE, cli_status_of,
        settle_path::{scripted, success},
    };
    use crate::common::mainnet_write_fixture::{NEW_ACCOUNT, ORACLE_HOST, PRIMARY_HOST};
    use stellar_agent_core::approval::fixtures::{restore_process_keyring, save_process_keyring};
    use stellar_agent_core::profile::receipt::ReceiptStatus;
    const ID: &str = "lost-response";
    const DEST: &str = "MBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMX77777777777752TU";
    let source = stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
    if let Ok(root) = std::env::var("CLI_PAYMENT_PROCESS_ROOT") {
        use clap::Parser as _;
        let root = std::path::PathBuf::from(root);
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(&root);
        let changes = restore_process_keyring(&root.join("keys.json"));
        let _routes = crate::common::mainnet_write::set_test_routes(&[
            (PRIMARY_HOST, &std::env::var("CLI_PAYMENT_PRIMARY").unwrap()),
            (ORACLE_HOST, &std::env::var("CLI_PAYMENT_ORACLE").unwrap()),
        ]);
        let _tty = crate::common::tty::tests::test_tty(true, true);
        let _presence = crate::common::mainnet_presence::driver::install(
            crate::common::mainnet_presence::driver::fixture_credential(),
        );
        let now: u64 = std::env::var("CLI_PAYMENT_TIME").unwrap().parse().unwrap();
        let _clock = PinnedClock::new(now);
        let name = std::env::var("CLI_PAYMENT_PROFILE").unwrap();
        let verb = Verb::ALL
            .into_iter()
            .find(|v| v.name(Row::Process) == name)
            .unwrap();
        let balance = "ab".repeat(32);
        let mut args = match verb {
            Verb::Pay => vec!["pay", "--source", &source, DEST, "1 XLM", "native"],
            Verb::Claim => vec!["claim", &balance, "--source", &source],
            Verb::CreateAccount => vec![
                "accounts",
                "create",
                NEW_ACCOUNT,
                "--sponsor",
                &source,
                "--starting-balance",
                "2 XLM",
            ],
            Verb::Trustline => vec!["trustline", "--from", &source, "--asset", TRUSTLINE_ASSET],
        };
        args.extend(["--profile", &name, "--business-id", ID]);
        let cli = crate::Cli::parse_from(std::iter::once("stellar-agent").chain(args));
        let entries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let signer = stellar_agent_core::profile::schema::KeyringEntryRef::default_signer(&name);
        let _guard = stellar_agent_test_support::keyring_mock::count_entry_constructions(
            &signer.service,
            &source,
            entries.clone(),
        );
        let mode = std::env::var("CLI_PAYMENT_MODE").unwrap();
        if mode == "lost" || mode == "stall" {
            let exit = mode == "lost";
            let snapshot = root.join("keys.json");
            crate::common::render::before_render_for_test(move || {
                assert_eq!(signer_resolutions_on_this_thread(), 1);
                save_process_keyring(&snapshot, &changes);
                if exit {
                    std::process::exit(81);
                }
            });
        }
        let rendered = |code| {
            let raw = crate::common::render::take_rendered_raw_for_test();
            assert_eq!(raw.len(), 1);
            (
                code,
                crate::common::render::single_json_document(raw[0].as_bytes()),
            )
        };
        let (code, result) = match cli.command {
            Commands::Pay(args) => rendered(crate::commands::pay::run(&args).await),
            Commands::Accounts(args) => rendered(crate::commands::accounts::run(&args).await),
            Commands::Claim(args) => crate::commands::claim::tests::run_capturing(&args).await,
            Commands::Trustline(args) => {
                crate::commands::trustline::tests::run_capturing(&args).await
            }
            _ => unreachable!(),
        };
        if mode == "stall" {
            assert_eq!(code, 1, "{result}");
            assert_eq!(result["error"]["code"], "submission.tx_timeout", "{result}");
            return;
        }
        let settled = mode == "settled";
        assert_eq!(code, i32::from(!settled), "{result}");
        assert_eq!(result["data"]["status"], "replayed");

        assert_eq!(signer_resolutions_on_this_thread(), 0);
        assert_eq!(entries.load(Ordering::SeqCst), 0);
        let reply = root.join("retry.json");
        assert!(!reply.exists(), "stale retry.json");
        std::fs::write(reply, serde_json::to_vec(&result).unwrap()).unwrap();
        return;
    }
    for (verb, stall) in Verb::ALL
        .into_iter()
        .flat_map(|verb| [(verb, false), (verb, true)])
    {
        let name = verb.name(Row::Process);
        let missing = json!({"status":"NOT_FOUND", "latestLedger":1002, "oldestLedger":1});
        let answers = Arc::new(std::sync::Mutex::new([
            Some(missing.clone()),
            Some(missing),
        ]));
        let endpoint = |role| scripted(verb.ledger(), &answers, role);
        let primary = endpoint(0);
        if stall {
            primary.stall_after("sendTransaction", 0, std::time::Duration::from_secs(60));
        }
        let fixture = Spec::new(name)
            .rules(vec![
                pay_rule("require_approval", ""),
                create_rule("require_approval", ""),
                claim_rule("require_approval", ""),
                trustline_rule("require_approval", ""),
                STATUS_RULE.to_owned(),
            ])
            .record_process_keys()
            .submit_timeout_seconds(1)
            .primary(primary)
            .oracle(endpoint(1))
            .build()
            .await;
        let profile = fixture.profile();
        let root = profile.audit_log_path.parent().unwrap().to_owned();
        fixture.save_process_keyring(&root.join("keys.json"));
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(name);
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let clock = PinnedClock::new(now);
        let run_child = |mode: &str| {
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.arg("--exact")
                .arg("common::operation_replay_tests::payment_process_lost_response_replays_without_effects")
                .env("CLI_PAYMENT_PROFILE", name)
                .env("CLI_PAYMENT_PROCESS_ROOT", &root)
                .env("CLI_PAYMENT_PRIMARY", fixture.primary.uri())
                .env("CLI_PAYMENT_ORACLE", fixture.oracle.uri())
                .env("CLI_PAYMENT_TIME", stellar_agent_network::clock::now_ms().unwrap().to_string())
                .env("CLI_PAYMENT_MODE", mode);
            tokio::task::spawn_blocking(move || cmd.output().unwrap())
        };
        let lost = run_child(if stall { "stall" } else { "lost" })
            .await
            .unwrap();
        assert_eq!(
            lost.status.code(),
            Some(if stall { 0 } else { 81 }),
            "first child: {} {}",
            String::from_utf8_lossy(&lost.stdout),
            String::from_utf8_lossy(&lost.stderr)
        );
        if !stall {
            assert!(!String::from_utf8_lossy(&lost.stdout).contains("\"ok\":true"));
        }
        let requests = fixture.primary_methods().await;
        let send = requests
            .iter()
            .position(|method| method == "sendTransaction")
            .unwrap();
        assert_eq!(
            requests[send + 1..].iter().any(|m| m == "getTransaction"),
            !stall,
            "{requests:?}"
        );
        let changes = restore_process_keyring(&root.join("keys.json"));
        let sent = fixture.sent_envelopes().await;
        assert_eq!(sent.len(), 1, "{verb:?}");
        let hash = transaction_hash_hex(&sent[0], MAINNET_PASSPHRASE);
        let max_time = stellar_agent_network::operation_entry::envelope_max_time(&sent[0]).unwrap();
        let stored = record(&fixture, ID);
        assert_eq!(stored["state"], "sent_outcome_unknown");
        let attempts = stored["attempts"].as_array().unwrap();
        assert_eq!(attempts.len(), 1);
        let exposure = &attempts[0]["exposure"]["identity"]["classic"];
        assert_eq!(exposure["tx_hash"], hash);
        assert_eq!(exposure["max_time"], max_time);
        let receipts = ReceiptStore::open(name).unwrap();
        let before_receipts = receipts.all().unwrap();
        let digest = envelope_hash(&sent[0]);
        assert_receipt_and_hold(&fixture, &before_receipts, &hash, &digest);
        let receipt = &before_receipts[0];
        assert_eq!(receipt.status, ReceiptStatus::Pending);
        assert_eq!(receipt.ledger, None);
        assert_eq!(receipt.max_time, max_time);
        let state = std::fs::read(fixture.window_path()).unwrap();
        let approvals = std::fs::read(fixture.approval_store_path()).unwrap();
        let audit = std::fs::read(&profile.audit_log_path).unwrap();
        let replay = async |mode: &str| {
            let path = root.join("retry.json");
            if path.exists() {
                std::fs::remove_file(&path).unwrap();
            }
            let child = run_child(mode).await.unwrap();
            assert!(
                child.status.success(),
                "{} {}",
                String::from_utf8_lossy(&child.stdout),
                String::from_utf8_lossy(&child.stderr)
            );
            let result: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(result["ok"], true, "{result}");
            assert_eq!(result["data"]["business_id"], ID);
            assert_eq!(result["data"]["operation"]["id"], stored["id"]);
            assert_eq!(result["data"]["operation"]["tx_hash"], hash);
            result
        };
        let result = replay("retry").await;
        assert_eq!(result["data"]["operation"]["ledger"], Value::Null);
        assert_eq!(result["data"]["next"], "wait");
        assert_eq!(result["data"]["operation"]["state"], "sent_outcome_unknown");
        assert_eq!(fixture.sent_envelopes().await, sent);
        assert!(!crate::test_rpc::sent(&fixture.oracle).await, "{verb:?}");
        assert_eq!(std::fs::read(fixture.window_path()).unwrap(), state);
        assert_eq!(
            std::fs::read(fixture.approval_store_path()).unwrap(),
            approvals
        );
        assert_eq!(receipts.all().unwrap(), before_receipts);
        assert_eq!(std::fs::read(&profile.audit_log_path).unwrap(), audit);
        if verb == Verb::Pay {
            assert_eq!(
                result["data"]["destination"], DEST,
                "retained replay carries the literal stored destination"
            );
        }
        use stellar_agent_core::audit_log::{
            BindingCheck, TipAnchor, rotation::resign_chain_root_sidecars,
            test_helpers::append_forged_entry,
        };
        let (key, anchors) = stellar_agent_network::keyring::keyed_audit_access(
            &profile,
            name,
            BindingCheck::CheckOnly,
        )
        .unwrap()
        .into_parts();
        let restore_pending = crate::common::approval_fixture::audit_restore(
            &profile.audit_log_path,
            anchors.as_ref(),
        );
        let pending_tip = anchors.load_anchor().unwrap().unwrap();
        clock.hand.set(
            (max_time + stellar_agent_network::policy_state::RECOVERY_EXPIRY_MARGIN_SECS) * 1000,
        );
        *answers.lock().unwrap() =
            [2001, 2002].map(|latest| Some(success(&hash, &sent[0], max_time - 5, latest)));
        let resolutions = signer_resolutions_on_this_thread();
        let (code, status) = cli_status_of(&fixture, &hash).await;
        assert_eq!(code, 0, "{verb:?}: {status}");
        assert_eq!(status["data"]["chain_status"], "SUCCESS", "{status}");
        assert_eq!(status["data"]["ledger"], 1005);
        assert_eq!(record(&fixture, ID)["state"], "succeeded");
        let receipts = ReceiptStore::open(name).unwrap().all().unwrap();
        assert_receipt(&receipts, &hash, &digest);
        let settled = &receipts[0];
        assert_eq!(settled.ledger, Some(1005));
        assert_eq!(settled.status, ReceiptStatus::Success);
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(name);
        let check = |ledger| {
            crate::common::payment_proof::settled_payment(
                name,
                &profile,
                ID,
                &crate::common::payment_proof::ProvenPayment {
                    tx_hash: hash.clone(),
                    ledger,
                },
            )
        };
        let settled_tip = anchors.load_anchor().unwrap().unwrap();
        anchors.store_anchor(&pending_tip).unwrap();
        assert_eq!(check(1005).unwrap_err(), "anchor_mismatch");
        assert_eq!(anchors.load_anchor().unwrap(), Some(pending_tip));
        anchors.store_anchor(&settled_tip).unwrap();
        let snapshot = {
            assert_eq!(check(1006).unwrap_err(), "operation_unsettled");
            check(1005).unwrap()
        };
        save_process_keyring(&root.join("keys.json"), &changes);
        let result = replay("settled").await;
        assert_eq!(result["data"]["operation"]["state"], "succeeded");
        assert_eq!(result["data"]["operation"]["ledger"], 1005);

        assert_eq!(check(1005).unwrap(), snapshot);
        if verb == Verb::Pay && stall {
            use stellar_agent_core::audit_log::{
                EventKind, test_helpers::verified_audit_entries_from_path,
            };
            let restore_settled = crate::common::approval_fixture::audit_restore(
                &profile.audit_log_path,
                anchors.as_ref(),
            );
            let row = verified_audit_entries_from_path(&profile.audit_log_path)
                .into_iter()
                .find(|row| {
                    matches!(&row.event_kind, EventKind::OperationTransition { step, .. } if step == "succeeded")
                })
                .unwrap();
            restore_pending();
            assert_eq!(check(1005).unwrap_err(), "transition_count_invalid");
            for (attempt, prior) in [(2, "sent_outcome_unknown"), (1, "awaiting_approval")] {
                restore_pending();
                let mut changed = row.clone();
                if let EventKind::OperationTransition {
                    attempt_index,
                    from_state,
                    ..
                } = &mut changed.event_kind
                {
                    *attempt_index = Some(attempt);
                    *from_state = Some(prior.to_owned());
                }
                crate::common::approval_fixture::seed_writer(&profile, name)
                    .unwrap()
                    .write_entry(changed)
                    .unwrap();
                assert_eq!(check(1005).unwrap_err(), "transition_mismatch");
            }

            // A keyed root and a matching tip can predate mandatory entry tags.
            let path = &profile.audit_log_path;
            std::fs::write(path, []).unwrap();
            let tip = append_forged_entry(path, row, |_| None);
            resign_chain_root_sidecars(path, &key).unwrap();
            anchors
                .store_anchor(&TipAnchor::new(1, tip, path.metadata().unwrap().len()))
                .unwrap();
            assert_eq!(check(1005).unwrap_err(), "audit_unverified");
            restore_settled();

            let inbox = fixture.approval_store_path();
            let original = std::fs::read(&inbox).unwrap();
            std::fs::write(&inbox, [original.as_slice(), b"\n"].concat()).unwrap();
            assert_ne!(check(1005).unwrap(), snapshot, "changed inbox");
            std::fs::write(inbox, original).unwrap();

            // Advance the authenticated generation without changing the operation.
            stellar_agent_network::policy_state::PersistedWindowStore::for_profile(name)
                .record_and_persist(&profile, &[])
                .unwrap();
            assert_ne!(check(1005).unwrap(), snapshot, "changed window");
        }
        assert_eq!(fixture.pending_reservations(), 0);
        assert_eq!(signer_resolutions_on_this_thread(), resolutions);
        assert_eq!(fixture.sent_envelopes().await, sent);
        assert!(!crate::test_rpc::sent(&fixture.oracle).await, "{verb:?}");
    }
}

impl VerbRun {
    fn error_code(&self) -> &str {
        self.envelope["error"]["code"].as_str().unwrap_or("")
    }
}

impl Verb {
    const ALL: [Self; 4] = [Self::Pay, Self::Claim, Self::CreateAccount, Self::Trustline];

    /// The profile name of the fixture serving `row`, unique in the
    /// process because the audit writer registry is process-wide.
    fn name(self, row: Row) -> &'static str {
        match (row, self) {
            (Row::Process, Self::Pay) => "process-replay-pay",
            (Row::Process, Self::Claim) => "process-replay-claim",
            (Row::Process, Self::CreateAccount) => "process-replay-create",
            (Row::Process, Self::Trustline) => "process-replay-trustline",
            (Row::Replay, Self::Pay) => "replay-pay",
            (Row::Replay, Self::Claim) => "replay-claim",
            (Row::Replay, Self::CreateAccount) => "replay-create",
            (Row::Replay, Self::Trustline) => "replay-trustline",
            (Row::Conflict, Self::Pay) => "conflict-pay",
            (Row::Conflict, Self::Claim) => "conflict-claim",
            (Row::Conflict, Self::CreateAccount) => "conflict-create",
            (Row::Conflict, Self::Trustline) => "conflict-trustline",
            (Row::Required, Self::Pay) => "required-pay",
            (Row::Required, Self::Claim) => "required-claim",
            (Row::Required, Self::CreateAccount) => "required-create",
            (Row::Required, Self::Trustline) => "required-trustline",
            (Row::Testnet, Self::Pay) => "testnet-echo-pay",
            (Row::Testnet, Self::Claim) => "testnet-echo-claim",
            (Row::Testnet, Self::CreateAccount) => "testnet-echo-create",
            (Row::Testnet, Self::Trustline) => "testnet-echo-trustline",
            (Row::Facade, Self::Pay) => "testnet-facade-pay",
            (Row::Facade, Self::Claim) => "testnet-facade-claim",
            (Row::Facade, Self::CreateAccount) => "testnet-facade-create",
            (Row::Facade, Self::Trustline) => "testnet-facade-trustline",
            (Row::Ceremony, Self::Pay) => "ceremony-pay",
            (Row::Ceremony, Self::Claim) => "ceremony-claim",
            (Row::Ceremony, Self::CreateAccount) => "ceremony-create",
            (Row::Ceremony, Self::Trustline) => "ceremony-trustline",
            (Row::Delayed, Self::Pay) => "delayed-pay",
            (Row::Delayed, Self::Claim) => "delayed-claim",
            (Row::Delayed, Self::CreateAccount) => "delayed-create",
            (Row::Delayed, Self::Trustline) => "delayed-trustline",
            (Row::DelayedDrift, Self::Pay) => "delayed-drift-pay",
            (Row::DelayedDrift, Self::Claim) => "delayed-drift-claim",
            (Row::DelayedDrift, Self::CreateAccount) => "delayed-drift-create",
            (Row::DelayedDrift, Self::Trustline) => "delayed-drift-trustline",
        }
    }

    fn ledger(self) -> ClassicRpc {
        match self {
            Self::Pay | Self::CreateAccount => {
                crate::commands::tx::status::tests::settle_path::funded()
            }
            Self::Claim => claim::ledger(true, 100_000_000),
            Self::Trustline => trustline::ledger(true, 0),
        }
    }

    fn spec(self, row: Row) -> Spec {
        let name = self.name(row);
        match self {
            Self::Pay | Self::CreateAccount => Spec::new(name),
            Self::Claim => claim::spec(name),
            Self::Trustline => trustline::spec(name),
        }
    }

    async fn mainnet(self, row: Row) -> MainnetFixture {
        self.spec(row).build().await
    }

    /// The testnet fixture of the verb for `row`, its rules on
    /// `stellar:testnet`.
    async fn testnet(self, row: Row) -> MainnetFixture {
        let agent = stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
        let spec = Spec::new(self.name(row)).testnet().rules(vec![
            pay_rule("allow", ""),
            create_rule("allow", ""),
            claim_rule("allow", ""),
            trustline_rule("allow", ""),
        ]);
        match self {
            Self::Pay => spec.primary(ClassicRpc::testnet(&[&agent, DESTINATION])),
            Self::CreateAccount => {
                spec.primary(ClassicRpc::testnet(&[&agent, DESTINATION, ISSUER]))
            }
            Self::Claim => spec.primary(claim::ledger(false, 100_000_000)),
            Self::Trustline => spec.primary(trustline::ledger(false, 0)).rules(vec![
                trustline_rule("allow", "").replace(TRUSTLINE_ASSET, &testnet_asset()),
            ]),
        }
        .build()
        .await
    }

    /// Runs the verb on `fixture` under `business_id` for `intent` with
    /// the `auto` fee; a testnet fixture signs from the seed in [`AGENT_VAR`].
    async fn run(
        self,
        fixture: &MainnetFixture,
        business_id: Option<&str>,
        intent: Intent,
        testnet: bool,
    ) -> VerbRun {
        let business_id = business_id.map(str::to_owned);
        let other = intent == Intent::Other;
        let signer = testnet.then(|| AGENT_VAR.to_owned());
        let (code, envelope) = match self {
            Self::Pay => {
                let mut args = pay::mainnet_args(fixture);
                args.fee = Some("auto".to_owned());
                args.business_id = business_id;
                args.secret_env = signer;
                if other {
                    args.amount = "2 XLM".to_owned();
                }
                let run = pay::run(fixture, &args).await;
                (run.code, run.envelope)
            }
            Self::Claim => {
                let mut args = claim::mainnet_args(fixture);
                args.fee = Some("auto".to_owned());
                args.business_id = business_id;
                args.secret_env = signer;
                if other {
                    // A claim is named by its balance; another one is
                    // another claim.
                    args.balance_id = "cd".repeat(32);
                }
                let run = claim::run(fixture, &args).await;
                (run.code, run.envelope)
            }
            Self::CreateAccount => {
                let mut args = create::mainnet_args(fixture);
                args.fee = Some("auto".to_owned());
                args.business_id = business_id;
                args.secret_env = signer;
                if other {
                    args.starting_balance = Some("3 XLM".to_owned());
                }
                let run = create::run(fixture, &args).await;
                (run.code, run.envelope)
            }
            Self::Trustline => {
                let mut args = trustline::mainnet_args(fixture);
                args.classic_base = Some("auto".to_owned());
                args.business_id = business_id;
                if testnet {
                    args.asset = testnet_asset();
                }
                if other {
                    args.limit_stroops = Some(10_000_000);
                }
                let run = trustline::run(fixture, &args).await;
                (run.code, run.envelope)
            }
        };
        VerbRun { code, envelope }
    }

    /// Runs the verb on `fixture` under `business_id` with table output and
    /// returns its exit code and the text it printed. A verb whose one output
    /// form is its JSON envelope gives `None`.
    async fn run_text(self, fixture: &MainnetFixture, business_id: &str) -> Option<(i32, String)> {
        use stellar_agent_core::envelope::OutputFormat;
        let business_id = Some(business_id.to_owned());
        take_printed_replays_for_test();
        Some(match self {
            Self::Pay => {
                let mut args = pay::mainnet_args(fixture);
                args.business_id = business_id;
                args.output = OutputFormat::Table;
                let code = pay::run_code(fixture, &args).await;
                (code, take_printed_replays_for_test().join("\n"))
            }
            Self::Claim => {
                let mut args = claim::mainnet_args(fixture);
                args.business_id = business_id;
                args.output = OutputFormat::Table;
                claim::run_text(fixture, &args).await
            }
            Self::CreateAccount => {
                let mut args = create::mainnet_args(fixture);
                args.business_id = business_id;
                args.output = OutputFormat::Table;
                let code = create::run_code(fixture, &args).await;
                (code, take_printed_replays_for_test().join("\n"))
            }
            Self::Trustline => return None,
        })
    }
}

/// The USDC asset of the testnet issuer the wallet pins.
fn testnet_asset() -> String {
    format!("USDC:{}", trustline::TESTNET_ISSUER)
}

/// The operations section of the fixture's window file, `null` without one.
fn operations(fixture: &MainnetFixture) -> Value {
    if !fixture.window_path().exists() {
        return Value::Null;
    }
    fixture.window_body()["operations"].clone()
}

/// The one operation record under `business_id`.
fn record(fixture: &MainnetFixture, business_id: &str) -> Value {
    let found: Vec<Value> = operations(fixture)["records"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|record| record["business_id"] == business_id)
        .collect();
    assert_eq!(found.len(), 1, "one record under {business_id}: {found:?}");
    found[0].clone()
}

/// Everything a run that does no new work leaves as it is.
#[derive(Debug, PartialEq)]
struct Effects {
    ceremonies: usize,
    summaries: Vec<String>,
    pending_entries: usize,
    sent: usize,
    oracle_sent: bool,
    resolutions: usize,
    audit: Vec<u8>,
    audit_rows: usize,
    receipts: Vec<SubmissionReceipt>,
    entries: Value,
    operations: Value,
}

impl Effects {
    async fn of(fixture: &MainnetFixture) -> Self {
        let window = fixture.window_body();
        Self {
            ceremonies: fixture.ceremonies().len(),
            summaries: fixture.summaries(),
            pending_entries: fixture.pending_entries().len(),
            sent: fixture.sent_envelopes().await.len(),
            oracle_sent: crate::test_rpc::sent(&fixture.oracle).await,
            resolutions: signer_resolutions_on_this_thread(),
            audit: std::fs::read(fixture.profile().audit_log_path).unwrap_or_default(),
            audit_rows: fixture.audit_row_count(),
            receipts: ReceiptStore::open(fixture.name).unwrap().all().unwrap(),
            entries: window["entries"].clone(),
            operations: window["operations"].clone(),
        }
    }
}

/// The primary requests a rerun sends before its lookup answers. They are the
/// endpoint identity and readiness checks, then the reads each verb makes under
/// the readiness deadline. A payment, an account creation and a claim, whose
/// identity the arguments name, read nothing. A trustline reads the issuer and
/// the source.
fn methods_before_lookup(verb: Verb) -> Vec<String> {
    let checks = ["getNetwork", "getHealth", "getLedgers"];
    let reads: &[&str] = match verb {
        Verb::Pay | Verb::CreateAccount | Verb::Claim => &[],
        Verb::Trustline => &["getLedgerEntries"; 2],
    };
    checks
        .iter()
        .chain(reads)
        .map(|method| (*method).to_owned())
        .collect()
}

/// A rerun of each value verb under the business id of its completed run prints
/// the stored state with the verb's exit code for it. It prints its JSON
/// envelope and, with table output, one line. It runs no confirmation ceremony:
/// no summary, no pending entry, no send, no audit row and no record change
/// follow the first run, and the rerun builds nothing.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn every_value_verb_replays_its_business_id() {
    for verb in Verb::ALL {
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = reads.clone();
        let signer = stellar_agent_core::profile::schema::KeyringEntryRef::default_signer(
            verb.name(Row::Replay),
        );
        let hook = stellar_agent_test_support::keyring_mock::ReadHook::new(
            &signer.service,
            &stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED),
            Arc::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        );
        let fixture = verb
            .spec(Row::Replay)
            .keyring_read_hooks(vec![hook])
            .build()
            .await;
        let initial = reads.load(Ordering::SeqCst);
        let id = fresh_business_id();
        let first = verb.run(&fixture, Some(&id), Intent::Default, false).await;
        assert_eq!(first.code, 0, "{verb:?}: {}", first.envelope);
        assert_eq!(fixture.ceremonies().len(), 1, "{verb:?}");
        let stored = record(&fixture, &id);
        let before = Effects::of(&fixture).await;
        let signed = reads.load(Ordering::SeqCst);
        assert!(signed > initial);
        let sent = fixture.sent_envelopes().await;
        let hash = transaction_hash_hex(&sent[0], MAINNET_PASSPHRASE);
        assert_receipt_and_hold(&fixture, &before.receipts, &hash, &envelope_hash(&sent[0]));
        let requests = fixture.primary_methods().await.len();

        let retried = verb.run(&fixture, Some(&id), Intent::Default, false).await;
        assert_eq!(
            fixture.primary_methods().await[requests..],
            methods_before_lookup(verb),
            "{verb:?}: the rerun reads no fee and builds nothing"
        );
        let data = &retried.envelope["data"];
        assert_eq!(
            retried.envelope["ok"], true,
            "{verb:?}: {}",
            retried.envelope
        );
        assert_eq!(data["status"], "replayed", "{verb:?}");
        assert_eq!(data["business_id"], id.as_str(), "{verb:?}");
        assert_eq!(data["operation"]["id"], stored["id"], "{verb:?}");
        assert_eq!(data["operation"]["state"], stored["state"], "{verb:?}");
        assert_eq!(stored["state"], "sent_outcome_unknown", "{verb:?}");
        assert_eq!(data["next"], "wait", "{verb:?}");
        let operation = &data["operation"];
        assert_eq!(operation.get("tx_hash"), Some(&json!(hash)));
        for key in ["ledger", "error_code"] {
            assert_eq!(operation.get(key), Some(&Value::Null), "{key}");
        }
        if verb == Verb::Pay {
            assert_eq!(data["destination"], DESTINATION, "{verb:?}");
        } else {
            assert!(data.get("destination").is_none(), "{verb:?}");
        }
        assert!(data.get("destinations").is_none(), "{verb:?}");
        assert_eq!(retried.code, 1, "{verb:?}: the unknown-outcome exit code");
        assert_eq!(Effects::of(&fixture).await, before, "{verb:?}");
        assert_eq!(reads.load(Ordering::SeqCst), signed, "{verb:?}");

        if let Some((code, text)) = verb.run_text(&fixture, &id).await {
            let tx_hash = stellar_agent_network::submit::redact_tx_hash(
                stored["result"]["tx_hash"].as_str().unwrap(),
            );
            let destination = if verb == Verb::Pay {
                format!("  destination {DESTINATION}")
            } else {
                String::new()
            };
            assert_eq!(
                text.trim_end(),
                format!(
                    "Operation replayed: business_id {id}  state sent_outcome_unknown  \
                     tx_hash {tx_hash}{destination}  next wait"
                ),
                "{verb:?}: one line"
            );
            assert_eq!(code, 1, "{verb:?}: the unknown-outcome exit code");
            assert_eq!(Effects::of(&fixture).await, before, "{verb:?}");
            assert_eq!(reads.load(Ordering::SeqCst), signed, "{verb:?}");
        }
    }
}

/// The state of the record under `business_id` in the window file at
/// `path`; `None` without a file or a record.
fn stored_state(path: &std::path::Path, business_id: &str) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let body: Value = serde_json::from_slice(bytes.get(32..)?).ok()?;
    body["operations"]["records"]
        .as_array()?
        .iter()
        .find(|record| record["business_id"] == business_id)
        .and_then(|record| record["state"].as_str().map(str::to_owned))
}

/// Each value verb opens its operation record and its durable approval record
/// before the confirmation ceremony. A probe inside the ceremony reads the
/// window file and finds the record under the run's business id
/// `awaiting_approval` before the ceremony answers.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn every_value_verb_opens_the_record_before_the_ceremony() {
    for verb in Verb::ALL {
        let mut fixture = verb.mainnet(Row::Ceremony).await;
        let id = fresh_business_id();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let observed = Arc::clone(&seen);
        let path = fixture.window_path();
        let probe_id = id.clone();
        let mut answer = crate::common::mainnet_presence::driver::fixture_credential();
        fixture.present_with(move |ceremony| {
            observed
                .lock()
                .unwrap()
                .push(stored_state(&path, &probe_id));
            answer(ceremony)
        });

        let run = verb.run(&fixture, Some(&id), Intent::Default, false).await;
        assert_eq!(run.code, 0, "{verb:?}: {}", run.envelope);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![Some("awaiting_approval".to_owned())],
            "{verb:?}: the record is open when the ceremony runs"
        );
        assert_eq!(record(&fixture, &id)["state"], "sent_outcome_unknown");
    }
}

/// An endpoint holding the agent's claimable balance until `gone` is set,
/// and answering every later read of it with no entry.
fn vanishing_balance(gone: &Arc<AtomicBool>) -> ClassicRpc {
    use stellar_xdr::{LedgerKey, Limits, ReadXdr as _};
    let gone = Arc::clone(gone);
    claim::ledger(true, 100_000_000).with_script(move |method, _, body| {
        let reads_the_balance = body["params"]["keys"].as_array().is_some_and(|keys| {
            keys.iter().any(|key| {
                key.as_str().is_some_and(|key| {
                    matches!(
                        LedgerKey::from_xdr_base64(key, Limits::none()),
                        Ok(LedgerKey::ClaimableBalance(_))
                    )
                })
            })
        });
        (gone.load(Ordering::SeqCst) && method == "getLedgerEntries" && reads_the_balance)
            .then(|| json!({ "entries": [], "latestLedger": 1001 }))
    })
}

/// A claim rerun after its balance left the ledger prints the stored claim
/// under its business id and does no new work. A claim under an unknown id
/// keeps the ledger's refusal.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn a_claim_rerun_after_its_balance_left_replays_the_stored_claim() {
    let gone = Arc::new(AtomicBool::new(false));
    let fixture = Spec::new("replay-absent-claim")
        .primary(vanishing_balance(&gone))
        .oracle(vanishing_balance(&gone))
        .build()
        .await;
    let id = fresh_business_id();
    let first = Verb::Claim
        .run(&fixture, Some(&id), Intent::Default, false)
        .await;
    assert_eq!(first.code, 0, "{}", first.envelope);
    let stored = record(&fixture, &id);
    gone.store(true, Ordering::SeqCst);
    let before = Effects::of(&fixture).await;

    let retried = Verb::Claim
        .run(&fixture, Some(&id), Intent::Default, false)
        .await;
    assert_eq!(
        retried.envelope["data"]["status"], "replayed",
        "{}",
        retried.envelope
    );
    assert_eq!(retried.envelope["data"]["operation"]["id"], stored["id"]);
    assert_eq!(
        retried.envelope["data"]["operation"]["state"],
        stored["state"]
    );
    assert_eq!(retried.code, replay_exit_code_of(&stored));
    assert_eq!(Effects::of(&fixture).await, before);

    let fresh = fresh_business_id();
    let pass_from = stellar_agent_network::clock::now_ms().unwrap();
    let other = Verb::Claim
        .run(&fixture, Some(&fresh), Intent::Default, false)
        .await;
    let pass_to = stellar_agent_network::clock::now_ms().unwrap();
    assert_eq!(other.code, 1, "{}", other.envelope);
    assert_eq!(
        other.error_code(),
        "claim.balance_not_found",
        "{}",
        other.envelope
    );
    assert_eq!(fixture.ceremonies().len(), before.ceremonies);
    assert_eq!(fixture.sent_envelopes().await.len(), before.sent);
    assert_no_recovery_state_before_eligibility(
        &operations(&fixture),
        &before.operations,
        &fresh,
        pass_from..=pass_to,
    );
}

/// A run under the fresh id `fresh` refuses after the reconciliation pass.
/// The stored attempt waits in `sent_outcome_unknown` before its recovery
/// eligibility at `(max_time + 6) * 1000`, later than the pass window
/// `pass_ms`, so the pass reserves nothing and writes no recovery state.
///
/// No record or tombstone opens, the record count stays, and the whole
/// operations object keeps its earlier value.
fn assert_no_recovery_state_before_eligibility(
    after: &Value,
    before: &Value,
    fresh: &str,
    pass_ms: std::ops::RangeInclusive<u64>,
) {
    let count = |operations: &Value| operations["records"].as_array().map(Vec::len);
    assert_eq!(count(after), count(before), "the record count stays");
    for section in ["records", "tombstones"] {
        assert!(
            after[section]
                .as_array()
                .into_iter()
                .flatten()
                .all(|entry| entry["business_id"] != fresh),
            "nothing opens under {fresh} in {section}"
        );
    }
    let max_time =
        before["records"][0]["attempts"][0]["exposure"]["identity"]["classic"]["max_time"]
            .as_u64()
            .unwrap();
    assert!((max_time + 6) * 1_000 > *pass_ms.end(), "{max_time}");
    assert_eq!(after, before, "a pass before eligibility writes nothing");
}

/// An endpoint holding the agent's claimable balance, whose claimant
/// predicate reads as expired once `expired` is set.
fn expiring_balance(expired: &Arc<AtomicBool>) -> ClassicRpc {
    use stellar_xdr::{
        AccountId, ClaimPredicate, ClaimableBalanceEntry, ClaimableBalanceEntryExt,
        ClaimableBalanceId, Claimant, ClaimantV0, Hash, LedgerEntryData, LedgerKey, Limits,
        PublicKey, ReadXdr as _, Uint256, WriteXdr as _,
    };
    let agent = stellar_agent_test_support::signed_envelope::account_id_for_seed(AGENT_SEED);
    let destination = stellar_strkey::ed25519::PublicKey::from_string(&agent).unwrap();
    let expired_entry = LedgerEntryData::ClaimableBalance(ClaimableBalanceEntry {
        balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([0xab; 32])),
        claimants: vec![Claimant::ClaimantTypeV0(ClaimantV0 {
            destination: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(destination.0))),
            predicate: ClaimPredicate::BeforeAbsoluteTime(1),
        })]
        .try_into()
        .unwrap(),
        asset: stellar_xdr::Asset::Native,
        amount: 100_000_000,
        ext: ClaimableBalanceEntryExt::V0,
    })
    .to_xdr_base64(Limits::none())
    .unwrap();
    let expired = Arc::clone(expired);
    claim::ledger(true, 100_000_000).with_script(move |method, _, body| {
        let key = body["params"]["keys"].as_array().and_then(|keys| {
            keys.iter().find_map(|key| {
                let text = key.as_str()?;
                matches!(
                    LedgerKey::from_xdr_base64(text, Limits::none()),
                    Ok(LedgerKey::ClaimableBalance(_))
                )
                .then(|| text.to_owned())
            })
        })?;
        (expired.load(Ordering::SeqCst) && method == "getLedgerEntries").then(|| {
            json!({
                "entries": [{"key": key, "xdr": expired_entry, "lastModifiedLedgerSeq": 1000}],
                "latestLedger": 1001
            })
        })
    })
}

/// A claim rerun under the business id of its run of unknown outcome prints the
/// stored claim once the claimant predicate expired. The lookup precedes the
/// balance read and the predicate check, whose answer changed once the claim
/// ran. A claim under an unknown id keeps the predicate refusal. Its dispatch
/// runs once the stored attempt is due, so the recovery driver reserves one
/// automatic run for it and stores a stop with an automatic retry time.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn claim_replays_its_business_id_after_the_predicate_expires() {
    let expired = Arc::new(AtomicBool::new(false));
    let endpoints = [expiring_balance(&expired), expiring_balance(&expired)];
    let fixture = Spec::new("replay-expired-claim")
        .primary(endpoints[0].clone())
        .oracle(endpoints[1].clone())
        .build()
        .await;
    let id = fresh_business_id();
    let first = Verb::Claim
        .run(&fixture, Some(&id), Intent::Default, false)
        .await;
    assert_eq!(first.code, 0, "{}", first.envelope);
    let stored = record(&fixture, &id);
    assert_eq!(stored["state"], "sent_outcome_unknown");
    expired.store(true, Ordering::SeqCst);
    let before = Effects::of(&fixture).await;
    let requests = fixture.primary_methods().await.len();

    let retried = Verb::Claim
        .run(&fixture, Some(&id), Intent::Default, false)
        .await;
    let data = &retried.envelope["data"];
    assert_eq!(data["status"], "replayed", "{}", retried.envelope);
    assert_eq!(data["operation"]["id"], stored["id"]);
    assert_eq!(data["operation"]["state"], "sent_outcome_unknown");
    assert_eq!(data["next"], "wait");
    assert_eq!(retried.code, 1, "the unknown-outcome exit code");
    assert_eq!(
        fixture.primary_methods().await[requests..],
        methods_before_lookup(Verb::Claim),
        "the balance is not read"
    );
    assert_eq!(Effects::of(&fixture).await, before);

    // The stored attempt is due at (max_time + 6) * 1000. Health reads,
    // which recovery checks against the moved clock, report a close at that
    // clock; ledger pages, which the readiness check holds against the host
    // clock, keep the host clock.
    let max_time = stored["attempts"][0]["exposure"]["identity"]["classic"]["max_time"]
        .as_u64()
        .unwrap();
    let due_ms = (max_time + 6) * 1_000;
    let system_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let _clock = stellar_agent_network::clock::set_now_ms_for_test(due_ms + 1_000);
    for endpoint in &endpoints {
        endpoint.close_health_ahead(due_ms / 1_000 + 1 - system_secs);
    }
    let fresh = fresh_business_id();
    let mark = fixture.primary_methods().await.len();
    let other = Verb::Claim
        .run(&fixture, Some(&fresh), Intent::Default, false)
        .await;
    let sent = fixture.primary_methods().await[mark..].to_vec();
    assert_eq!(other.code, 1, "{}", other.envelope);
    assert_eq!(
        other.error_code(),
        "claim.predicate_not_satisfied",
        "{}",
        other.envelope
    );
    assert_eq!(fixture.ceremonies().len(), before.ceremonies);
    let after = operations(&fixture);
    let count = |operations: &Value| operations["records"].as_array().map(Vec::len);
    assert_eq!(
        count(&after),
        count(&before.operations),
        "the record count stays"
    );
    assert!(
        after["records"]
            .as_array()
            .into_iter()
            .flatten()
            .all(|entry| entry["business_id"] != fresh.as_str()),
        "nothing opens under {fresh}"
    );
    // Dispatch reached the driver: one automatic run and its stop.
    let run = &record(&fixture, &id)["attempts"][0]["recovery_run"];
    assert_eq!(run["automatic_runs"], 1, "{run} after {sent:?}");
    assert_eq!(run["phase"], "stopped", "{run}");
    assert_eq!(run["stop"]["class"], "automatic", "{run}");
    assert!(run["stop"]["earliest_retry_ms"].as_u64().is_some(), "{run}");
}

/// The exit code a replay of the stored record `stored` returns.
fn replay_exit_code_of(stored: &Value) -> i32 {
    i32::from(stored["state"] != "succeeded")
}

/// Another intent under the business id of a completed run refuses with
/// `operation.business_id_conflict` before the confirmation ceremony:
/// nothing is signed or sent and the record stays as it is.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn every_value_verb_refuses_another_intent_under_its_business_id() {
    for verb in Verb::ALL {
        let fixture = verb.mainnet(Row::Conflict).await;
        let id = fresh_business_id();
        let first = verb.run(&fixture, Some(&id), Intent::Default, false).await;
        assert_eq!(first.code, 0, "{verb:?}: {}", first.envelope);
        let before = Effects::of(&fixture).await;
        let requests = fixture.primary_methods().await.len();

        let other = verb.run(&fixture, Some(&id), Intent::Other, false).await;
        assert_eq!(
            fixture.primary_methods().await[requests..],
            methods_before_lookup(verb),
            "{verb:?}: the conflict reads no fee and builds nothing"
        );
        assert_eq!(other.code, 1, "{verb:?}: {}", other.envelope);
        assert_eq!(
            other.error_code(),
            "operation.business_id_conflict",
            "{verb:?}: {}",
            other.envelope
        );
        assert_eq!(Effects::of(&fixture).await, before, "{verb:?}");
    }
}

/// A mainnet run without a business id refuses with
/// `validation.business_id_required`, and one with a malformed id with
/// `validation.business_id_invalid`. Both refuse before the confirmation
/// ceremony and without a record, a signature or a send.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn every_value_verb_refuses_mainnet_without_a_business_id() {
    for verb in Verb::ALL {
        let fixture = verb.mainnet(Row::Required).await;
        for (raw, code) in [
            (None, "validation.business_id_required"),
            (Some(""), "validation.business_id_required"),
            (Some("two words"), "validation.business_id_invalid"),
        ] {
            let run = verb.run(&fixture, raw, Intent::Default, false).await;
            assert_eq!(run.code, 1, "{verb:?} {raw:?}: {}", run.envelope);
            assert_eq!(run.error_code(), code, "{verb:?} {raw:?}: {}", run.envelope);
            assert!(fixture.ceremonies().is_empty(), "{verb:?} {raw:?}");
            assert!(fixture.pending_entries().is_empty(), "{verb:?} {raw:?}");
            assert!(
                fixture.sent_envelopes().await.is_empty(),
                "{verb:?} {raw:?}"
            );
            assert!(operations(&fixture).is_null(), "{verb:?} {raw:?}");
        }
    }
}

/// On testnet each value verb validates a supplied business id, echoes it
/// in its result, and keeps no record of it; a malformed id refuses before
/// anything is sent.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn testnet_verbs_echo_the_business_id() {
    for verb in Verb::ALL {
        let fixture = verb.testnet(Row::Testnet).await;
        let run = verb
            .run(&fixture, Some("order-7"), Intent::Default, true)
            .await;
        assert_eq!(run.code, 0, "{verb:?}: {}", run.envelope);
        assert_eq!(
            run.envelope["data"]["business_id"], "order-7",
            "{verb:?}: {}",
            run.envelope
        );
        assert_eq!(fixture.sent_envelopes().await.len(), 1, "{verb:?}");
        assert!(operations(&fixture).is_null(), "{verb:?}: no record");

        let refused = verb
            .run(&fixture, Some("two words"), Intent::Default, true)
            .await;
        assert_eq!(refused.code, 1, "{verb:?}: {}", refused.envelope);
        assert_eq!(
            refused.error_code(),
            "validation.business_id_invalid",
            "{verb:?}: {}",
            refused.envelope
        );
        assert_eq!(fixture.sent_envelopes().await.len(), 1, "{verb:?}");
    }
}

/// On testnet each value verb, with a business id, without one, and with a
/// malformed one, makes no approval facade call, reads included. A read
/// through the facade afterward counts one, so the count observes the
/// fixture's window-state file.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn off_mainnet_producers_call_no_facade() {
    use stellar_agent_network::policy_state::{
        ApprovalStatus, PersistedWindowStore, approvals::facade_calls,
    };
    for verb in Verb::ALL {
        let fixture = verb.testnet(Row::Facade).await;
        let store = PersistedWindowStore::for_profile(verb.name(Row::Facade));
        let before = facade_calls::count(store.path());
        for (business_id, code) in [(Some("order-7"), 0), (None, 0), (Some("two words"), 1)] {
            let run = verb.run(&fixture, business_id, Intent::Default, true).await;
            assert_eq!(run.code, code, "{verb:?} {business_id:?}: {}", run.envelope);
        }
        assert_eq!(fixture.sent_envelopes().await.len(), 2, "{verb:?}");
        assert_eq!(
            facade_calls::count(store.path()),
            before,
            "{verb:?}: off mainnet makes no facade call"
        );
        let profile = fixture.profile();
        ApprovalStatus::new(&store, &profile)
            .find_by_operation(OperationId::from_bytes([0x5a; 16]))
            .unwrap();
        assert_eq!(facade_calls::count(store.path()), before + 1, "{verb:?}");
    }
}

/// The exit code of a replayed run: `0` for a succeeded operation, the
/// unknown-outcome code `1` while the outcome is open, and `1` for every
/// other state.
#[test]
fn replay_exit_codes_follow_the_state() {
    for state in OperationState::ALL {
        let view = OperationView {
            operation_id: OperationId::from_bytes([0x5a; 16]),
            business_id: Some(BusinessId::parse("order-7").unwrap()),
            provenance: stellar_agent_network::policy_state::OperationProvenance::for_requirements(
                stellar_agent_core::profile::ProtectionRequirements::derive(
                    stellar_agent_core::profile::caip2::Caip2::Mainnet,
                    None,
                )
                .unwrap(),
            ),
            state,
            tool: None,
            kind: None,
            slot_kind: SlotKind::Envelope,
            intent_digest: [1; 32],
            attempts: 1,
            result: Some(OperationResult::default()),
            created_at_ms: None,
            closed_at_ms: None,
            waiting_expires_at_ms: None,
            execution_expires_at_ms: None,
            compacted: false,
            history_incomplete: false,
            destinations: stellar_agent_core::profile::receipt::PaymentDestinations::None,
        };
        let expected = i32::from(state != OperationState::Succeeded);
        assert_eq!(replay_exit_code(&view), expected, "{state:?}");
    }
}

/// A replay runs no recovery stage at any age of the stored attempt. The run
/// stores a time bound 120 seconds ahead. A replay 61 seconds later and one
/// past the bound each send both endpoints the base requests of a replay.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn a_delayed_replay_runs_no_recovery_stage() {
    delayed_replay_runs_no_recovery_stage_case(Row::Delayed, &Verb::ALL, |_| {}).await;
}

/// Wall-clock drift between the start of the first run and the canonical
/// rebuild does not move the stored deadline when the test pins its clock.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn a_delayed_replay_pins_the_clock_across_wall_drift() {
    use std::sync::atomic::AtomicU64;
    let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
    let wall_ms = Arc::new(AtomicU64::new(base_ms));
    let read_ms = Arc::clone(&wall_ms);
    let _outer_wall = stellar_agent_core::timefmt::test_clock::install(Arc::new(
        stellar_agent_core::timefmt::MockClock::new(move || Ok(read_ms.load(Ordering::SeqCst))),
    ));
    delayed_replay_runs_no_recovery_stage_case(Row::DelayedDrift, &Verb::ALL, |fixture| {
        wall_ms.store(base_ms, Ordering::SeqCst);
        let step = Arc::clone(&wall_ms);
        let mut answer = crate::common::mainnet_presence::driver::fixture_credential();
        fixture.present_with(move |ceremony| {
            step.fetch_add(6_000, Ordering::SeqCst);
            answer(ceremony)
        });
    })
    .await;
}

async fn delayed_replay_runs_no_recovery_stage_case(
    row: Row,
    verbs: &[Verb],
    configure: impl Fn(&mut MainnetFixture),
) {
    for &verb in verbs {
        let mut fixture = verb.mainnet(row).await;
        configure(&mut fixture);
        let id = fresh_business_id();
        let started_ms = stellar_agent_network::clock::now_ms().unwrap();
        let clock = stellar_agent_network::clock::set_now_ms_for_test(started_ms);
        let wall = stellar_agent_core::timefmt::test_clock::install(Arc::new(
            stellar_agent_core::timefmt::MockClock::new(move || Ok(started_ms)),
        ));
        let first = verb.run(&fixture, Some(&id), Intent::Default, false).await;
        drop(wall);
        assert_eq!(first.code, 0, "{verb:?}: {}", first.envelope);
        let stored = record(&fixture, &id);
        let max_time = stored["attempts"][0]["exposure"]["identity"]["classic"]["max_time"]
            .as_u64()
            .unwrap();
        assert_eq!(max_time, started_ms / 1_000 + 120, "{verb:?}: {max_time}");
        // One replay inside the bound, then one past it.
        for delay_ms in [61_000, 200_000] {
            let requests = (
                fixture.primary_methods().await.len(),
                fixture.oracle_methods().await.len(),
            );
            clock.set(started_ms + delay_ms);
            verb.run(&fixture, Some(&id), Intent::Default, false).await;
            assert_eq!(
                fixture.primary_methods().await[requests.0..],
                methods_before_lookup(verb),
                "{verb:?} after {delay_ms} ms: the primary sees a replay's base requests"
            );
            assert!(
                fixture.oracle_methods().await[requests.1..].is_empty(),
                "{verb:?} after {delay_ms} ms: the oracle sees no request"
            );
            assert_eq!(record(&fixture, &id), stored, "{verb:?}: no recovery state");
        }
        drop(clock);
    }
}

/// Envelope delayed-consent cells for Rule 2: a waiting envelope record whose
/// consent takes 65 seconds (leaving 55 s > 30 s margin inside the 120 s
/// deadline) refuses when the primary becomes stale or unhealthy before mint,
/// with zero authorization, attempt, signature or send; a ready 65 s control
/// commits cleanly.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn cli_value_later_readiness_failure_blocks_signing() {
    use stellar_agent_core::approval::IntentPayload;
    use stellar_agent_core::error::{ApprovalFailure, WalletError};
    use stellar_agent_network::fees::ClassicFeeChoice;
    use stellar_agent_network::operation_entry::{
        self, IdentityFacts, IntentBaseFacts, Preparation,
    };
    use stellar_agent_network::policy_state::{
        LookupOutcome, OperationRecorder, OperationStatus, PersistedWindowStore,
    };

    for (verb_idx, verb) in Verb::ALL.into_iter().enumerate() {
        for (mode_idx, mode) in ["stale", "unhealthy", "ready_control"]
            .into_iter()
            .enumerate()
        {
            let names: [[&'static str; 3]; 4] = [
                [
                    "late-ready-env-pay-stale",
                    "late-ready-env-pay-unhealthy",
                    "late-ready-env-pay-ok",
                ],
                [
                    "late-ready-env-claim-stale",
                    "late-ready-env-claim-unhealthy",
                    "late-ready-env-claim-ok",
                ],
                [
                    "late-ready-env-create-stale",
                    "late-ready-env-create-unhealthy",
                    "late-ready-env-create-ok",
                ],
                [
                    "late-ready-env-trust-stale",
                    "late-ready-env-trust-unhealthy",
                    "late-ready-env-trust-ok",
                ],
            ];
            let name = names[verb_idx][mode_idx];
            let primary_rpc = verb.ledger();
            let spec = match verb {
                Verb::Pay | Verb::CreateAccount => Spec::new(name),
                Verb::Claim => claim::spec(name),
                Verb::Trustline => trustline::spec(name),
            }
            .primary(primary_rpc.clone())
            .oracle(primary_rpc.clone());
            let mut fixture = spec.build().await;

            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let clock = PinnedClock::new(base_ms);

            // 1. Seed a real unsigned envelope via one cancelled run under a canonical id.
            let seed_id = fresh_business_id();
            fixture.present_with(|_| Err(WalletError::Approval(ApprovalFailure::PresenceCanceled)));
            let seeded = verb
                .run(&fixture, Some(&seed_id), Intent::Default, false)
                .await;
            assert_eq!(seeded.code, 1, "{verb:?} {mode} seed: {}", seeded.envelope);

            // 2. Open a SlotKind::Envelope record with the exact same operation identity and envelope.
            let profile = fixture.profile();
            let verified =
                stellar_agent_core::approval::MainnetApprovalAuthority::for_profile(name)
                    .unwrap()
                    .load_current()
                    .unwrap()
                    .into_policy();
            let writer = crate::commands::submission_record::accounting_audit_writer(
                &profile,
                name,
                crate::common::profile_access::ProfileOrigin::Persisted,
            )
            .unwrap();
            let store = PersistedWindowStore::for_profile(name);
            let env_id = fresh_business_id();
            {
                let mut guard = writer.lock().unwrap();
                let mut recorder =
                    OperationRecorder::new(&store, &profile, &mut *guard, "seed-env".to_owned());
                let seed_bid = BusinessId::parse(&seed_id).unwrap();
                let Some(LookupOutcome::Resumable(handle)) = recorder.lookup(&seed_bid).unwrap()
                else {
                    panic!("{verb:?}: seeded record must be resumable");
                };
                let xdr = handle.envelope_xdr().unwrap().to_owned();
                let intent = operation_entry::preparation_intent(&handle, &profile, &verified)
                    .unwrap()
                    .expect("seeded record is canonical");
                let facts = match intent.payload().clone() {
                    IntentPayload::Claim {
                        balance_id,
                        claimant,
                        ..
                    } => IdentityFacts::Claim {
                        balance_id,
                        claimant,
                    },
                    payload => IdentityFacts::Intent(payload),
                };
                let identity = operation_entry::operation_identity(
                    IntentBaseFacts::new(
                        &profile,
                        intent.base().source(),
                        &verified,
                        ClassicFeeChoice::ProfileDefault,
                        intent.base().memo().clone(),
                    ),
                    facts,
                )
                .unwrap();
                let env_bid = BusinessId::parse(&env_id).unwrap();
                let (op_tool, op_kind) = match verb {
                    Verb::Pay => (
                        stellar_agent_network::policy_state::OperationTool::CliPay,
                        stellar_agent_network::policy_state::OperationKind::Pay,
                    ),
                    Verb::Claim => (
                        stellar_agent_network::policy_state::OperationTool::CliClaim,
                        stellar_agent_network::policy_state::OperationKind::Claim,
                    ),
                    Verb::CreateAccount => (
                        stellar_agent_network::policy_state::OperationTool::CliAccountsCreate,
                        stellar_agent_network::policy_state::OperationKind::CreateAccount,
                    ),
                    Verb::Trustline => (
                        stellar_agent_network::policy_state::OperationTool::CliTrustline,
                        stellar_agent_network::policy_state::OperationKind::Trustline,
                    ),
                };
                Preparation::Envelope(identity)
                    .open(&mut recorder, env_bid, op_tool, op_kind, &xdr)
                    .unwrap();
            }

            // 3. Resume the envelope record with a 65-second delayed consent ceremony.
            //    55 s remains inside the 120 s envelope deadline (> 30 s margin).
            let rpc_for_driver = primary_rpc.clone();
            let clock_for_driver = Arc::clone(&clock.hand);
            let mut answer = crate::common::mainnet_presence::driver::fixture_credential();
            fixture.present_with(move |ceremony| {
                clock_for_driver.set(base_ms + 65_000);
                match mode {
                    "stale" => rpc_for_driver.close_ledgers_ago(120),
                    "unhealthy" => rpc_for_driver.report_health("unhealthy"),
                    _ => {}
                }
                answer(ceremony)
            });

            let before_sends = fixture.sent_envelopes().await.len();
            let before_signers =
                crate::common::signer_ceremony::signer_resolutions_on_this_thread();
            let run = verb
                .run(&fixture, Some(&env_id), Intent::Default, false)
                .await;

            let view = OperationStatus::new(&store, &profile)
                .view(&BusinessId::parse(&env_id).unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(view.slot_kind, SlotKind::Envelope, "{verb:?} {mode}");

            if mode == "ready_control" {
                assert_eq!(
                    run.code, 0,
                    "{verb:?} ready control must commit after 65 s delay: {}",
                    run.envelope
                );
                assert_eq!(
                    fixture.sent_envelopes().await.len(),
                    before_sends + 1,
                    "{verb:?} ready control sends once"
                );
            } else {
                assert_eq!(
                    run.code, 1,
                    "{verb:?} {mode} must refuse post-consent unready primary: {}",
                    run.envelope
                );
                assert_eq!(
                    run.error_code(),
                    "network.endpoint_not_ready",
                    "{verb:?} {mode}: {}",
                    run.envelope
                );
                assert_eq!(
                    view.attempts, 0,
                    "{verb:?} {mode}: post-consent refusal must precede attempt begin"
                );
                assert!(
                    fixture.open_authorizations(base_ms + 65_000).is_empty(),
                    "{verb:?} {mode}: no authorization minted"
                );
                assert_eq!(
                    crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
                    before_signers,
                    "{verb:?} {mode}: no signer resolution"
                );
                assert_eq!(
                    fixture.sent_envelopes().await.len(),
                    before_sends,
                    "{verb:?} {mode}: no sendTransaction"
                );
            }
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(name);
        }

        // Canonical 90-second delayed-consent cells: rebuilds fresh bounds when ready,
        // and refuses before mint/attempt/sign/send when primary becomes stale or unhealthy
        // during consent.
        for (mode_idx, mode) in ["stale", "unhealthy", "ready_control"]
            .into_iter()
            .enumerate()
        {
            let canon_names: [[&'static str; 3]; 4] = [
                [
                    "late-ready-can-pay-stale",
                    "late-ready-can-pay-unhealthy",
                    "late-ready-can-pay-ok",
                ],
                [
                    "late-ready-can-claim-stale",
                    "late-ready-can-claim-unhealthy",
                    "late-ready-can-claim-ok",
                ],
                [
                    "late-ready-can-create-stale",
                    "late-ready-can-create-unhealthy",
                    "late-ready-can-create-ok",
                ],
                [
                    "late-ready-can-trust-stale",
                    "late-ready-can-trust-unhealthy",
                    "late-ready-can-trust-ok",
                ],
            ];
            let name = canon_names[verb_idx][mode_idx];
            let primary_rpc = verb.ledger();
            let spec = match verb {
                Verb::Pay | Verb::CreateAccount => Spec::new(name),
                Verb::Claim => claim::spec(name),
                Verb::Trustline => trustline::spec(name),
            }
            .primary(primary_rpc.clone())
            .oracle(primary_rpc.clone());
            let mut fixture = spec.build().await;

            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let clock = PinnedClock::new(base_ms);

            let rpc_for_driver = primary_rpc.clone();
            let clock_for_driver = Arc::clone(&clock.hand);
            let mut answer = crate::common::mainnet_presence::driver::fixture_credential();
            fixture.present_with(move |ceremony| {
                clock_for_driver.set(base_ms + 90_000);
                match mode {
                    "stale" => rpc_for_driver.close_ledgers_ago(120),
                    "unhealthy" => rpc_for_driver.report_health("unhealthy"),
                    _ => {}
                }
                answer(ceremony)
            });

            let bid = fresh_business_id();
            let before_sends = fixture.sent_envelopes().await.len();
            let before_signers =
                crate::common::signer_ceremony::signer_resolutions_on_this_thread();
            let run = verb.run(&fixture, Some(&bid), Intent::Default, false).await;

            let store = PersistedWindowStore::for_profile(name);
            let profile = fixture.profile();
            let view = OperationStatus::new(&store, &profile)
                .view(&BusinessId::parse(&bid).unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(view.slot_kind, SlotKind::Canonical, "{verb:?} {mode}");

            if mode == "ready_control" {
                assert_eq!(
                    run.code, 0,
                    "{verb:?} canonical ready control must commit after 90 s delay: {}",
                    run.envelope
                );
                let sent = fixture.sent_envelopes().await;
                assert_eq!(sent.len(), before_sends + 1);
                crate::common::mainnet_write_fixture::assert_deadline_bound(
                    sent.last().unwrap(),
                    base_ms + 90_000,
                );
            } else {
                assert_eq!(
                    run.code, 1,
                    "{verb:?} canonical {mode} must refuse post-consent unready primary: {}",
                    run.envelope
                );
                assert_eq!(
                    run.error_code(),
                    "network.endpoint_not_ready",
                    "{verb:?} canonical {mode}: {}",
                    run.envelope
                );
                assert_eq!(view.attempts, 0, "{verb:?} canonical {mode}: no attempt");
                assert!(
                    fixture.open_authorizations(base_ms + 90_000).is_empty(),
                    "{verb:?} canonical {mode}: no authorization minted"
                );
                assert_eq!(
                    crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
                    before_signers,
                    "{verb:?} canonical {mode}: no signer resolution"
                );
                assert_eq!(
                    fixture.sent_envelopes().await.len(),
                    before_sends,
                    "{verb:?} canonical {mode}: no sendTransaction"
                );
            }
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(name);
        }
    }
}

/// Rule 1 CLI matrix: all four classic value verbs enforce primary readiness
/// (unhealthy, stale close time, future/invalid close time) before any account
/// read, consent prompt, signer resolution, or send; a ready control commits.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn cli_value_readiness_before_account_matrix() {
    use stellar_agent_network::policy_state::{OperationStatus, PersistedWindowStore};

    let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
        std::time::Duration::from_millis(300),
    );
    const NAMES: [[&str; 4]; 4] = [
        [
            "cli-rm-pay-u",
            "cli-rm-pay-s",
            "cli-rm-pay-f",
            "cli-rm-pay-ok",
        ],
        [
            "cli-rm-clm-u",
            "cli-rm-clm-s",
            "cli-rm-clm-f",
            "cli-rm-clm-ok",
        ],
        [
            "cli-rm-crt-u",
            "cli-rm-crt-s",
            "cli-rm-crt-f",
            "cli-rm-crt-ok",
        ],
        [
            "cli-rm-trs-u",
            "cli-rm-trs-s",
            "cli-rm-trs-f",
            "cli-rm-trs-ok",
        ],
    ];
    for (verb_idx, verb) in Verb::ALL.into_iter().enumerate() {
        for (mode_idx, mode) in ["unhealthy", "stale", "future_close", "ready_control"]
            .into_iter()
            .enumerate()
        {
            let name = NAMES[verb_idx][mode_idx];
            let mut primary_rpc = verb.ledger();
            match mode {
                "unhealthy" => primary_rpc.report_health("unhealthy"),
                "stale" => primary_rpc.close_ledgers_ago(120),
                "future_close" => {
                    primary_rpc = primary_rpc.with_script(|method, _, _| {
                        if method == "getLedgers" {
                            let future = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap()
                                .as_secs()
                                + 180;
                            Some(json!({
                                "latestLedger": 2000,
                                "latestLedgerCloseTime": future.to_string(),
                                "oldestLedger": 1,
                                "oldestLedgerCloseTime": 1,
                                "cursor": "2000",
                                "ledgers": [],
                            }))
                        } else {
                            None
                        }
                    });
                }
                _ => {}
            }
            let spec = match verb {
                Verb::Pay | Verb::CreateAccount => Spec::new(name),
                Verb::Claim => claim::spec(name),
                Verb::Trustline => trustline::spec(name),
            }
            .primary(primary_rpc.clone())
            .oracle(primary_rpc.clone());
            let mut fixture = spec.build().await;

            let presence_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let p_count = Arc::clone(&presence_calls);
            let mut answer = crate::common::mainnet_presence::driver::fixture_credential();
            fixture.present_with(move |ceremony| {
                p_count.fetch_add(1, Ordering::SeqCst);
                answer(ceremony)
            });

            let bid = fresh_business_id();
            let before_signers =
                crate::common::signer_ceremony::signer_resolutions_on_this_thread();
            let run = verb.run(&fixture, Some(&bid), Intent::Default, false).await;

            if mode == "ready_control" {
                assert_eq!(run.code, 0, "{verb:?} ready control: {}", run.envelope);
                assert_eq!(fixture.sent_envelopes().await.len(), 1, "{verb:?}");
            } else {
                assert_eq!(run.code, 1, "{verb:?} {mode}: {}", run.envelope);
                assert_eq!(
                    run.error_code(),
                    "network.endpoint_not_ready",
                    "{verb:?} {mode}: {}",
                    run.envelope
                );
                let methods = fixture.primary_methods().await;
                assert!(
                    methods.iter().any(|m| m == "getHealth"),
                    "{verb:?} {mode}: expected getHealth: {methods:?}"
                );
                if mode != "unhealthy" {
                    assert!(
                        methods.iter().any(|m| m == "getLedgers"),
                        "{verb:?} {mode}: expected getLedgers: {methods:?}"
                    );
                }
                assert!(
                    !methods.iter().any(|m| m == "getLedgerEntries"),
                    "{verb:?} {mode}: zero account reads allowed: {methods:?}"
                );
                assert_eq!(
                    presence_calls.load(Ordering::SeqCst),
                    0,
                    "{verb:?} {mode}: zero consent prompts"
                );
                assert_eq!(
                    crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
                    before_signers,
                    "{verb:?} {mode}: zero signer resolutions"
                );
                assert!(fixture.sent_envelopes().await.is_empty());
                let store = PersistedWindowStore::for_profile(name);
                let profile = fixture.profile();
                let view = OperationStatus::new(&store, &profile)
                    .view(&BusinessId::parse(&bid).unwrap())
                    .unwrap();
                assert!(
                    view.is_none_or(|v| v.attempts == 0),
                    "{verb:?} {mode}: zero attempts"
                );
                let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
                assert!(fixture.open_authorizations(now).is_empty());
            }
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(name);
        }
    }
}

/// Rule 3 CLI matrix: all four verbs use the fixed 30-second readiness budget
/// independently of `submit_timeout_seconds` (1 s submit timeout permits a 1.3 s
/// readiness probe; an over-budget probe refuses before account reads/signing).
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn cli_value_budget_is_independent_of_submit_timeout() {
    const OK_NAMES: [&str; 4] = [
        "cli-budget-ok-pay",
        "cli-budget-ok-clm",
        "cli-budget-ok-crt",
        "cli-budget-ok-trs",
    ];
    const FAIL_NAMES: [&str; 4] = [
        "cli-budget-over-pay",
        "cli-budget-over-clm",
        "cli-budget-over-crt",
        "cli-budget-over-trs",
    ];
    for (verb_idx, verb) in Verb::ALL.into_iter().enumerate() {
        // 1 s submit timeout + 1.3 s first getHealth inside 30 s budget: succeeds.
        let ok_name = OK_NAMES[verb_idx];
        let primary_rpc = verb.ledger();
        primary_rpc.stall_after("getHealth", 0, std::time::Duration::from_millis(1_300));
        let spec = match verb {
            Verb::Pay | Verb::CreateAccount => Spec::new(ok_name),
            Verb::Claim => claim::spec(ok_name),
            Verb::Trustline => trustline::spec(ok_name),
        }
        .submit_timeout_seconds(1)
        .primary(primary_rpc.clone())
        .oracle(primary_rpc.clone());
        let fixture = spec.build().await;
        let bid = fresh_business_id();
        let run = verb.run(&fixture, Some(&bid), Intent::Default, false).await;
        assert_eq!(
            run.code, 0,
            "{verb:?}: 1.3 s readiness under 1 s submit_timeout must succeed: {}",
            run.envelope
        );
        assert_eq!(fixture.sent_envelopes().await.len(), 1, "{verb:?}");
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(ok_name);

        // Over-budget readiness refuses before account reads, signing, or send.
        let fail_name = FAIL_NAMES[verb_idx];
        let primary_over = verb.ledger();
        primary_over.stall_after("getHealth", 0, std::time::Duration::from_millis(500));
        let spec_over = match verb {
            Verb::Pay | Verb::CreateAccount => Spec::new(fail_name),
            Verb::Claim => claim::spec(fail_name),
            Verb::Trustline => trustline::spec(fail_name),
        }
        .submit_timeout_seconds(10)
        .primary(primary_over.clone())
        .oracle(primary_over.clone());
        let fixture_over = spec_over.build().await;
        let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
            std::time::Duration::from_millis(200),
        );
        let before_signers = crate::common::signer_ceremony::signer_resolutions_on_this_thread();
        let run_over = verb
            .run(
                &fixture_over,
                Some(&fresh_business_id()),
                Intent::Default,
                false,
            )
            .await;
        assert_eq!(
            run_over.code, 1,
            "{verb:?} over budget: {}",
            run_over.envelope
        );
        assert_eq!(
            run_over.error_code(),
            "network.endpoint_not_ready",
            "{verb:?} over budget: {}",
            run_over.envelope
        );
        assert!(
            !fixture_over
                .primary_methods()
                .await
                .iter()
                .any(|m| m == "getLedgerEntries"),
            "{verb:?} over budget: zero account reads"
        );
        assert_eq!(
            crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
            before_signers
        );
        assert!(fixture_over.sent_envelopes().await.is_empty());
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(fail_name);
    }
}

/// Rule 4 CLI matrix: all four verbs enforce the 30-second send margin on
/// waiting envelopes (outside 35s passes; at 30s and inside 25s refuse before
/// signing/send), and canonical authority shortening refuses when remaining
/// authority falls within the 30-second margin.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn classic_public_send_margin_matrix() {
    use stellar_agent_core::approval::IntentPayload;
    use stellar_agent_core::error::{ApprovalFailure, WalletError};
    use stellar_agent_network::fees::ClassicFeeChoice;
    use stellar_agent_network::operation_entry::{
        self, IdentityFacts, IntentBaseFacts, Preparation,
    };
    use stellar_agent_network::policy_state::{
        LookupOutcome, OperationRecorder, PersistedWindowStore,
    };

    const MARGIN_NAMES: [[&str; 3]; 4] = [
        ["cli-mg-pay-out", "cli-mg-pay-at", "cli-mg-pay-in"],
        ["cli-mg-clm-out", "cli-mg-clm-at", "cli-mg-clm-in"],
        ["cli-mg-crt-out", "cli-mg-crt-at", "cli-mg-crt-in"],
        ["cli-mg-trs-out", "cli-mg-trs-at", "cli-mg-trs-in"],
    ];
    for (verb_idx, verb) in Verb::ALL.into_iter().enumerate() {
        // Envelope margin boundary: 120s window => +85s (35s left) ok, +90s (30s left) & +95s (25s left) refuse.
        for (case_idx, (delay_ms, should_pass)) in
            [(85_000_u64, true), (90_000, false), (95_000, false)]
                .into_iter()
                .enumerate()
        {
            let name = MARGIN_NAMES[verb_idx][case_idx];
            let primary_rpc = verb.ledger();
            let spec = match verb {
                Verb::Pay | Verb::CreateAccount => Spec::new(name),
                Verb::Claim => claim::spec(name),
                Verb::Trustline => trustline::spec(name),
            }
            .primary(primary_rpc.clone())
            .oracle(primary_rpc.clone());
            let mut fixture = spec.build().await;

            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let clock = PinnedClock::new(base_ms);

            // Seed waiting envelope built at `base_ms` (max_time = base_s + 120).
            let seed_id = fresh_business_id();
            fixture.present_with(|_| Err(WalletError::Approval(ApprovalFailure::PresenceCanceled)));
            let seeded = verb
                .run(&fixture, Some(&seed_id), Intent::Default, false)
                .await;
            assert_eq!(seeded.code, 1);

            let profile = fixture.profile();
            let verified =
                stellar_agent_core::approval::MainnetApprovalAuthority::for_profile(name)
                    .unwrap()
                    .load_current()
                    .unwrap()
                    .into_policy();
            let writer = crate::commands::submission_record::accounting_audit_writer(
                &profile,
                name,
                crate::common::profile_access::ProfileOrigin::Persisted,
            )
            .unwrap();
            let store = PersistedWindowStore::for_profile(name);
            let env_id = fresh_business_id();
            {
                let mut guard = writer.lock().unwrap();
                let mut recorder =
                    OperationRecorder::new(&store, &profile, &mut *guard, "seed-margin".to_owned());
                let Some(LookupOutcome::Resumable(handle)) = recorder
                    .lookup(&BusinessId::parse(&seed_id).unwrap())
                    .unwrap()
                else {
                    panic!("{verb:?}: seeded record must be resumable");
                };
                let xdr = handle.envelope_xdr().unwrap().to_owned();
                let intent = operation_entry::preparation_intent(&handle, &profile, &verified)
                    .unwrap()
                    .expect("canonical");
                let facts = match intent.payload().clone() {
                    IntentPayload::Claim {
                        balance_id,
                        claimant,
                        ..
                    } => IdentityFacts::Claim {
                        balance_id,
                        claimant,
                    },
                    payload => IdentityFacts::Intent(payload),
                };
                let identity = operation_entry::operation_identity(
                    IntentBaseFacts::new(
                        &profile,
                        intent.base().source(),
                        &verified,
                        ClassicFeeChoice::ProfileDefault,
                        intent.base().memo().clone(),
                    ),
                    facts,
                )
                .unwrap();
                let (op_tool, op_kind) = match verb {
                    Verb::Pay => (
                        stellar_agent_network::policy_state::OperationTool::CliPay,
                        stellar_agent_network::policy_state::OperationKind::Pay,
                    ),
                    Verb::Claim => (
                        stellar_agent_network::policy_state::OperationTool::CliClaim,
                        stellar_agent_network::policy_state::OperationKind::Claim,
                    ),
                    Verb::CreateAccount => (
                        stellar_agent_network::policy_state::OperationTool::CliAccountsCreate,
                        stellar_agent_network::policy_state::OperationKind::CreateAccount,
                    ),
                    Verb::Trustline => (
                        stellar_agent_network::policy_state::OperationTool::CliTrustline,
                        stellar_agent_network::policy_state::OperationKind::Trustline,
                    ),
                };
                Preparation::Envelope(identity)
                    .open(
                        &mut recorder,
                        BusinessId::parse(&env_id).unwrap(),
                        op_tool,
                        op_kind,
                        &xdr,
                    )
                    .unwrap();
            }

            let clock_for_driver = Arc::clone(&clock.hand);
            let mut answer = crate::common::mainnet_presence::driver::fixture_credential();
            fixture.present_with(move |ceremony| {
                clock_for_driver.set(base_ms + delay_ms);
                answer(ceremony)
            });
            let before_signers =
                crate::common::signer_ceremony::signer_resolutions_on_this_thread();
            let run = verb
                .run(&fixture, Some(&env_id), Intent::Default, false)
                .await;
            if should_pass {
                assert_eq!(run.code, 0, "{verb:?} delay={delay_ms}ms: {}", run.envelope);
                assert_eq!(fixture.sent_envelopes().await.len(), 1);
            } else {
                assert_eq!(run.code, 1, "{verb:?} delay={delay_ms}ms: {}", run.envelope);
                assert_eq!(
                    run.error_code(),
                    "network.mainnet_authorization_refused",
                    "{verb:?} delay={delay_ms}ms: {}",
                    run.envelope
                );
                assert_eq!(
                    crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
                    before_signers,
                    "{verb:?} delay={delay_ms}ms: zero signer resolutions"
                );
                assert!(fixture.sent_envelopes().await.is_empty());
                assert!(fixture.open_authorizations(base_ms + delay_ms).is_empty());
            }
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(name);
        }

        // Canonical authority shortening: a fresh canonical run builds max_time = now + 120s
        // (max_time - 30s = now + 90s), while authorization_ttl_seconds(45) shortens the
        // persisted attempt send_by_ms to auth.expires_at (<= now + 45s < max_time - 30s).
        const SHORT_NAMES: [&str; 4] = [
            "cli-mg-sh-pay",
            "cli-mg-sh-clm",
            "cli-mg-sh-crt",
            "cli-mg-sh-trs",
        ];
        let short_name = SHORT_NAMES[verb_idx];
        let short_rpc = verb.ledger();
        let short_spec = match verb {
            Verb::Pay | Verb::CreateAccount => Spec::new(short_name),
            Verb::Claim => claim::spec(short_name),
            Verb::Trustline => trustline::spec(short_name),
        }
        .authorization_ttl(45)
        .primary(short_rpc.clone())
        .oracle(short_rpc.clone());
        let short_fixture = short_spec.build().await;
        let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let _short_clock = PinnedClock::new(base_ms);
        let short_bid = fresh_business_id();
        let short_run = verb
            .run(&short_fixture, Some(&short_bid), Intent::Default, false)
            .await;
        assert_eq!(
            short_run.code, 0,
            "{verb:?} canonical authority shortening: {}",
            short_run.envelope
        );
        let stored = record(&short_fixture, &short_bid);
        let send_by_ms = stored["attempts"][0]["send_by_ms"].as_u64().unwrap();
        let max_time_s = stored["attempts"][0]["exposure"]["identity"]["classic"]["max_time"]
            .as_u64()
            .unwrap();
        assert_eq!(
            send_by_ms,
            base_ms + 45_000,
            "{verb:?}: canonical authority TTL must shorten attempt send_by_ms"
        );
        assert!(
            send_by_ms < max_time_s * 1_000 - 30_000,
            "{verb:?}: shortened send_by_ms={send_by_ms} must be strictly before max_time-30s={}",
            max_time_s * 1_000 - 30_000
        );
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(short_name);
    }
}

/// Rule 5 CLI matrix: all four verbs persist the attempt `send_by_ms` matching
/// `min(max_time - 30s, auth.expires_at)`, keep it unchanged across restart,
/// forbid first send when recording crosses `send_by_ms`, and cut off
/// `TRY_AGAIN_LATER` retries once the clock reaches `send_by_ms`.
#[tokio::test(flavor = "current_thread", start_paused = true)]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn classic_public_attempt_send_by_matrix() {
    use crate::common::mainnet_write_fixture::ClockHand;
    use std::sync::{Mutex, Weak, mpsc};
    use std::time::Duration;
    use stellar_agent_network::policy_state::{OperationStatus, PersistedWindowStore};
    use stellar_agent_test_support::timing::{ClockHold, drive_call, wait_until};

    type ClockHookSlot = Arc<Mutex<Option<(Weak<ClockHand>, u64)>>>;

    const OK_NAMES: [&str; 4] = [
        "cli-sb-ok-pay",
        "cli-sb-ok-clm",
        "cli-sb-ok-crt",
        "cli-sb-ok-trs",
    ];
    const DELAY_NAMES: [&str; 4] = [
        "cli-sb-dl-pay",
        "cli-sb-dl-clm",
        "cli-sb-dl-crt",
        "cli-sb-dl-trs",
    ];
    const RETRY_NAMES: [&str; 4] = [
        "cli-sb-rt-pay",
        "cli-sb-rt-clm",
        "cli-sb-rt-crt",
        "cli-sb-rt-trs",
    ];
    let _hold = ClockHold::new();
    for (verb_idx, verb) in Verb::ALL.into_iter().enumerate() {
        // 1. Successful run: inspect attempt send_by_ms vs submission max_time and restart persistence.
        {
            let ok_name = OK_NAMES[verb_idx];
            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let _clock = PinnedClock::new(base_ms);
            let primary_rpc = verb.ledger();
            let spec = match verb {
                Verb::Pay | Verb::CreateAccount => Spec::new(ok_name),
                Verb::Claim => claim::spec(ok_name),
                Verb::Trustline => trustline::spec(ok_name),
            }
            .primary(primary_rpc.clone())
            .oracle(primary_rpc.clone());
            let fixture = spec.build().await;
            let bid = fresh_business_id();
            let run = verb.run(&fixture, Some(&bid), Intent::Default, false).await;
            assert_eq!(run.code, 0, "{verb:?}: {}", run.envelope);
            let stored = record(&fixture, &bid);
            let send_by_ms = stored["attempts"][0]["send_by_ms"].as_u64().unwrap();
            let max_time_s = stored["attempts"][0]["exposure"]["identity"]["classic"]["max_time"]
                .as_u64()
                .unwrap();
            assert!(
                send_by_ms > base_ms && send_by_ms <= max_time_s * 1_000 - 30_000,
                "{verb:?}: send_by_ms={send_by_ms} max_time_s={max_time_s} base_ms={base_ms}"
            );
            // Simulate restart: reopen PersistedWindowStore from disk and verify identical bound.
            let reopened = PersistedWindowStore::for_profile(ok_name);
            let view = OperationStatus::new(&reopened, &fixture.profile())
                .view(&BusinessId::parse(&bid).unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(view.attempts, 1);
            assert_eq!(
                record(&fixture, &bid)["attempts"][0]["send_by_ms"].as_u64(),
                Some(send_by_ms),
                "{verb:?}: persisted send_by_ms unchanged after restart"
            );
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(ok_name);
        }

        // 2. Delayed recording crossing send_by_ms before first send: zero sendTransaction,
        // unexposed NotSent cleanup and no open authorization.
        {
            let delay_name = DELAY_NAMES[verb_idx];
            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let clock = PinnedClock::new(base_ms);
            let delay_sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let delay_sends_hook = Arc::clone(&delay_sends);
            let primary_delay = verb.ledger().with_script(move |method, _, _| {
                if method == "sendTransaction" {
                    delay_sends_hook.fetch_add(1, Ordering::SeqCst);
                }
                None
            });
            // Keep only a weak handle inside the wiremock responder so the
            // guard always drops synchronously when this block ends.
            let clock_slot: ClockHookSlot = Arc::new(Mutex::new(None));
            let clock_slot_hook = Arc::clone(&clock_slot);
            let oracle_delay = verb.ledger().with_script(move |method, _, _| {
                // Fires during submission_observation right after mint_authorization and before
                // bind_authorized + sign_and_submit_authorized.
                // `canonical_max_time_s` truncates `base_ms` to whole seconds and caps it at the
                // last whole second before `authority_end_ms`:
                // `(base_ms / 1_000 + 120).min(authority_end_ms.saturating_sub(1) / 1_000)`.
                // Under the 300s approval rule that yields `max_time_s = base_ms / 1_000 + 120`, so
                // with auth TTL=120s `send_by_ms = min(max_time_s * 1_000 - 30_000, base_ms + 120_000)
                // = (base_ms / 1_000 + 90) * 1_000`. Advancing to `base_ms + 95_000` keeps auth valid
                // for signing while crossing `send_by_ms` and forbidding the first `sendTransaction`.
                if method == "getLatestLedger"
                    && let Some((weak, target_ms)) = clock_slot_hook.lock().unwrap().as_ref()
                    && let Some(clock) = weak.upgrade()
                {
                    clock.set(*target_ms);
                }
                None
            });
            let spec_delay = match verb {
                Verb::Pay | Verb::CreateAccount => Spec::new(delay_name),
                Verb::Claim => claim::spec(delay_name),
                Verb::Trustline => trustline::spec(delay_name),
            }
            .authorization_ttl(120)
            .primary(primary_delay)
            .oracle(oracle_delay);
            let fixture_delay = spec_delay.build().await;
            *clock_slot.lock().unwrap() = Some((Arc::downgrade(&clock.hand), base_ms + 95_000));
            let delay_bid = fresh_business_id();
            let delay_run = verb
                .run(&fixture_delay, Some(&delay_bid), Intent::Default, false)
                .await;
            assert_eq!(
                delay_run.code, 1,
                "{verb:?} delayed first send: {}",
                delay_run.envelope
            );
            assert_eq!(
                delay_run.error_code(),
                "network.mainnet_authorization_refused",
                "{verb:?} delayed first send: {}",
                delay_run.envelope
            );
            assert_eq!(
                delay_sends.load(Ordering::SeqCst),
                0,
                "{verb:?}: crossing send_by_ms before first send must send zero transactions"
            );
            assert!(
                fixture_delay.sent_envelopes().await.is_empty(),
                "{verb:?}: zero envelopes transmitted"
            );
            let stored_delay = record(&fixture_delay, &delay_bid);
            assert_eq!(
                stored_delay["state"], "not_sent",
                "{verb:?}: unexposed pre-send refusal records not_sent: {stored_delay}"
            );
            assert!(
                stored_delay["attempts"][0]["exposure"].is_null(),
                "{verb:?}: unexposed pre-send refusal records no exposure: {stored_delay}"
            );
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(delay_name);
        }

        // 3. TRY_AGAIN_LATER retry cutoff when send_by_ms expires during the first send.
        // Build with submit_timeout_seconds(60) so only send_by_ms can stop the retry;
        // on oracle getLatestLedger (after mint, before submit) move wall clock to 1,200 ms
        // before send_by_ms so the first sendTransaction fires under the held paused clock,
        // advance virtual time by 1,500 ms while it is in flight, then answer TRY_AGAIN_LATER
        // -> zero second send, submission.tx_timeout, exposed attempt retained with unchanged
        // send_by_ms.
        {
            let retry_name = RETRY_NAMES[verb_idx];
            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let clock = PinnedClock::new(base_ms);
            let sends_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let sends_hook = Arc::clone(&sends_seen);
            let send_started = Arc::new(AtomicBool::new(false));
            let send_started_hook = Arc::clone(&send_started);
            let (release_tx, release_rx) = mpsc::channel::<()>();
            let release_rx = Arc::new(Mutex::new(release_rx));
            let primary_retry = verb.ledger().with_script(move |method, _, _| {
                if method == "sendTransaction" {
                    sends_hook.fetch_add(1, Ordering::SeqCst);
                    send_started_hook.store(true, Ordering::SeqCst);
                    let _ = release_rx.lock().unwrap().recv();
                    Some(json!({
                        "status": "TRY_AGAIN_LATER",
                        "hash": "0".repeat(64),
                        "latestLedger": 2000,
                        "latestLedgerCloseTime": "1",
                    }))
                } else {
                    None
                }
            });
            let clock_slot: ClockHookSlot = Arc::new(Mutex::new(None));
            let clock_slot_hook = Arc::clone(&clock_slot);
            let oracle_retry = verb.ledger().with_script(move |method, _, _| {
                if method == "getLatestLedger"
                    && let Some((weak, target_ms)) = clock_slot_hook.lock().unwrap().as_ref()
                    && let Some(clock) = weak.upgrade()
                {
                    clock.set(*target_ms);
                }
                None
            });
            let spec_retry = match verb {
                Verb::Pay | Verb::CreateAccount => Spec::new(retry_name),
                Verb::Claim => claim::spec(retry_name),
                Verb::Trustline => trustline::spec(retry_name),
            }
            .authorization_ttl(120)
            .submit_timeout_seconds(60)
            .primary(primary_retry)
            .oracle(oracle_retry);
            let fixture_retry = spec_retry.build().await;
            *clock_slot.lock().unwrap() = Some((
                Arc::downgrade(&clock.hand),
                (base_ms / 1_000 + 90) * 1_000 - 1_200,
            ));
            let retry_bid = fresh_business_id();
            let retry_run = drive_call(
                verb.run(&fixture_retry, Some(&retry_bid), Intent::Default, false),
                |probe| async move {
                    wait_until("first sendTransaction arrives", || {
                        send_started.load(Ordering::SeqCst) || probe.finished()
                    })
                    .await;
                    if send_started.load(Ordering::SeqCst) {
                        tokio::time::advance(Duration::from_millis(1_500)).await;
                        let _ = release_tx.send(());
                    }
                },
            )
            .await;
            assert_eq!(retry_run.code, 1, "{verb:?} retry: {}", retry_run.envelope);
            assert_eq!(
                retry_run.error_code(),
                "submission.tx_timeout",
                "{verb:?} exposed TRY_AGAIN_LATER retry past send_by_ms: {}",
                retry_run.envelope
            );
            assert_eq!(
                sends_seen.load(Ordering::SeqCst),
                1,
                "{verb:?}: crossing send_by_ms after TRY_AGAIN_LATER must not resend"
            );
            let stored_retry = record(&fixture_retry, &retry_bid);
            assert_eq!(
                stored_retry["state"], "sent_outcome_unknown",
                "{verb:?}: exposed attempt stays retained: {stored_retry}"
            );
            let retry_send_by = stored_retry["attempts"][0]["send_by_ms"].as_u64().unwrap();
            let retry_max_time =
                stored_retry["attempts"][0]["exposure"]["identity"]["classic"]["max_time"]
                    .as_u64()
                    .unwrap();
            assert_eq!(
                retry_send_by,
                retry_max_time * 1_000 - 30_000,
                "{verb:?}: retries must not extend attempt send_by_ms: {retry_send_by}"
            );
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(retry_name);
        }
    }
}

/// Rule 7 CLI matrix: a failing wall clock during readiness surfaces
/// `wallet.clock_error` across all four CLI value verbs before account reads,
/// signing, or sending.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(mainnet_clock)]
#[serial_test::serial]
async fn public_readiness_clock_failure_matrix() {
    use std::sync::atomic::AtomicBool;

    const CLOCK_NAMES: [&str; 4] = [
        "cli-clk-fail-pay",
        "cli-clk-fail-clm",
        "cli-clk-fail-crt",
        "cli-clk-fail-trs",
    ];
    for (verb_idx, verb) in Verb::ALL.into_iter().enumerate() {
        let name = CLOCK_NAMES[verb_idx];
        let fail_clock = Arc::new(AtomicBool::new(false));
        let arm_on_ledgers = Arc::clone(&fail_clock);
        let primary_rpc = verb.ledger().with_script(move |method, _, _| {
            if method == "getLedgers" {
                arm_on_ledgers.store(true, Ordering::SeqCst);
            }
            None
        });
        let spec = match verb {
            Verb::Pay | Verb::CreateAccount => Spec::new(name),
            Verb::Claim => claim::spec(name),
            Verb::Trustline => trustline::spec(name),
        }
        .primary(primary_rpc.clone())
        .oracle(primary_rpc.clone());
        let fixture = spec.build().await;

        let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let read_fail = Arc::clone(&fail_clock);
        let _clock_err = stellar_agent_core::timefmt::test_clock::install(Arc::new(
            stellar_agent_core::timefmt::MockClock::new(move || {
                if read_fail.load(Ordering::SeqCst) {
                    Err(
                        stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                            detail: "clock unavailable".into(),
                            source: None,
                        },
                    )
                } else {
                    Ok(base_ms)
                }
            }),
        ));
        let before_signers = crate::common::signer_ceremony::signer_resolutions_on_this_thread();
        let run = verb
            .run(&fixture, Some(&fresh_business_id()), Intent::Default, false)
            .await;
        assert_eq!(run.code, 1, "{verb:?} clock failure: {}", run.envelope);
        assert_eq!(
            run.error_code(),
            "wallet.clock_error",
            "{verb:?} clock failure: {}",
            run.envelope
        );
        let methods = fixture.primary_methods().await;
        assert!(
            methods.iter().any(|m| m == "getHealth") && methods.iter().any(|m| m == "getLedgers"),
            "{verb:?} clock failure must occur inside readiness: {methods:?}"
        );
        assert!(
            !methods.iter().any(|m| m == "getLedgerEntries"),
            "{verb:?} clock failure: zero account reads: {methods:?}"
        );
        assert_eq!(
            crate::common::signer_ceremony::signer_resolutions_on_this_thread(),
            before_signers
        );
        assert!(fixture.sent_envelopes().await.is_empty());
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(name);
    }
}
