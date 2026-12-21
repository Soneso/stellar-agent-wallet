//! Output tests for `pool list` and `pool status`, driven through the path
//! `run` uses.
#![allow(clippy::unwrap_used, reason = "test assertions")]

use serde_json::{Value, json};
use serial_test::serial;
use stellar_agent_core::envelope::OutputFormat;
use stellar_agent_core::profile::loader;
use stellar_agent_core::profile::schema::{
    PoolChannelRecord, PoolConfig, PoolInitSubmission, PoolInitialization, Profile,
};
use stellar_agent_test_support::sandbox::StateSandbox;
use stellar_agent_test_support::signed_envelope::{account_id_for_seed, ledger_entries_result_for};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use super::{list, status};
use crate::common::render::single_json_document;

const NAME: &str = "pool-output";
const LIST_NOTE: &str = "sequence numbers are live on-chain; in_flight status reflects persisted \
    config of a stateless CLI process (live utilisation arrives with the \
    concurrent-submission allocator)";
const STATUS_NOTE: &str = "free/in_flight reflect the persisted config of a stateless CLI process, \
    not a live allocator; live utilisation arrives with the \
    concurrent-submission allocator";

/// A wallet home holding one saved profile.
struct Home {
    _sandbox: StateSandbox,
    _guard: stellar_agent_test_support::StellarAgentHomeGuard,
}

fn home_with(rpc_url: &str, configure: impl FnOnce(&mut Profile)) -> Home {
    let sandbox = StateSandbox::new().unwrap();
    let guard = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let mut profile = Profile::builder_testnet(
        "pool-output-signer",
        account_id_for_seed([17; 32]),
        "pool-output-nonce",
        "default",
    )
    .with_profile_name(NAME)
    .rpc_url(rpc_url)
    .build();
    configure(&mut profile);
    loader::save_to_dir(NAME, &profile, &sandbox.path().join("profiles")).unwrap();
    Home {
        _sandbox: sandbox,
        _guard: guard,
    }
}

async fn list_output(output: OutputFormat) -> (i32, Vec<u8>) {
    let args = list::PoolListArgs {
        profile: Some(NAME.to_owned()),
        output,
    };
    let mut out = Vec::new();
    (list::run_to(&args, &mut out).await, out)
}

async fn status_output(output: OutputFormat) -> (i32, Vec<u8>) {
    let args = status::PoolStatusArgs {
        profile: Some(NAME.to_owned()),
        output,
    };
    let mut out = Vec::new();
    (status::run_to(&args, &mut out).await, out)
}

fn text((code, out): (i32, Vec<u8>)) -> (i32, String) {
    (code, String::from_utf8(out).unwrap())
}

fn json_data((code, out): (i32, Vec<u8>)) -> Value {
    assert_eq!(code, 0);
    single_json_document(&out)["data"].clone()
}

/// The two channels of the test pool. The endpoint knows only the first.
fn channels() -> Vec<PoolChannelRecord> {
    vec![
        PoolChannelRecord::new(1, account_id_for_seed([1; 32])),
        PoolChannelRecord::new(2, account_id_for_seed([2; 32])),
    ]
}

pub(super) fn pending(submission: Option<PoolInitSubmission>) -> PoolInitialization {
    PoolInitialization {
        id: "init-1".to_owned(),
        network_passphrase: "Test SDF Network ; September 2015".to_owned(),
        funder: account_id_for_seed([17; 32]),
        channels: channels(),
        seed_ready: true,
        attempt: 0,
        submission,
        completion_ledger: None,
    }
}

/// An endpoint that knows the first channel account and no other.
async fn endpoint_knowing_the_first_channel() -> MockServer {
    let server = MockServer::start().await;
    let known = account_id_for_seed([1; 32]);
    let known_key = ledger_entries_result_for(&[known.as_str()])["entries"][0]["key"].clone();
    Mock::given(method("POST"))
        .respond_with(move |request: &Request| {
            let body: Value = request.body_json().unwrap();
            let accounts: &[&str] = if body["params"]["keys"][0] == known_key {
                &[known.as_str()]
            } else {
                &[]
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": ledger_entries_result_for(accounts),
            }))
        })
        .mount(&server)
        .await;
    server
}

#[tokio::test]
#[serial]
async fn pool_output_table_rows() {
    let server = endpoint_knowing_the_first_channel().await;
    {
        let _home = home_with(&server.uri(), |profile| {
            profile.pool_config = Some(PoolConfig::new(2, channels()));
        });
        let sequence =
            json_data(list_output(OutputFormat::Json).await)["channels"][0]["sequence_number"]
                .as_i64()
                .unwrap();
        let [first, second] = [1, 2].map(|seed| account_id_for_seed([seed; 32]));
        let key_header = format!("{:<56}", "public_key");
        assert_eq!(
            text(list_output(OutputFormat::Table).await),
            (
                0,
                format!(
                    "index  {key_header}  sequence_number\n\
                     1      {first}  {sequence}\n\
                     2      {second}  -\n\
                     pool_size: 2\n\
                     note: {LIST_NOTE}\n"
                )
            )
        );
    }

    let _home = home_with(&server.uri(), |profile| {
        profile.pool_config = Some(PoolConfig::new(0, vec![]));
    });
    assert_eq!(
        text(list_output(OutputFormat::Table).await),
        (
            0,
            format!("The pool has no channels.\npool_size: 0\nnote: {LIST_NOTE}\n")
        )
    );
}

#[tokio::test]
#[serial]
async fn pool_output_status_states() {
    let submission = PoolInitSubmission {
        envelope_hash: "e".repeat(64),
        tx_hash: "a".repeat(64),
        sequence: 1,
        send_started: true,
    };
    let pending_lines = |tx_hash: &str| {
        format!(
            "initialised: false\n\
             pending.channel_count: 2\n\
             pending.resume_with: stellar-agent pool init --resume --profile {NAME}\n\
             pending.seed_ready: true\n\
             pending.tx_hash: {tx_hash}\n"
        )
    };
    let submitted_lines = pending_lines(&submission.tx_hash);
    for (config, initialization, state_lines, size) in [
        (None, None, "initialised: false\n".to_owned(), 0),
        (
            Some(PoolConfig::new(2, channels())),
            None,
            "initialised: true\n".to_owned(),
            2,
        ),
        (None, Some(pending(None)), pending_lines("-"), 0),
        (None, Some(pending(Some(submission))), submitted_lines, 0),
    ] {
        let _home = home_with("http://127.0.0.1:1", |profile| {
            profile.pool_config = config;
            profile.pool_initialization = initialization;
        });
        assert_eq!(
            text(status_output(OutputFormat::Table).await),
            (
                0,
                format!(
                    "{state_lines}pool_size: {size}\nfree: {size}\nin_flight: 0\n\
                     note: {STATUS_NOTE}\n"
                )
            )
        );
    }
}

#[tokio::test]
#[serial]
async fn pool_output_json_unchanged() {
    let server = endpoint_knowing_the_first_channel().await;
    {
        let _home = home_with(&server.uri(), |profile| {
            profile.pool_config = Some(PoolConfig::new(2, channels()));
        });
        let data = json_data(list_output(OutputFormat::Json).await);
        assert!(data["channels"][0]["sequence_number"].is_i64(), "{data}");
        assert_eq!(
            data["channels"][1],
            json!({ "index": 2, "public_key": account_id_for_seed([2; 32]) })
        );
        assert_eq!(data["pool_size"], 2);
        assert_eq!(data["note"], LIST_NOTE);
        assert_eq!(
            json_data(status_output(OutputFormat::Json).await),
            json!({
                "initialised": true, "pool_size": 2, "free": 2, "in_flight": 0,
                "note": STATUS_NOTE
            })
        );
    }
    {
        let _home = home_with(&server.uri(), |profile| {
            profile.pool_initialization = Some(pending(None));
        });
        assert_eq!(
            json_data(status_output(OutputFormat::Json).await)["pending"],
            json!({
                "channel_count": 2, "tx_hash": null, "seed_ready": true,
                "resume_with": format!("stellar-agent pool init --resume --profile {NAME}")
            })
        );
        assert_error_in_both_formats(
            &list_output(OutputFormat::Json).await,
            list_output(OutputFormat::Table).await,
            "internal.unexpected_state",
        );
    }

    let sandbox = StateSandbox::new().unwrap();
    let _guard = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    assert_error_in_both_formats(
        &list_output(OutputFormat::Json).await,
        list_output(OutputFormat::Table).await,
        "validation.profile_not_found",
    );
    assert_error_in_both_formats(
        &status_output(OutputFormat::Json).await,
        status_output(OutputFormat::Table).await,
        "validation.profile_not_found",
    );
}

/// The JSON run prints one error envelope and the table run prints the same
/// error on one line. Both exit `1`.
fn assert_error_in_both_formats(json: &(i32, Vec<u8>), table: (i32, Vec<u8>), code: &str) {
    assert_eq!(json.0, 1);
    let envelope = single_json_document(&json.1);
    assert_eq!(envelope["ok"], false, "{envelope}");
    assert_eq!(envelope["error"]["code"], code, "{envelope}");
    let message = envelope["error"]["message"].as_str().unwrap();
    assert_eq!(text(table), (1, format!("Error: {code} — {message}\n")));
}
