//! Output tests for the `pool` commands, driven through the path `run` uses.
#![allow(clippy::unwrap_used, reason = "test assertions")]

use serde_json::{Value, json};
use serial_test::serial;
use stellar_agent_core::envelope::OutputFormat;
use stellar_agent_core::profile::loader;
use stellar_agent_core::profile::schema::{
    KeyringEntryRef, PoolChannelRecord, PoolConfig, PoolInitSubmission, PoolInitialization, Profile,
};
use stellar_agent_test_support::sandbox::StateSandbox;
use stellar_agent_test_support::signed_envelope::{account_id_for_seed, ledger_entries_result_for};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use super::{init, list, status};
use crate::common::render::single_json_document;

const NAME: &str = "pool-output";
const LIST_NOTE: &str = "sequence numbers were read from the network just now";
const STATUS_NOTE: &str = "free/in_flight reflect the persisted config of a stateless CLI process, \
    not a live allocator; live utilisation arrives with the \
    concurrent-submission allocator";

/// A wallet home holding one saved profile.
struct Home {
    sandbox: StateSandbox,
    _guard: stellar_agent_test_support::StellarAgentHomeGuard,
}

fn home_with(rpc_url: &str, configure: impl FnOnce(&mut Profile)) -> Home {
    let sandbox = StateSandbox::new().unwrap();
    let guard = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let home = Home {
        sandbox,
        _guard: guard,
    };
    save_profile(&home, rpc_url, configure);
    home
}

/// Saves the test profile, changed by `configure`, in `home`.
fn save_profile(home: &Home, rpc_url: &str, configure: impl FnOnce(&mut Profile)) {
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
    loader::save_to_dir(NAME, &profile, &home.sandbox.path().join("profiles")).unwrap();
}

async fn list_output(output: OutputFormat) -> (i32, Vec<u8>) {
    let args = list::PoolListArgs {
        profile: Some(NAME.to_owned()),
        output,
    };
    let mut out = Vec::new();
    (list::run_to(&args, &mut out).await, out)
}

/// `pool init --resume` with the key store the test installed.
async fn init_output(output: OutputFormat) -> (i32, Vec<u8>) {
    #[derive(clap::Parser)]
    struct Harness {
        #[command(flatten)]
        args: init::PoolInitArgs,
    }
    let format = output.to_string();
    let argv = ["init", "--resume", "--profile", NAME, "--output", &format];
    let args = <Harness as clap::Parser>::try_parse_from(argv)
        .unwrap()
        .args;
    crate::common::render::take_rendered_raw_for_test();
    let code = init::run_with_dependencies(&args, || Ok(())).await;
    let mut lines = crate::common::render::take_rendered_raw_for_test().join("\n");
    lines.push('\n');
    (code, lines.into_bytes())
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
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&out));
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

/// `pool init` prints each result as a table and as JSON: a creation that is
/// still pending, the pool it completes, and a pool that is already there.
#[tokio::test]
#[serial]
async fn pool_output_init_results() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let seed = zeroize::Zeroizing::new([0x5c; 64]);
    let derived = init::channels(&seed, 2).unwrap();
    let [first, second] = [0, 1].map(|index: usize| derived[index].public_key.clone());
    // One present channel account leaves the creation pending.
    let server = crate::test_rpc::ClassicRpc::testnet(&[&first])
        .serve()
        .await;
    let unfinished = PoolInitialization {
        channels: derived.clone(),
        ..pending(None)
    };
    let finished = PoolInitialization {
        completion_ledger: Some(1005),
        ..unfinished.clone()
    };
    let channel_lines = format!(
        "channel_count: 2\n\
         channels.0.index: 1\nchannels.0.public_key: {first}\n\
         channels.1.index: 2\nchannels.1.public_key: {second}\n"
    );
    let pending_lines = format!(
        "initialised: false\npending: true\n\
         resume_with: stellar-agent pool init --resume --profile {NAME}\ntx_hash: -\n"
    );
    // One home for all results: the key store keeps the audit log of a profile.
    stellar_agent_test_support::keyring_mock::install().unwrap();
    let home = home_with(&server.uri(), |profile| {
        let audit_key = &profile.audit_log_hash_chain_key_id;
        let master = KeyringEntryRef::default_pool_master_key(NAME);
        for (entry, secret) in [(&master, &seed[..]), (audit_key, &[0x3a; 32])] {
            keyring_core::Entry::new(&entry.service, &entry.account)
                .unwrap()
                .set_password(&URL_SAFE_NO_PAD.encode(secret))
                .unwrap();
        }
    });
    for (initialization, lines, field, value) in [
        (Some(unfinished), &pending_lines, "pending", json!(true)),
        (Some(finished), &channel_lines, "ledger", json!(1005)),
        (None, &channel_lines, "initialised", json!(true)),
    ] {
        for output in [OutputFormat::Table, OutputFormat::Json] {
            save_profile(&home, &server.uri(), |profile| {
                if initialization.is_none() {
                    profile.pool_config = Some(PoolConfig::new(2, derived.clone()));
                }
                profile.pool_initialization = initialization.clone();
            });
            let printed = init_output(output).await;
            if output == OutputFormat::Table {
                let (code, printed) = text(printed);
                assert_eq!(code, 0, "{printed}");
                assert!(printed.starts_with(lines), "{printed}");
                assert!(
                    printed.contains(&format!("{field}: {value}\n")),
                    "{printed}"
                );
            } else {
                let data = json_data(printed);
                assert_eq!(data[field], value, "{data}");
            }
        }
    }

    save_profile(&home, &server.uri(), |_| ());
    assert_error_in_both_formats(
        &init_output(OutputFormat::Json).await,
        init_output(OutputFormat::Table).await,
        "submission.record_unavailable",
    );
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
