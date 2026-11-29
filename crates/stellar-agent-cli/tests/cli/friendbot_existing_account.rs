//! Friendbot refusals retain their public code on both CLI funding surfaces.

#![allow(clippy::expect_used, reason = "test fixtures and assertions")]

use serde_json::{Value, json};
use stellar_agent_test_support::{cli_child::cli_command, sandbox::StateSandbox};
use wiremock::matchers::{method, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ACCOUNT: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";

async fn assert_existing_account(args: &[&str]) {
    assert_existing_account_with_env(args, &[]).await;
}

async fn assert_existing_account_with_env(args: &[&str], extra_env: &[(&str, &str)]) {
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(query_param("addr", ACCOUNT))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "type": "https://stellar.org/horizon-errors/bad_request",
            "title": "Bad Request",
            "status": 400,
            "detail": "createAccountAlreadyExist (AAAAAAAAAGT/////AAAAAQAAAAAAAAAA/////AAAAAA=)",
        })))
        .expect(1)
        .mount(&mock)
        .await;

    let home = StateSandbox::new().expect("isolated home");
    let mut command =
        cli_command(env!("CARGO_BIN_EXE_stellar-agent"), home.path()).expect("isolated CLI child");
    command.args(args).args(["--friendbot-url", &mock.uri()]);
    for (key, value) in extra_env {
        command.env(key, value);
    }
    let output = tokio::task::spawn_blocking(move || command.output().expect("CLI runs"))
        .await
        .expect("CLI task");
    let envelope: Value = serde_json::from_slice(&output.stdout).expect("JSON envelope");
    assert_eq!(output.status.code(), Some(1), "{envelope}");
    assert_eq!(envelope["ok"], false, "{envelope}");
    assert_eq!(
        envelope["error"]["code"],
        "network.friendbot_account_already_funded"
    );
    assert!(
        envelope["error"]["message"]
            .as_str()
            .expect("message")
            .contains(ACCOUNT)
    );
    mock.verify().await;
}

async fn assert_refused_url(
    args: &[&str],
    friendbot_url: &str,
    extra_env: &[(&str, &str)],
    expected_reason: &str,
) {
    let home = StateSandbox::new().expect("isolated home");
    let mut command =
        cli_command(env!("CARGO_BIN_EXE_stellar-agent"), home.path()).expect("isolated CLI child");
    command.args(args).args(["--friendbot-url", friendbot_url]);
    for (key, value) in extra_env {
        command.env(key, value);
    }
    let output = tokio::task::spawn_blocking(move || command.output().expect("CLI runs"))
        .await
        .expect("CLI task");
    let envelope: Value = serde_json::from_slice(&output.stdout).expect("JSON envelope");
    assert_eq!(output.status.code(), Some(1), "{envelope}");
    assert_eq!(envelope["ok"], false, "{envelope}");
    assert_eq!(
        envelope["error"]["code"], "network.rpc_unreachable",
        "{envelope}"
    );
    let message = envelope["error"]["message"].as_str().expect("message");
    assert!(message.contains("the friendbot endpoint"), "{message}");
    assert!(message.contains(expected_reason), "{message}");
}

#[tokio::test]
async fn friendbot_refuses_an_unlisted_url_without_a_request() {
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&mock)
        .await;

    assert_refused_url(
        &["friendbot", "--account", ACCOUNT],
        &mock.uri(),
        &[],
        "the friendbot URL must use HTTPS",
    )
    .await;

    mock.verify().await;
    assert!(
        mock.received_requests()
            .await
            .expect("received requests")
            .is_empty()
    );
}

#[tokio::test]
async fn friendbot_reports_an_account_created_by_an_earlier_attempt() {
    assert_existing_account(&[
        "friendbot",
        "--account",
        ACCOUNT,
        "--friendbot-url-unchecked",
    ])
    .await;
}

#[tokio::test]
async fn accounts_create_refuses_an_unlisted_url_without_a_request() {
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&mock)
        .await;

    assert_refused_url(
        &["accounts", "create", ACCOUNT, "--fund-with-friendbot"],
        &mock.uri(),
        &[],
        "the friendbot URL must use HTTPS",
    )
    .await;

    #[cfg(not(feature = "test-loopback"))]
    assert_refused_url(
        &["accounts", "create", ACCOUNT, "--fund-with-friendbot"],
        &mock.uri(),
        &[("STELLAR_AGENT_TEST_FRIENDBOT_LOOPBACK", "1")],
        "the friendbot URL must use HTTPS",
    )
    .await;

    mock.verify().await;
    assert!(
        mock.received_requests()
            .await
            .expect("received requests")
            .is_empty()
    );
}

#[cfg(feature = "test-loopback")]
#[tokio::test]
async fn accounts_create_reports_an_account_created_by_an_earlier_attempt() {
    assert_existing_account_with_env(
        &["accounts", "create", ACCOUNT, "--fund-with-friendbot"],
        &[("STELLAR_AGENT_TEST_FRIENDBOT_LOOPBACK", "1")],
    )
    .await;
}

#[cfg(feature = "test-loopback")]
#[tokio::test]
async fn accounts_create_loopback_hook_requires_exact_one_and_keeps_userinfo_and_friendbot_strict()
{
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&mock)
        .await;

    for value in ["0", "true", ""] {
        assert_refused_url(
            &["accounts", "create", ACCOUNT, "--fund-with-friendbot"],
            &mock.uri(),
            &[("STELLAR_AGENT_TEST_FRIENDBOT_LOOPBACK", value)],
            "the friendbot URL must use HTTPS",
        )
        .await;
    }

    let credentialed = format!("http://user:pass@{}", mock.address());
    assert_refused_url(
        &["accounts", "create", ACCOUNT, "--fund-with-friendbot"],
        &credentialed,
        &[("STELLAR_AGENT_TEST_FRIENDBOT_LOOPBACK", "1")],
        "friendbot URL must not contain userinfo (user:pass@host)",
    )
    .await;

    assert_refused_url(
        &["friendbot", "--account", ACCOUNT],
        &mock.uri(),
        &[("STELLAR_AGENT_TEST_FRIENDBOT_LOOPBACK", "1")],
        "the friendbot URL must use HTTPS",
    )
    .await;

    mock.verify().await;
    assert!(
        mock.received_requests()
            .await
            .expect("received requests")
            .is_empty()
    );
}
