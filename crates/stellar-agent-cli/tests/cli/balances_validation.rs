//! Balance argument, request and output contracts at the CLI boundary.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use serde_json::{Value, json};
use stellar_agent_test_support::sandbox::StateSandbox;
use stellar_agent_test_support::xdr_fixtures::{
    EchoIdResponder, account_entry_xdr_with_balance, account_ledger_key_xdr,
};
use stellar_xdr::{LedgerKey, Limits, ReadXdr};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer};

pub(super) const ACCOUNT: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
const CREDIT: &str = "USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
const OTHER_CREDIT: &str = "EURC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
const ABSENT_CREDIT: &str = "ABST:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

/// An endpoint that answers every RPC with the ledger entry of [`ACCOUNT`].
pub(super) async fn endpoint() -> MockServer {
    endpoint_with_credits(false).await
}

async fn endpoint_with_credits(credits: bool) -> MockServer {
    let server = MockServer::start().await;
    let mut entries = vec![json!({"key": account_ledger_key_xdr(ACCOUNT),
        "xdr": account_entry_xdr_with_balance(ACCOUNT, 25_000_000),
        "lastModifiedLedgerSeq": 1000})];
    if credits {
        for (code, balance) in [("EURC", 40_000_000), ("USDC", 30_000_000)] {
            let issuer = CREDIT.split_once(':').unwrap().1;
            entries.push(json!({
                "key": stellar_agent_test_support::xdr_fixtures::trustline_ledger_key_xdr(ACCOUNT, code, issuer),
                "xdr": stellar_agent_test_support::xdr_fixtures::trustline_entry_xdr(ACCOUNT, code, issuer, balance),
                "lastModifiedLedgerSeq": 1000
            }));
        }
    }
    Mock::given(method("POST"))
        .respond_with(EchoIdResponder::new(json!({
            "entries": entries,
            "latestLedger": 1001
        })))
        .mount(&server)
        .await;
    server
}

fn command(home: &StateSandbox) -> std::process::Command {
    let mut command = stellar_agent_test_support::cli_child::cli_command(
        env!("CARGO_BIN_EXE_stellar-agent"),
        home.path(),
    )
    .unwrap();
    command
        .env("STELLAR_AGENT_HOME", home.path())
        .env_remove("STELLAR_AGENT_PROFILE")
        .env_remove("STELLAR_AGENT_RPC_URL")
        .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
        .env(
            "STELLAR_AGENT_HEADLESS_KEYRING_KEY",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        );
    command
}

fn run(
    home: &StateSandbox,
    url: &str,
    account: &str,
    assets: &[&str],
    format: &str,
) -> std::process::Output {
    let mut command = command(home);
    command.args([
        "balances",
        "--account",
        account,
        "--rpc-url",
        url,
        "--output",
        format,
    ]);
    for asset in assets {
        command.args(["--asset", asset]);
    }
    command.output().unwrap()
}

fn payload(output: &std::process::Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| panic!("{e}: {output:?}"))
}

async fn keys(server: &MockServer) -> Vec<LedgerKey> {
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
    assert_eq!(body["method"], "getLedgerEntries");
    body["params"]["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| LedgerKey::from_xdr_base64(key.as_str().unwrap(), Limits::none()).unwrap())
        .collect()
}

fn muxed(id: u64) -> String {
    stellar_strkey::ed25519::MuxedAccount {
        ed25519: stellar_strkey::ed25519::PublicKey::from_string(ACCOUNT)
            .unwrap()
            .0,
        id,
    }
    .to_string()
    .as_str()
    .to_owned()
}

#[tokio::test]
async fn balances_reads_muxed_base_and_echoes_account() {
    let home = StateSandbox::new().unwrap();
    let issuer = CREDIT.split_once(':').unwrap().1;
    type BalanceCase<'a> = (&'a [&'a str], &'a [&'a str], &'a [(&'a str, &'a str)]);
    let cases: [BalanceCase<'_>; 3] = [
        (&[], &[], &[]),
        (&["native", "XLM"], &[], &[]),
        (
            &["XLM", CREDIT, OTHER_CREDIT, "native", CREDIT, ABSENT_CREDIT],
            &["USDC", "EURC", "USDC", "ABST"],
            &[
                ("USDC", "3.0000000"),
                ("EURC", "4.0000000"),
                ("USDC", "3.0000000"),
            ],
        ),
    ];
    for account in [ACCOUNT.to_owned(), muxed(0), muxed(17), muxed(u64::MAX)] {
        for (raw_assets, expected_key_codes, expected_credits) in cases {
            for format in ["json", "table"] {
                let server = endpoint_with_credits(!expected_credits.is_empty()).await;
                let output = run(&home, &server.uri(), &account, raw_assets, format);
                assert_eq!(output.status.code(), Some(0), "{output:?}");
                if format == "json" {
                    let mut expected_balances = vec![json!({
                        "asset": {
                            "asset_type": "native",
                        },
                        "balance": "2.5000000",
                        "limit": null,
                        "buying_liabilities": "0.0000000",
                        "selling_liabilities": "0.0000000",
                    })];
                    expected_balances.extend(expected_credits.iter().map(|(code, amount)| {
                        json!({
                            "asset": {
                                "asset_type": "credit_alphanum4",
                                "code": *code,
                                "issuer": issuer,
                            },
                            "balance": *amount,
                            "limit": "922337203685.4775807",
                            "buying_liabilities": "0.0000000",
                            "selling_liabilities": "0.0000000",
                        })
                    }));
                    let expected_data = json!({
                        "account_id": account,
                        "sequence_number": 100,
                        "subentry_count": 0,
                        "balances": expected_balances,
                        "thresholds": {
                            "low": 0,
                            "med": 0,
                            "high": 0,
                            "master": 1,
                        },
                        "signers": [],
                        "account_flags": {
                            "auth_required": false,
                            "auth_revocable": false,
                            "auth_immutable": false,
                            "auth_clawback_enabled": false,
                        },
                    });
                    let mut value = payload(&output);
                    let request_id = value
                        .as_object_mut()
                        .unwrap()
                        .remove("request_id")
                        .expect("envelope must carry request_id");
                    assert!(request_id.as_str().is_some_and(|id| !id.is_empty()));
                    assert_eq!(
                        value,
                        json!({
                            "ok": true,
                            "data": expected_data,
                        })
                    );
                } else {
                    let text = String::from_utf8(output.stdout).unwrap();
                    assert!(text.contains("Asset") && text.contains("Balance"), "{text}");
                    assert!(text.contains("2.5000000"), "{text}");
                    assert!(!text.contains("ABST"), "{text}");
                    let rows: Vec<_> = text
                        .lines()
                        .filter(|line| line.contains("USDC") || line.contains("EURC"))
                        .collect();
                    assert_eq!(rows.len(), expected_credits.len(), "{text}");
                    for (row, (code, _)) in rows.iter().zip(expected_credits) {
                        assert!(row.contains(code), "{text}");
                    }
                }
                let keys = keys(&server).await;
                assert_eq!(keys.len(), 1 + expected_key_codes.len());
                assert_eq!(
                    keys[0],
                    LedgerKey::from_xdr_base64(account_ledger_key_xdr(ACCOUNT), Limits::none())
                        .unwrap()
                );
                for (key, code) in keys[1..].iter().zip(expected_key_codes) {
                    assert_eq!(
                        *key,
                        LedgerKey::from_xdr_base64(
                            stellar_agent_test_support::xdr_fixtures::trustline_ledger_key_xdr(
                                ACCOUNT, code, issuer
                            ),
                            Limits::none()
                        )
                        .unwrap()
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn balances_enforces_shared_asset_cap_before_effects() {
    let home = StateSandbox::new().unwrap();
    for count in [0, 99, 100, 101] {
        let server = endpoint().await;
        let output = run(&home, &server.uri(), ACCOUNT, &vec![CREDIT; count], "json");
        let value = payload(&output);
        if count <= 100 {
            assert_eq!(output.status.code(), Some(0), "{value}");
            assert_eq!(keys(&server).await.len(), count + 1);
            assert!(value["data"].get("requested_trustlines").is_none());
        } else {
            assert_eq!(output.status.code(), Some(1), "{value}");
            assert_eq!(value["error"]["code"], "validation.config_invalid");
            let message = value["error"]["message"].as_str().unwrap();
            for expected in ["--asset", "101", "100"] {
                assert!(message.contains(expected), "{message}");
            }
            assert!(server.received_requests().await.unwrap().is_empty());
        }
    }
    for (account, count, code) in [
        ("rejected-account", 101, "validation.address_invalid"),
        (ACCOUNT, 101, "validation.config_invalid"),
        (ACCOUNT, 100, "validation.asset_invalid"),
    ] {
        let server = endpoint().await;
        let mut assets = vec![CREDIT; count];
        assets[0] = "MALFORMED-DO-NOT-ECHO";
        let output = run(&home, &server.uri(), account, &assets, "json");
        assert_eq!(output.status.code(), Some(1));
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains("MALFORMED-DO-NOT-ECHO"),
            "stdout must not echo rejected asset input"
        );
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("MALFORMED-DO-NOT-ECHO"),
            "stderr must not echo rejected asset input"
        );
        let value = payload(&output);
        assert_eq!(value["error"]["code"], code);
        assert!(server.received_requests().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn balances_native_aliases_count_toward_cap() {
    let home = StateSandbox::new().unwrap();
    for pattern in [vec!["native"], vec!["XLM"], vec!["nAtIvE", "xLm", CREDIT]] {
        for count in [100, 101] {
            let server = endpoint().await;
            let assets: Vec<&str> = pattern.iter().copied().cycle().take(count).collect();
            let output = run(&home, &server.uri(), ACCOUNT, &assets, "json");
            let value = payload(&output);
            if count == 100 {
                assert_eq!(output.status.code(), Some(0), "{value}");
                assert_eq!(
                    keys(&server).await.len(),
                    1 + assets.iter().filter(|asset| **asset == CREDIT).count()
                );
                assert_eq!(value["data"]["balances"][0]["balance"], "2.5000000");
            } else {
                assert_eq!(output.status.code(), Some(1));
                assert_eq!(value["error"]["code"], "validation.config_invalid");
                assert!(server.received_requests().await.unwrap().is_empty());
            }
        }
    }
}

#[tokio::test]
async fn balances_table_error_sanitizes_returned_control_characters() {
    let home = StateSandbox::new().unwrap();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(|request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            wiremock::ResponseTemplate::new(200)
                .set_body_json(json!({"jsonrpc": "2.0", "id": body["id"],
                "error": {"code": -32603, "message": "raw\u{1b}[31m\nmessage"}}))
        })
        .mount(&server)
        .await;
    for (account, assets, expected) in [
        (ACCOUNT, vec![], "network.rpc_unreachable"),
        ("rejected-account", vec![], "validation.address_invalid"),
        (ACCOUNT, vec![CREDIT; 101], "validation.config_invalid"),
    ] {
        for format in ["table", "json"] {
            let output = run(&home, &server.uri(), account, &assets, format);
            assert_eq!(output.status.code(), Some(1));
            if format == "json" {
                assert_eq!(payload(&output)["error"]["code"], expected);
            } else {
                let text = String::from_utf8(output.stdout).unwrap();
                assert!(text.starts_with(&format!("Error: {expected} — ")), "{text}");
                assert!(!text.contains('\u{1b}'));
                assert_eq!(text.matches('\n').count(), 1);
            }
        }
    }
}

/// The write end of a pipe that no process can read.
///
/// The read end closes before the child exists, so the child cannot write
/// while this test still holds it open. A child that another test thread
/// spawns while the read end exists holds a copy until it executes its
/// program. On macOS the standard library sets close-on-exec only after it
/// creates a pipe, so a child spawned between the two steps keeps its copy
/// for its lifetime. A write fails with a broken pipe only when no process
/// holds a read end. A pipe without one gains one only through a `/proc`
/// reopen, which no test does. After a failed probe write every later write
/// fails, and a pipe whose probe write succeeds is replaced.
pub(super) fn readerless_pipe() -> std::io::PipeWriter {
    use std::io::Write as _;
    for _ in 0..100 {
        let (reader, mut writer) = std::io::pipe().unwrap();
        drop(reader);
        match writer.write_all(b"x") {
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => return writer,
            Err(error) => panic!("the probe write failed without a broken pipe: {error}"),
            Ok(()) => {}
        }
    }
    panic!("another process held a read end of each of 100 pipes");
}

#[tokio::test]
async fn balances_json_broken_pipe_exits_one() {
    let home = StateSandbox::new().unwrap();
    let server = endpoint().await;
    super::output_failure_exit_code::assert_output_failure(command(&home).args([
        "balances",
        "--account",
        ACCOUNT,
        "--rpc-url",
        &server.uri(),
    ]));
    assert_eq!(keys(&server).await.len(), 1);
}

#[tokio::test]
async fn balance_fee_endpoint_binding_matrix() {
    let home = StateSandbox::new().unwrap();
    let server = endpoint().await;
    let output = run(&home, &server.uri(), ACCOUNT, &[], "json");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(payload(&output)["data"]["account_id"], ACCOUNT);
    assert_eq!(keys(&server).await.len(), 1);
    let output = command(&home)
        .args(["fees", "stats", "--rpc-url", &server.uri()])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        payload(&output)["error"]["code"],
        "validation.config_invalid"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    let output = run(
        &home,
        "https://user:DO-NOT-ECHO@example.invalid",
        ACCOUNT,
        &[],
        "json",
    );
    assert_eq!(payload(&output)["error"]["code"], "validation.usage_error");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("DO-NOT-ECHO"));
    let fees = super::fees_stats_endpoint_rules::start_fee_stats_rpc(12345).await;
    use stellar_agent_core::profile::{ProtectionSetting, loader, schema::Profile};
    for (name, mainnet, protected) in [
        ("standard", false, false),
        ("protected", false, true),
        ("mainnet-default", true, false),
        ("mainnet", true, true),
    ] {
        let url = if protected || mainnet {
            "https://fees.example/primary".to_owned()
        } else {
            fees.uri()
        };
        let mut builder = if mainnet {
            Profile::builder_mainnet_named(
                name,
                &url,
                &format!("stellar-agent-signer-{name}"),
                "default",
                &format!("stellar-agent-nonce-{name}"),
                "default",
            )
        } else {
            Profile::builder_testnet_named(
                name,
                &format!("stellar-agent-signer-{name}"),
                "default",
                &format!("stellar-agent-nonce-{name}"),
                "default",
            )
            .rpc_url(&url)
        };
        if protected {
            builder = builder.protections(ProtectionSetting::MainnetEquivalent);
        }
        let profile = builder
            .audit_log_path(home.path().join(format!("audit/{name}.jsonl")))
            .with_noop_engine()
            .build();
        loader::save_to_dir(name, &profile, &home.path().join("profiles")).unwrap();
        if !protected && !mainnet {
            let output = command(&home)
                .args(["fees", "stats", "--profile", name])
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            assert_eq!(payload(&output)["data"]["latest_ledger"], 12345);
        }
        let before = fees.received_requests().await.unwrap().len();
        let output = command(&home)
            .args(["fees", "stats", "--profile", name, "--rpc-url", &url])
            .output()
            .unwrap();
        if protected || mainnet {
            assert_eq!(output.status.code(), Some(1));
            assert_eq!(
                payload(&output)["error"]["code"],
                "profile.non_overlayable_field"
            );
            assert_eq!(fees.received_requests().await.unwrap().len(), before);
        } else {
            assert_eq!(output.status.code(), Some(0));
            assert_eq!(payload(&output)["data"]["latest_ledger"], 12345);
            assert_eq!(fees.received_requests().await.unwrap().len(), before + 1);
        }
        for override_url in [url, server.uri()] {
            if !protected && !mainnet && override_url == fees.uri() {
                // That endpoint answers fee requests only.
                continue;
            }
            let before = server.received_requests().await.unwrap().len();
            let output = command(&home)
                .args(["balances", "--account", ACCOUNT, "--profile", name])
                .args(["--rpc-url", &override_url])
                .output()
                .unwrap();
            let after = server.received_requests().await.unwrap().len();
            if protected || mainnet {
                assert_eq!(output.status.code(), Some(1));
                assert_eq!(
                    payload(&output)["error"]["code"],
                    "profile.non_overlayable_field"
                );
                assert_eq!(after, before);
            } else {
                assert_eq!(output.status.code(), Some(0), "{output:?}");
                assert_eq!(
                    payload(&output)["data"]["balances"][0]["balance"],
                    "2.5000000"
                );
                assert_eq!(after, before + 1);
            }
        }
    }
}

#[test]
fn balances_client_construction_refusal_preserves_envelope() {
    let home = StateSandbox::new().unwrap();
    for format in ["json", "table"] {
        let output = run(&home, "ftp://example.invalid", ACCOUNT, &[], format);
        assert_eq!(output.status.code(), Some(1));
        if format == "json" {
            assert_eq!(payload(&output)["error"]["code"], "network.rpc_unreachable");
        } else {
            assert!(
                String::from_utf8_lossy(&output.stdout)
                    .starts_with("Error: network.rpc_unreachable — ")
            );
        }
    }
}

#[test]
fn balances_refuses_invalid_accounts_before_client_construction() {
    let home = StateSandbox::new().unwrap();
    let secret = stellar_strkey::ed25519::PrivateKey::from_payload(&[1; 32])
        .unwrap()
        .as_unredacted()
        .to_string()
        .as_str()
        .to_owned();
    let contract = stellar_strkey::Contract([3; 32])
        .to_string()
        .as_str()
        .to_owned();
    let mut checksum = ACCOUNT.to_owned();
    checksum.pop();
    checksum.push('A');
    let muxed_contract = stellar_strkey::MuxedContract {
        contract_id: [3; 32],
        id: 1,
    }
    .to_string()
    .as_str()
    .to_owned();
    for account in [
        "rejected-account".to_owned(),
        format!(" {ACCOUNT}"),
        format!("{ACCOUNT} "),
        secret,
        contract,
        muxed_contract,
        checksum,
    ] {
        let output = run(
            &home,
            "ftp://example.invalid",
            &account,
            &vec!["MALFORMED"; 101],
            "json",
        );
        assert_eq!(output.status.code(), Some(1));
        let value = payload(&output);
        assert_eq!(value["error"]["code"], "validation.address_invalid");
        let message = value["error"]["message"].as_str().unwrap();
        assert!(message.contains("--account"), "{message}");
        assert!(!message.contains("payment destination"));
        assert!(!message.contains(&account));
    }
}

#[test]
fn balances_refuses_excess_assets_before_client_construction() {
    let home = StateSandbox::new().unwrap();
    for asset in [CREDIT, "malformed-asset"] {
        let output = run(
            &home,
            "ftp://example.invalid",
            ACCOUNT,
            &vec![asset; 101],
            "json",
        );
        assert_eq!(output.status.code(), Some(1));
        let value = payload(&output);
        assert_eq!(value["error"]["code"], "validation.config_invalid");
        let message = value["error"]["message"].as_str().unwrap();
        for expected in ["--asset", "101", "100"] {
            assert!(message.contains(expected));
        }
    }
}

#[tokio::test]
async fn balances_native_assets_use_account_entry() {
    let home = StateSandbox::new().unwrap();
    for account in [ACCOUNT.to_owned(), muxed(17)] {
        for assets in [
            vec!["XLM"],
            vec![],
            vec!["native"],
            vec!["XLM", "native"],
            vec![CREDIT, "native", OTHER_CREDIT, CREDIT, "xLm"],
        ] {
            let server = endpoint().await;
            let output = run(&home, &server.uri(), &account, &assets, "json");
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            let requested = keys(&server).await;
            let credits: Vec<_> = assets
                .iter()
                .filter_map(|asset| asset.split_once(':'))
                .collect();
            assert_eq!(
                requested.len(),
                1 + credits.len(),
                "native aliases must not produce trustline keys"
            );
            for (key, (code, issuer)) in requested[1..].iter().zip(credits) {
                assert!(
                    matches!(key, LedgerKey::Trustline(line) if !matches!(line.asset, stellar_xdr::TrustLineAsset::Native))
                );
                assert_eq!(
                    *key,
                    LedgerKey::from_xdr_base64(
                        stellar_agent_test_support::xdr_fixtures::trustline_ledger_key_xdr(
                            ACCOUNT, code, issuer
                        ),
                        Limits::none()
                    )
                    .unwrap()
                );
            }
            let value = payload(&output);
            assert_eq!(value["data"]["account_id"], account);
            assert_eq!(value["data"]["balances"].as_array().unwrap().len(), 1);
            assert_eq!(value["data"]["balances"][0]["balance"], "2.5000000");
            assert!(value["data"].get("requested_trustlines").is_none());
        }
    }
}
