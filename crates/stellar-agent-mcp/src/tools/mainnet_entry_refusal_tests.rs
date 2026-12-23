//! Direct build/halt admission and mainnet refusals without startup authority,
//! with unsupported-mainnet controls for rule commit and SEP-43 sign-and-submit.
//!
//! Each commit case runs on the Noop engine and, as a separate test, on an engine
//! that allows every call, so the refusal is shown to precede the policy gate
//! whatever its verdict. Prepare cases use the allow-all engine. One prepare
//! case selects V1 in the profile without supplying verified mainnet authority.
//! The profile endpoint is a mock server that must
//! receive no request. The tool refusal precedes every key access. Server
//! construction reads the keyring and registers the platform store when none
//! is registered, so each test installs a fresh, empty mock store and holds
//! the `keyring` serial key. Commit envelopes are well formed, so a commit that
//! passed the refusal would reach the policy gate and beyond. Prepare arguments
//! are valid, so a prepare that passed admission would reach the endpoint.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only fixture construction and assertions"
)]

use std::sync::Arc;

use rmcp::model::CallToolResult;
use stellar_agent_core::profile::Profile;
use stellar_agent_stablecoin::pins::{USDC_MAINNET_ISSUER, USDC_TESTNET_ISSUER};
use stellar_xdr::{
    AccountId, AlphaNum4, AssetCode4, ChangeTrustAsset, ChangeTrustOp, ClaimClaimableBalanceOp,
    ClaimableBalanceId, CreateAccountOp, Hash, Limits, Memo, MuxedAccount, Operation,
    OperationBody, PaymentOp, Preconditions, PublicKey, SequenceNumber, Transaction,
    TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, VecM, WriteXdr,
};

use crate::server::WalletServer;
use crate::tools::common::AllowAllPolicyEngine;

pub(crate) const SOURCE_G: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";

/// Arms read hooks before construction; callers reset the counter after startup.
pub(crate) fn entry_read_hooks(profile: &Profile) -> Arc<std::sync::atomic::AtomicUsize> {
    use stellar_agent_core::profile::schema::protections_enablement_entry_ref;
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let enablement = protections_enablement_entry_ref(&profile.policy_window_state_key_id);
    let hooks = [
        &profile.policy_owner_key_id,
        &enablement,
        &profile.mcp_signer_default,
        &profile.mcp_nonce_key_alias,
        &profile.attestation_key_id,
        &profile.policy_window_state_key_id,
        &profile.audit_log_hash_chain_key_id,
    ]
    .into_iter()
    .map(|entry| {
        let reads = reads.clone();
        stellar_agent_test_support::keyring_mock::ReadHook::new(
            &entry.service,
            &entry.account,
            Arc::new(move || {
                reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }),
        )
    })
    .collect();
    stellar_agent_test_support::keyring_mock::install_with_read_hooks(hooks).unwrap();
    reads
}

pub(crate) fn entry_state(root: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut state = Vec::new();
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            state.extend(entry_state(&path));
        } else {
            state.push((path.clone(), std::fs::read(path).unwrap()));
        }
    }
    state.sort();
    state
}

pub(crate) fn entry_arguments(tool: &str, args: &serde_json::Value) -> Vec<serde_json::Value> {
    let mut malformed = args.clone();
    let target = if tool == "stellar_toolset_invoke" {
        &mut malformed["args"]
    } else {
        &mut malformed
    };
    for field in [
        "chain_id",
        "source",
        "source_account",
        "from",
        "destination",
        "balance_id",
        "asset",
        "amount",
        "envelope_xdr",
        "payment_required",
    ] {
        if target.get(field).is_some() {
            target[field] = serde_json::json!("invalid semantic value");
        }
    }
    let mut cases = vec![args.clone(), malformed];
    if tool.starts_with("stellar_x402_") {
        let mut repeat = args.clone();
        repeat["approval_nonce"] = serde_json::json!("repeat");
        repeat["approval_attestation"] = serde_json::json!("repeat");
        cases.push(repeat);
    }
    cases
}

pub(crate) async fn call_direct(
    server: &WalletServer,
    tool: &str,
    args: serde_json::Value,
) -> CallToolResult {
    let result = match tool {
        "stellar_sep43_sign_message" => {
            server
                .call_stellar_sep43_sign_message(serde_json::from_value(args).unwrap())
                .await
        }
        "stellar_sep53_sign_message" => {
            server
                .call_stellar_sep53_sign_message(serde_json::from_value(args).unwrap())
                .await
        }
        "stellar_rule_create" => {
            server
                .call_stellar_rule_create(serde_json::from_value(args).unwrap())
                .await
        }
        "stellar_rule_create_commit" => {
            server
                .call_stellar_rule_create_commit(serde_json::from_value(args).unwrap())
                .await
        }
        "stellar_pay" => {
            server
                .call_stellar_pay(serde_json::from_value(args).unwrap())
                .await
        }
        "stellar_pay_commit" => {
            server
                .call_stellar_pay_commit(serde_json::from_value(args).unwrap())
                .await
        }
        "stellar_create_account" => {
            server
                .call_stellar_create_account(serde_json::from_value(args).unwrap())
                .await
        }
        "stellar_create_account_commit" => {
            server
                .call_stellar_create_account_commit(serde_json::from_value(args).unwrap())
                .await
        }
        "stellar_claim" => {
            server
                .call_stellar_claim(serde_json::from_value(args).unwrap())
                .await
        }
        "stellar_claim_commit" => {
            server
                .call_stellar_claim_commit(serde_json::from_value(args).unwrap())
                .await
        }
        "stellar_trustline" => {
            server
                .call_stellar_trustline(serde_json::from_value(args).unwrap())
                .await
        }
        "stellar_trustline_commit" => {
            server
                .call_stellar_trustline_commit(serde_json::from_value(args).unwrap())
                .await
        }
        "stellar_x402_create_payment" => {
            server
                .call_stellar_x402_create_payment(serde_json::from_value(args).unwrap())
                .await
        }
        "stellar_x402_authenticated_payment" => {
            server
                .call_stellar_x402_authenticated_payment(serde_json::from_value(args).unwrap())
                .await
        }
        "stellar_toolset_invoke" => {
            server
                .call_stellar_toolset_invoke(serde_json::from_value(args).unwrap())
                .await
        }
        "stellar_defindex_vault_deposit" => {
            server
                .call_stellar_defindex_vault_deposit(serde_json::from_value(args).unwrap())
                .await
        }
        "stellar_defindex_vault_withdraw" => {
            server
                .call_stellar_defindex_vault_withdraw(serde_json::from_value(args).unwrap())
                .await
        }
        _ => panic!("not a census entry: {tool}"),
    };
    result.expect("entry refusal is a business result before semantic parsing")
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn direct_entries_share_build_halt_precedence() {
    direct_entry_cases(None).await;
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn toolset_refresh_feature_off_refuses_before_effects() {
    for tool in [
        "stellar_toolset_invoke:stellar_pay",
        "stellar_toolset_invoke:stellar_pay_commit",
    ] {
        direct_entry_cases(Some(tool)).await;
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn classic_refresh_feature_off_refuses_before_effects() {
    for tool in [
        "stellar_pay",
        "stellar_pay_commit",
        "stellar_claim_commit",
        "stellar_trustline_commit",
        "stellar_create_account_commit",
    ] {
        direct_entry_cases(Some(tool)).await;
    }
}

macro_rules! direct_entry_test {
    ($name:ident, $tool:literal) => {
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn $name() {
            direct_entry_cases(Some($tool)).await;
        }
    };
}

direct_entry_test!(pay_entry_precedes_effects, "stellar_pay");
direct_entry_test!(pay_commit_entry_precedes_effects, "stellar_pay_commit");
direct_entry_test!(claim_entry_precedes_effects, "stellar_claim");
direct_entry_test!(claim_commit_entry_precedes_effects, "stellar_claim_commit");
direct_entry_test!(create_entry_precedes_effects, "stellar_create_account");
direct_entry_test!(
    create_commit_entry_precedes_effects,
    "stellar_create_account_commit"
);
direct_entry_test!(trustline_entry_precedes_effects, "stellar_trustline");
direct_entry_test!(
    trustline_commit_entry_precedes_effects,
    "stellar_trustline_commit"
);
direct_entry_test!(
    x402_create_entry_precedes_effects,
    "stellar_x402_create_payment"
);
direct_entry_test!(
    x402_authenticated_entry_precedes_effects,
    "stellar_x402_authenticated_payment"
);
direct_entry_test!(toolset_entry_precedes_effects, "stellar_toolset_invoke");
direct_entry_test!(
    toolset_prepare_entry_precedes_effects,
    "stellar_toolset_invoke:stellar_pay"
);
direct_entry_test!(
    toolset_commit_entry_precedes_effects,
    "stellar_toolset_invoke:stellar_pay_commit"
);

async fn direct_entry_cases(only: Option<&str>) {
    use serde_json::json;
    use std::sync::atomic::Ordering;
    use stellar_agent_core::profile::{ProtectionSetting, halt};
    for (mainnet, protected, marker, downgraded) in [
        (true, false, false, false),
        (true, false, true, false),
        (false, false, true, false),
        (false, true, true, false),
        (false, true, false, false),
        (false, true, true, true),
        (false, true, false, true),
    ] {
        if !marker && only.is_some() {
            continue;
        }
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let profile = if mainnet {
            Profile::builder_mainnet_named(
                "entry",
                "https://rpc.example.invalid",
                "s",
                "a",
                "n",
                "a",
            )
            .with_noop_engine()
            .build()
        } else {
            Profile::builder_testnet_named("entry", "s", "a", "n", "a")
                .protections(if protected {
                    ProtectionSetting::MainnetEquivalent
                } else {
                    ProtectionSetting::Standard
                })
                .rpc_url("https://rpc.example.invalid")
                .with_noop_engine()
                .build()
        };
        let reads = entry_read_hooks(&profile);
        let server = WalletServer::new(profile).unwrap();
        if downgraded {
            let standard = Profile::builder_testnet_named("entry", "s", "a", "n", "a")
                .with_noop_engine()
                .build();
            stellar_agent_core::profile::loader::save_to_dir(
                "entry",
                &standard,
                &home.path().join("profiles"),
            )
            .unwrap();
        }
        if marker {
            halt::write_halt(home.path(), "entry", &halt::HaltMarker::now(None).unwrap()).unwrap();
        }
        reads.store(0, Ordering::SeqCst);
        let state = entry_state(home.path());
        let clients = stellar_agent_network::client::constructions_on_this_thread();
        let mutations = stellar_agent_test_support::keyring_mock::record_mutations().unwrap();
        let mut cases = if !marker {
            Vec::new()
        } else {
            startup_write_cases(if mainnet {
                "stellar:mainnet"
            } else {
                "stellar:testnet"
            })
        };
        cases.retain(|(tool, _)| {
            !matches!(
                *tool,
                "stellar_rule_create_commit" | "stellar_sep43_sign_and_submit_transaction"
            )
        });
        if !marker {
            let message = json!({"chain_id": "stellar:testnet", "message": "hello"});
            let proposal = json!({
                "chain_id": "stellar:testnet", "smart_account": "invalid", "name": "daily", "signers": []
            });
            let commit = json!({"chain_id": "stellar:testnet", "approval_nonce": "any-nonce"});
            cases.extend([
                ("stellar_sep43_sign_message", message.clone()),
                ("stellar_sep53_sign_message", message),
                (
                    "stellar_defindex_vault_deposit",
                    json!({
                        "chain_id": "stellar:testnet", "vault_address": "invalid",
                        "from_address": "invalid", "amounts_desired": ["0"], "amounts_min": ["0"],
                        "secondary_rpc_url": "https://secondary.example.invalid"
                    }),
                ),
                (
                    "stellar_defindex_vault_withdraw",
                    json!({
                        "chain_id": "stellar:testnet", "vault_address": "invalid",
                        "from_address": "invalid", "withdraw_shares": "0", "min_amounts_out": ["0"],
                        "secondary_rpc_url": "https://secondary.example.invalid"
                    }),
                ),
            ]);
            for (action, args) in [
                ("stellar_rule_create", proposal),
                ("stellar_rule_create_commit", commit),
            ] {
                cases.push((
                    "stellar_toolset_invoke",
                    json!({"toolset": "fixture", "action": action, "args": args}),
                ));
                cases.push((action, args));
            }
        }
        for (tool, args) in cases {
            if only.is_some_and(|only| match only.split_once(':') {
                Some((expected, action)) => tool != expected || args["action"] != action,
                None => tool != only,
            }) {
                continue;
            }
            for args in entry_arguments(tool, &args) {
                let result = call_direct(&server, tool, args).await;
                let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
                let expected =
                    if mainnet && (!marker || !stellar_agent_core::build_info::MAINNET_WRITE) {
                        "network.mainnet_write_forbidden"
                    } else if marker {
                        "profile.halted"
                    } else {
                        "profile.protected_writes_unavailable"
                    };
                assert_eq!(code, expected, "{tool}");
                if expected == "network.mainnet_write_forbidden" && !tool.starts_with("stellar_sep")
                {
                    assert_eq!(message, "this mainnet write is structurally refused");
                }
                assert_eq!(reads.load(Ordering::SeqCst), 0, "{tool}");
                assert_eq!(
                    stellar_agent_network::client::constructions_on_this_thread(),
                    clients,
                    "{tool}"
                );
                assert_eq!(entry_state(home.path()), state, "{tool}");
                assert!(mutations.mutations().is_empty(), "{tool}");
                for path in ["approvals", "operations", "toolsets", "spent"] {
                    assert!(!home.path().join(path).exists(), "{tool} created {path}");
                }
            }
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn build_refusal_precedes_halt_and_freshness_reads() {
    use std::sync::atomic::Ordering;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let profile = Profile::builder_mainnet_named(
        "refusal",
        "https://rpc.example.invalid",
        "s",
        "default",
        "n",
        "a",
    )
    .with_noop_engine()
    .build();
    let reads = entry_read_hooks(&profile);
    let server = WalletServer::new(profile).unwrap();
    reads.store(0, Ordering::SeqCst);
    // Stale policy bytes must not be loaded before the build/halt barrier.
    let policies = home.path().join("policies");
    std::fs::create_dir_all(&policies).unwrap();
    std::fs::write(policies.join("refusal.toml"), "stale policy").unwrap();
    stellar_agent_core::profile::halt::write_halt(
        home.path(),
        "refusal",
        &stellar_agent_core::profile::halt::HaltMarker::now(None).unwrap(),
    )
    .unwrap();
    let state = entry_state(home.path());
    let clients = stellar_agent_network::client::constructions_on_this_thread();
    let mutations = stellar_agent_test_support::keyring_mock::record_mutations().unwrap();
    let result = server
        .mainnet_write_admission(stellar_agent_network::checked::CheckedConsumer::McpPay)
        .err()
        .unwrap();
    let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
    if stellar_agent_core::build_info::MAINNET_WRITE {
        assert_eq!(code, "profile.halted");
    } else {
        assert_eq!(code, "network.mainnet_write_forbidden");
        assert_eq!(message, "this mainnet write is structurally refused");
    }
    let (_, args) = startup_write_cases("stellar:mainnet")
        .into_iter()
        .find(|(tool, _)| *tool == "stellar_pay_commit")
        .unwrap();
    let response =
        crate::server::tests::call_over_transport(server, "stellar_pay_commit", args).await;
    let routed = serde_json::from_value(response["result"].clone()).unwrap();
    let (routed_code, routed_message, _) = crate::tools::common::assert_business_envelope(&routed);
    assert_eq!((routed_code, routed_message), (code, message));
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    assert_eq!(entry_state(home.path()), state);
    assert!(mutations.mutations().is_empty());
    assert_eq!(
        stellar_agent_network::client::constructions_on_this_thread(),
        clients
    );
}

const DEST_G: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

/// A mainnet server on the Noop engine whose endpoint is `rpc`, or on an
/// allow-all engine when `allow_all` holds, over a fresh mock keyring store.
fn mainnet_server(rpc: &str, allow_all: bool) -> WalletServer {
    stellar_agent_test_support::keyring_mock::install().unwrap();
    let profile = Profile::builder_mainnet_named("refusal", rpc, "s", "default", "n", "a")
        .with_noop_engine()
        .build();
    let mut server = WalletServer::new(profile).unwrap();
    if allow_all {
        server.policy_engine = Arc::new(AllowAllPolicyEngine);
    }
    server
}

fn g_bytes(g: &str) -> [u8; 32] {
    stellar_strkey::ed25519::PublicKey::from_string(g)
        .unwrap()
        .0
}

/// A single-operation V1 envelope from [`SOURCE_G`], base64 encoded.
fn envelope(body: OperationBody) -> String {
    let tx = Transaction {
        source_account: MuxedAccount::Ed25519(Uint256(g_bytes(SOURCE_G))),
        fee: 100,
        seq_num: SequenceNumber(101),
        cond: Preconditions::None,
        memo: Memo::None,
        operations: vec![Operation {
            source_account: None,
            body,
        }]
        .try_into()
        .unwrap(),
        ext: TransactionExt::V0,
    };
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: VecM::default(),
    })
    .to_xdr_base64(Limits::none())
    .unwrap()
}

fn payment_envelope() -> String {
    envelope(OperationBody::Payment(PaymentOp {
        destination: MuxedAccount::Ed25519(Uint256(g_bytes(DEST_G))),
        asset: stellar_xdr::Asset::Native,
        amount: 100_000_000,
    }))
}

/// Structurally valid requests shared by the selected-startup regression.
pub(crate) fn startup_write_cases(chain: &str) -> Vec<(&'static str, serde_json::Value)> {
    use serde_json::json;
    let usdc_issuer = if chain == "stellar:mainnet" {
        USDC_MAINNET_ISSUER
    } else {
        USDC_TESTNET_ISSUER
    };
    let pay = json!({"chain_id": chain, "source": SOURCE_G, "destination": DEST_G, "amount": "10 XLM", "asset": "native"});
    let create = json!({"chain_id": chain, "source": SOURCE_G, "destination": DEST_G, "starting_balance": "1 XLM"});
    let claim = json!({"chain_id": chain, "source_account": SOURCE_G, "balance_id": format!("00000000{}", "07".repeat(32))});
    let trust =
        json!({"chain_id": chain, "from": SOURCE_G, "asset": format!("USDC:{usdc_issuer}")});
    let commit = |mut args: serde_json::Value, xdr: String| {
        args["nonce"] = json!("dGVzdA");
        args["expires_at_unix_ms"] = json!(u64::MAX);
        args["envelope_xdr"] = json!(xdr);
        args
    };
    let payment = commit(pay.clone(), payment_envelope());
    let mut cases = vec![
        ("stellar_pay", pay.clone()),
        ("stellar_pay_commit", payment.clone()),
        ("stellar_create_account", create.clone()),
        (
            "stellar_create_account_commit",
            commit(
                create,
                envelope(OperationBody::CreateAccount(CreateAccountOp {
                    destination: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(g_bytes(
                        DEST_G,
                    )))),
                    starting_balance: 10_000_000,
                })),
            ),
        ),
        ("stellar_claim", claim.clone()),
        (
            "stellar_claim_commit",
            commit(
                claim,
                envelope(OperationBody::ClaimClaimableBalance(
                    ClaimClaimableBalanceOp {
                        balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([7; 32])),
                    },
                )),
            ),
        ),
        ("stellar_trustline", trust),
        (
            "stellar_trustline_commit",
            commit(
                json!({"chain_id": chain, "from": SOURCE_G}),
                envelope(OperationBody::ChangeTrust(ChangeTrustOp {
                    line: ChangeTrustAsset::CreditAlphanum4(AlphaNum4 {
                        asset_code: AssetCode4(*b"USDC"),
                        issuer: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(g_bytes(
                            usdc_issuer,
                        )))),
                    }),
                    limit: i64::MAX,
                })),
            ),
        ),
        (
            "stellar_rule_create_commit",
            json!({"chain_id": chain, "approval_nonce": "any-nonce"}),
        ),
        (
            "stellar_sep43_sign_and_submit_transaction",
            json!({"chain_id": chain, "transaction_xdr": payment_envelope()}),
        ),
        (
            "stellar_toolset_invoke",
            json!({"toolset": "fixture", "action": "stellar_pay", "args": pay}),
        ),
        (
            "stellar_toolset_invoke",
            json!({"toolset": "fixture", "action": "stellar_pay_commit", "args": payment}),
        ),
    ];
    let required = json!({
        "scheme": "exact",
        "network": if chain == "stellar:mainnet" { "stellar:pubnet" } else { chain },
        "asset": "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
        "amount": "1000000", "payTo": DEST_G, "maxTimeoutSeconds": 300,
        "extra": { "areFeesSponsored": true }
    })
    .to_string();
    cases.extend([
        ("stellar_x402_create_payment", json!({"chain_id": chain, "payment_required": required, "business_id": "startup"})),
        ("stellar_x402_authenticated_payment", json!({"chain_id": chain, "payment_required": required, "business_id": "startup", "home_domain": "merchant.example.invalid"})),
    ]);
    cases
}

/// The trustline cases name the pinned issuer of their own chain: every test
/// that sends the mainnet cases refuses before the denomination check.
#[test]
fn startup_trustline_cases_name_the_issuer_of_their_chain() {
    for (chain, issuer) in [
        ("stellar:mainnet", USDC_MAINNET_ISSUER),
        ("stellar:testnet", USDC_TESTNET_ISSUER),
    ] {
        let cases = startup_write_cases(chain);
        let args = |name: &str| &cases.iter().find(|(tool, _)| *tool == name).unwrap().1;
        assert_eq!(
            args("stellar_trustline")["asset"],
            format!("USDC:{issuer}"),
            "{chain}"
        );
        let xdr = args("stellar_trustline_commit")["envelope_xdr"]
            .as_str()
            .unwrap();
        let commit = stellar_agent_core::envelope_decode::decode_authoritative_args(
            xdr,
            "stellar_trustline_commit",
        )
        .unwrap();
        assert_eq!(commit["asset_issuer"], issuer, "{chain}");
    }
}

/// [`startup_write_cases`] on testnet with a valid request of every other tool
/// and routed write action, for a server that serves `profile`.
/// `anchor` is the transfer server of the SEP-24 request.
pub(crate) fn protected_write_cases(
    profile: &str,
    anchor: &str,
) -> Vec<(&'static str, serde_json::Value)> {
    use crate::tools::{dex_trade, mpp, sep43_effects, vault};
    use serde_json::json;
    const CHAIN: &str = "stellar:testnet";
    let mut cases = startup_write_cases(CHAIN);
    for (tool, args) in &mut cases {
        if [
            "stellar_claim",
            "stellar_create_account",
            "stellar_trustline",
        ]
        .iter()
        .any(|entry| tool.starts_with(entry))
        {
            // A protected profile requires it.
            args["business_id"] = json!("protected");
        }
    }
    let [claim, rule_commit, transaction] = [
        "stellar_claim",
        "stellar_rule_create_commit",
        "stellar_sep43_sign_and_submit_transaction",
    ]
    .map(|name| {
        let (_, args) = cases.iter().find(|(tool, _)| *tool == name).unwrap();
        args.clone()
    });
    let message = json!({"chain_id": CHAIN, "message": "hello"});
    let proposal = json!({
        "chain_id": CHAIN,
        "smart_account": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        "context": "default", "name": "operator-rule",
        "signers": [{"kind": "delegated", "address": "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY"}],
        "policies": [], "auth_rule_ids": [0]
    });
    for (action, args) in [
        ("stellar_claim", claim),
        ("stellar_rule_create", proposal.clone()),
        ("stellar_rule_create_commit", rule_commit),
    ] {
        cases.push((
            "stellar_toolset_invoke",
            json!({"toolset": "fixture", "action": action, "chain_id": CHAIN, "args": args}),
        ));
    }
    cases.extend([
        ("stellar_rule_create", proposal),
        ("stellar_sep43_sign_message", message.clone()),
        ("stellar_sep53_sign_message", message),
        ("stellar_sep43_sign_transaction", transaction),
        (
            "stellar_sep43_sign_auth_entry",
            json!({
                "chain_id": CHAIN,
                "auth_entry_xdr": sep43_effects::tests::auth_preimage(
                    sep43_effects::tests::create_contract(),
                ),
            }),
        ),
        (
            "stellar_dex_trade",
            dex_trade::secondary_rule_tests::trade_json(CHAIN, None),
        ),
        (
            "stellar_defindex_vault_deposit",
            vault::secondary_rule_tests::deposit_json(CHAIN, None),
        ),
        (
            "stellar_defindex_vault_withdraw",
            vault::secondary_rule_tests::withdraw_json(CHAIN, None),
        ),
        (
            "stellar_mpp_charge_prepare",
            json!({"profile": profile, "challenge": mpp::tests::challenge(SOURCE_G)}),
        ),
        (
            "stellar_mpp_charge_commit",
            json!({
                "authorization_id": mpp::tests::UNKNOWN_ID, "nonce": "dGVzdA",
                "expires_at_unix_ms": u64::MAX,
            }),
        ),
        (
            "stellar_mpp_record_receipt",
            json!({
                "authorization_id": mpp::tests::UNKNOWN_ID,
                "receipt": mpp::tests::parseable_receipt(),
            }),
        ),
        (
            "stellar_mpp_reconcile_transaction",
            json!({
                "authorization_id": mpp::tests::UNKNOWN_ID, "transaction_hash": "b".repeat(64),
            }),
        ),
        (
            "stellar_friendbot",
            json!({"chain_id": CHAIN, "account_id": SOURCE_G}),
        ),
        (
            "stellar_sep24_interactive_url",
            json!({
                "chain_id": CHAIN, "transfer_server_sep0024": anchor,
                "operation": "deposit", "asset_code": "USDC", "jwt": "fixture",
            }),
        ),
        (
            "stellar_transaction_status",
            json!({"chain_id": CHAIN, "tx_hash": "b".repeat(64)}),
        ),
    ]);
    cases
}

/// The code of a supported write without write evidence on mainnet: the
/// missing evidence in a build with mainnet writes, the build otherwise.
const UNADMITTED_CODE: &str = if stellar_agent_core::build_info::MAINNET_WRITE {
    "network.protected_write_refused"
} else {
    "network.mainnet_write_forbidden"
};

/// Asserts the refusal with `expected` and that `rpc` received no request.
async fn assert_refused_without_requests(
    rpc: &wiremock::MockServer,
    result: Result<CallToolResult, rmcp::ErrorData>,
    expected: &str,
) {
    let result =
        result.unwrap_or_else(|e| panic!("the mainnet refusal is a business envelope, got {e:?}"));
    assert_eq!(
        crate::tools::common::assert_business_envelope(&result).0,
        expected
    );
    let received = rpc.received_requests().await.unwrap();
    assert!(
        received.is_empty(),
        "a refused mainnet call must send no request; got {}",
        received.len()
    );
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn sep24_missing_write_evidence_refuses_before_the_policy_and_the_url() {
    use crate::tools::vault::shared_step_tests::RequireApprovalEngine;
    use stellar_agent_core::policy::PolicyEngine;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let mainnet = mainnet_server("https://rpc.example.invalid", false);
    let testnet = WalletServer::new(
        Profile::builder_testnet_named("entry", "s", "a", "n", "a")
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .rpc_url("https://rpc.example.invalid")
            .with_noop_engine()
            .build(),
    )
    .unwrap();
    let engines: [Arc<dyn PolicyEngine>; 2] = [
        Arc::new(AllowAllPolicyEngine),
        Arc::new(RequireApprovalEngine),
    ];
    for (mut server, chain_id) in [(mainnet, "stellar:mainnet"), (testnet, "stellar:testnet")] {
        for engine in &engines {
            server.policy_engine = engine.clone();
            let response = crate::server::tests::call_over_transport(
                server.clone(),
                "stellar_sep24_interactive_url",
                serde_json::json!({
                    "chain_id": chain_id,
                    "transfer_server_sep0024": "http://example.invalid",
                    "operation": "deposit",
                    "asset_code": "USDC",
                    "jwt": "fixture"
                }),
            )
            .await;
            let result = serde_json::from_value(response["result"].clone()).unwrap();
            assert_eq!(
                crate::tools::common::assert_business_envelope(&result).0,
                "network.protected_write_refused"
            );
        }
    }
}

#[cfg(not(feature = "mainnet-write"))]
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn pay_prepare_refuses_mainnet_at_entry() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let rpc = wiremock::MockServer::start().await;
    let server = mainnet_server(&rpc.uri(), true);
    let args = serde_json::from_value(serde_json::json!({
        "chain_id": "stellar:mainnet",
        "source": SOURCE_G,
        "destination": DEST_G,
        "amount": "10 XLM",
        "asset": "native"
    }))
    .unwrap();
    let result = server.call_stellar_pay(args).await;
    assert_refused_without_requests(&rpc, result, UNADMITTED_CODE).await;
}

#[cfg(not(feature = "mainnet-write"))]
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn claim_prepare_refuses_mainnet_at_entry() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let rpc = wiremock::MockServer::start().await;
    let server = mainnet_server(&rpc.uri(), true);
    let args = serde_json::from_value(serde_json::json!({
        "chain_id": "stellar:mainnet",
        "source_account": SOURCE_G,
        "balance_id": format!("00000000{}", "07".repeat(32))
    }))
    .unwrap();
    let result = server.call_stellar_claim(args).await;
    assert_refused_without_requests(&rpc, result, UNADMITTED_CODE).await;
}

#[cfg(not(feature = "mainnet-write"))]
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn create_account_prepare_refuses_mainnet_at_entry() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let rpc = wiremock::MockServer::start().await;
    let server = mainnet_server(&rpc.uri(), true);
    let args = serde_json::from_value(serde_json::json!({
        "chain_id": "stellar:mainnet",
        "source": SOURCE_G,
        "destination": DEST_G,
        "starting_balance": "1 XLM"
    }))
    .unwrap();
    let result = server.call_stellar_create_account(args).await;
    assert_refused_without_requests(&rpc, result, UNADMITTED_CODE).await;
}

#[cfg(not(feature = "mainnet-write"))]
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn trustline_prepare_refuses_mainnet_at_entry() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let rpc = wiremock::MockServer::start().await;
    let server = mainnet_server(&rpc.uri(), true);
    let args = serde_json::from_value(serde_json::json!({
        "chain_id": "stellar:mainnet",
        "from": SOURCE_G,
        "asset": format!("USDC:{DEST_G}")
    }))
    .unwrap();
    let result = server.call_stellar_trustline(args).await;
    assert_refused_without_requests(&rpc, result, UNADMITTED_CODE).await;
}

/// A V1 profile still receives the canonical feature-off build refusal.
#[cfg(not(feature = "mainnet-write"))]
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn pay_v1_profile_refuses_mainnet_at_entry() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let rpc = wiremock::MockServer::start().await;
    let mut server = mainnet_server(&rpc.uri(), true);
    // Keep the allow-all evaluator to isolate admission from policy evaluation.
    // Build refusal precedes V1 authority checks and any RPC.
    Arc::make_mut(&mut server.profile).policy.engine =
        stellar_agent_core::profile::schema::PolicyEngineKind::V1;
    let args = serde_json::from_value(serde_json::json!({
        "chain_id": "stellar:mainnet",
        "source": SOURCE_G,
        "destination": DEST_G,
        "amount": "10 XLM",
        "asset": "native"
    }))
    .unwrap();
    let result = server.call_stellar_pay(args).await.unwrap();
    assert_refused_without_requests(&rpc, Ok(result.clone()), UNADMITTED_CODE).await;
    let (_, message, _) = crate::tools::common::assert_business_envelope(&result);
    assert_eq!(message, "this mainnet write is structurally refused");
}

async fn pay_commit_case(allow_all: bool) {
    let rpc = wiremock::MockServer::start().await;
    let server = mainnet_server(&rpc.uri(), allow_all);
    let args = serde_json::from_value(serde_json::json!({
        "chain_id": "stellar:mainnet",
        "source": SOURCE_G,
        "destination": DEST_G,
        "amount": "10 XLM",
        "asset": "native",
        "nonce": "dGVzdA",
        "expires_at_unix_ms": u64::MAX,
        "envelope_xdr": payment_envelope()
    }))
    .unwrap();
    let result = server.call_stellar_pay_commit(args).await;
    assert_refused_without_requests(&rpc, result, UNADMITTED_CODE).await;
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn pay_commit_refuses_mainnet_at_entry_on_noop_engine() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    pay_commit_case(false).await;
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn pay_commit_refuses_mainnet_at_entry_under_allow_all_engine() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    pay_commit_case(true).await;
}

async fn create_account_commit_case(allow_all: bool) {
    let rpc = wiremock::MockServer::start().await;
    let server = mainnet_server(&rpc.uri(), allow_all);
    let envelope_xdr = envelope(OperationBody::CreateAccount(CreateAccountOp {
        destination: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(g_bytes(DEST_G)))),
        starting_balance: 10_000_000,
    }));
    let args = serde_json::from_value(serde_json::json!({
        "chain_id": "stellar:mainnet",
        "source": SOURCE_G,
        "destination": DEST_G,
        "starting_balance": "1 XLM",
        "nonce": "dGVzdA",
        "expires_at_unix_ms": u64::MAX,
        "envelope_xdr": envelope_xdr
    }))
    .unwrap();
    let result = server.call_stellar_create_account_commit(args).await;
    assert_refused_without_requests(&rpc, result, UNADMITTED_CODE).await;
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn create_account_commit_refuses_mainnet_at_entry_on_noop_engine() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    create_account_commit_case(false).await;
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn create_account_commit_refuses_mainnet_at_entry_under_allow_all_engine() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    create_account_commit_case(true).await;
}

async fn trustline_commit_case(allow_all: bool) {
    let rpc = wiremock::MockServer::start().await;
    let server = mainnet_server(&rpc.uri(), allow_all);
    let envelope_xdr = envelope(OperationBody::ChangeTrust(ChangeTrustOp {
        line: ChangeTrustAsset::CreditAlphanum4(AlphaNum4 {
            asset_code: AssetCode4(*b"USDC"),
            issuer: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(g_bytes(DEST_G)))),
        }),
        limit: i64::MAX,
    }));
    let args = serde_json::from_value(serde_json::json!({
        "chain_id": "stellar:mainnet",
        "from": SOURCE_G,
        "nonce": "dGVzdA",
        "expires_at_unix_ms": u64::MAX,
        "envelope_xdr": envelope_xdr
    }))
    .unwrap();
    let result = server.call_stellar_trustline_commit(args).await;
    assert_refused_without_requests(&rpc, result, UNADMITTED_CODE).await;
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn trustline_commit_refuses_mainnet_at_entry_on_noop_engine() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    trustline_commit_case(false).await;
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn trustline_commit_refuses_mainnet_at_entry_under_allow_all_engine() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    trustline_commit_case(true).await;
}

async fn claim_commit_case(allow_all: bool) {
    let rpc = wiremock::MockServer::start().await;
    let server = mainnet_server(&rpc.uri(), allow_all);
    let envelope_xdr = envelope(OperationBody::ClaimClaimableBalance(
        ClaimClaimableBalanceOp {
            balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([7u8; 32])),
        },
    ));
    let args = serde_json::from_value(serde_json::json!({
        "chain_id": "stellar:mainnet",
        "balance_id": format!("00000000{}", "07".repeat(32)),
        "nonce": "dGVzdA",
        "expires_at_unix_ms": u64::MAX,
        "envelope_xdr": envelope_xdr
    }))
    .unwrap();
    let result = server.call_stellar_claim_commit(args).await;
    assert_refused_without_requests(&rpc, result, UNADMITTED_CODE).await;
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn claim_commit_refuses_mainnet_at_entry_on_noop_engine() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    claim_commit_case(false).await;
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn claim_commit_refuses_mainnet_at_entry_under_allow_all_engine() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    claim_commit_case(true).await;
}

async fn rule_create_commit_case(allow_all: bool) {
    let rpc = wiremock::MockServer::start().await;
    let server = mainnet_server(&rpc.uri(), allow_all);
    let args = serde_json::from_value(serde_json::json!({
        "chain_id": "stellar:mainnet",
        "approval_nonce": "any-nonce"
    }))
    .unwrap();
    let result = server.call_stellar_rule_create_commit(args).await;
    assert_refused_without_requests(&rpc, result, "network.mainnet_write_forbidden").await;
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn rule_create_commit_refuses_mainnet_at_entry_on_noop_engine() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    rule_create_commit_case(false).await;
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn rule_create_commit_refuses_mainnet_at_entry_under_allow_all_engine() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    rule_create_commit_case(true).await;
}

async fn sep43_sign_and_submit_case(allow_all: bool) {
    let rpc = wiremock::MockServer::start().await;
    let server = mainnet_server(&rpc.uri(), allow_all);
    let args = serde_json::from_value(serde_json::json!({
        "chain_id": "stellar:mainnet",
        "transaction_xdr": payment_envelope()
    }))
    .unwrap();
    let result = server
        .call_stellar_sep43_sign_and_submit_transaction(args)
        .await;
    assert_refused_without_requests(&rpc, result, "network.mainnet_write_forbidden").await;
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn sep43_sign_and_submit_refuses_mainnet_at_entry_on_noop_engine() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    sep43_sign_and_submit_case(false).await;
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn sep43_sign_and_submit_refuses_mainnet_at_entry_under_allow_all_engine() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    sep43_sign_and_submit_case(true).await;
}
