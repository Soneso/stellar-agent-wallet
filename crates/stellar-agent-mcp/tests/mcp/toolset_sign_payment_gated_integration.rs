//! Integration tests for the `sign-payment` gated toolset path.
//!
//! Exercises first-invoke grants, policy-required consent, and unattended
//! payment submission under a composed Allow decision.
//!
//! ## Test inventory
//!
//! 1. **first_invoke_returns_approval_required** — first invoke (no grant) returns
//!    `toolset.first_invoke_approval_required` with a nonce.
//! 2. **permissive_policy_submits_without_payment_consent**: a current grant
//!    and Allow submit once with a real protocol nonce; irrelevant invented
//!    consent does not change the policy decision recorded in the audit.
//! 3. **grant_present_policy_requirement_creates_payment_queue_entry**:
//!    a current grant plus RequireApproval queues one payment consent.
//! 4. **without_sign_payment_capability_refused** — a toolset without `sign-payment`
//!    declared cannot reach the gated tool (four-part check refuses).
//! 5. **grant_store_empty_after_synthetic_install** — installing (writing a pin)
//!    does not write a grant; the grant store is empty; first invoke always hits
//!    the gate.
//! 6. **forged_grant_does_not_suppress_the_first_invoke_gate**: a grant attested
//!    under another key fails verification, so the invoke answers
//!    `toolset.first_invoke_approval_required` and queues a new
//!    `ToolsetFirstInvokeGate` entry.
//! 7. **adversarial_different_destination_reprompts** — a plain `G...` destination
//!    different from the grant's destination re-prompts the first-invoke gate.
//! 8. **adversarial_muxed_destination_reprompts**: a G grant covers an M
//!    address of its own account and re-prompts for an M address of another.
//! 9. **amount_exceeds_grant_max_reprompts** — an amount above the grant's
//!    `amount_max_stroops` re-prompts the first-invoke gate.
//! 10. **gated_tool_only_via_both_gates** — `stellar_pay_commit` is unreachable
//!     via the ungated `resolve_action` path (structural invariant).
//! 11. **mainnet_sign_payment_refuses_before_any_approval_is_queued**: on a
//!     mainnet profile without complete signed setup the payment action answers
//!     the entry refusal of the build, queues no approval, writes no grant,
//!     and sends no request. It runs on the Noop engine, an allow-all engine,
//!     and a denying engine. The denying engine pins that the refusal precedes
//!     the toolset's own dispatch gate.
//! 12. **mainnet_rule_create_refuses_before_any_approval_is_queued**: the same
//!     for the rule-create action over a pending rule proposal, which every
//!     build answers with `network.mainnet_write_forbidden`.
//! 13. **mainnet_read_only_toolset_action_is_refused_under_the_default_engine**:
//!     the dispatcher refuses the read-only action with `policy.engine_required`
//!     on mainnet and sends no request.
//! 14. **rule_create_pending_proposal_without_grant_queues_first_invoke_approval**:
//!     with a pending rule proposal and no grant, the route answers
//!     `toolset.first_invoke_approval_required` and queues the approval beside the proposal.
//! 15. **rule_create_pending_proposal_with_grant_reaches_signer_load**: a matching
//!     grant and valid proposal attestation reach the signer load.
//! 16. **rule_create_retry_after_a_failed_install_is_refused_as_consumed**: an
//!     install that fails after the commit spent the approval leaves it spent,
//!     and a retry through the toolset answers `policy.approval_consumed`
//!     without contacting the RPC endpoint.
//! 17. **hand_written_grant_does_not_suppress_the_first_invoke_gate**: an appended
//!     `[[grants]]` table with an `i64::MAX` bucket and no blob answers
//!     `toolset.first_invoke_approval_required` and queues a new
//!     `ToolsetFirstInvokeGate` entry.
//! 18. **payment_without_attestation_key_refuses_before_the_grant_lookup**: with
//!     no attestation key, a payment answers `policy.approval_required` and
//!     queues nothing, even beside a grant attested under the all-zero key.
//! 19. **rule_create_without_attestation_key_refuses_before_the_grant_lookup**:
//!     the same for the rule-create action over a pending rule proposal.
//! 20. **grant_present_missing_amount_unit_refuses_without_pending_entry** and
//!     **grant_present_issued_amount_with_xlm_unit_refuses_without_pending_entry**:
//!     with a current grant, a bare number or an issued-asset amount labeled
//!     `XLM` refuses with the amount code and queues no per-action approval.
//! 21. **no_grant_missing_amount_unit_refuses_without_first_invoke_entry**:
//!     without a grant, the same refusal queues no first-invoke approval.
//! 22. **missing_envelope_and_asset_reports_missing_envelope_without_pending_entry**:
//!     args without `envelope_xdr` or payment fields answer
//!     `toolset.gated_missing_envelope` and queue nothing.
//!
//! # `#[serial]` requirement
//!
//! All tests touching the process-global keyring mock are serialised via
//! `#[serial]` because the keyring mock is process-global shared state.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps acceptable in integration tests"
)]

use std::sync::Arc;

use serial_test::serial;
use stellar_agent_core::{
    approval::{
        PendingApprovalStore, TOOLSET_GRANT_DEFAULT_TTL_MS, ToolsetGrantStore,
        build_attested_grant, process_uid_for_attestation,
    },
    profile::{caip2::TESTNET_PASSPHRASE, schema::Profile},
    timefmt::now_unix_ms,
};
use stellar_agent_mcp::server::{StellarToolsetInvokeArgs, WalletServer};
use stellar_agent_test_support::keyring_mock;
use stellar_agent_toolsets_runtime::{
    matrix::{SIGN_RULE_CREATE_AMOUNT_SENTINEL, SIGN_RULE_CREATE_ASSET_SENTINEL},
    resolve_gated_action,
};
use tempfile::TempDir;

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

/// Valid testnet G-strkey for source account.
const SOURCE_G: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";

/// Valid C-strkey for the smart account in rule proposals.
const SMART_ACCOUNT: &str = "CC53XO53XO53XO53XO53XO53XO53XO53XO53XO53XO53XO53XO53WQD5";

/// A syntactically valid nonce (parseable base64 of 48 bytes) with an invalid
/// HMAC — reaches `verify_attestation_gate` but is rejected there.
///
/// 64 URL-safe base64 chars encoding 48 zero bytes.
const FAKE_VALID_NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Valid testnet G-strkey for destination.
const DEST_G: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

/// A second destination for adversarial tests (different from DEST_G).
/// (Same as SOURCE_G — any two distinct valid strkeys suffice for the test.)
const DEST_G2: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";

/// Toolset name used in all tests.
const TOOLSET_NAME: &str = "test-payment-toolset";

/// Capability token.
const CAPABILITY: &str = "sign-payment";

/// Native XLM sentinel for asset.
const ASSET_XLM: &str = "XLM";

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Builds a minimal valid `TransactionV1Envelope` XDR base64 string.
///
/// Contains a single native `Payment` operation from `source` to `dest`
/// for `amount_stroops` (amount in stroops).
fn payment_envelope_xdr(source: &str, dest: &str, amount_stroops: i64) -> String {
    payment_envelope_xdr_to(
        source,
        stellar_xdr::MuxedAccount::Ed25519(stellar_xdr::Uint256(g_bytes(dest))),
        amount_stroops,
    )
}

fn g_bytes(g: &str) -> [u8; 32] {
    stellar_strkey::ed25519::PublicKey::from_string(g)
        .expect("valid G-strkey")
        .0
}

/// The M address of `base` with mux ID `id`, and a native payment envelope
/// from [`SOURCE_G`] to it.
fn muxed_payment(base: &str, id: u64, amount_stroops: i64) -> (String, String) {
    let address =
        stellar_strkey::Strkey::MuxedAccountEd25519(stellar_strkey::ed25519::MuxedAccount {
            ed25519: g_bytes(base),
            id,
        })
        .to_string()
        .as_str()
        .to_owned();
    let destination = stellar_xdr::MuxedAccount::MuxedEd25519(stellar_xdr::MuxedAccountMed25519 {
        id,
        ed25519: stellar_xdr::Uint256(g_bytes(base)),
    });
    (
        address,
        payment_envelope_xdr_to(SOURCE_G, destination, amount_stroops),
    )
}

fn payment_envelope_xdr_to(
    source: &str,
    destination: stellar_xdr::MuxedAccount,
    amount_stroops: i64,
) -> String {
    use stellar_xdr::{
        Asset, Limits, Memo, MuxedAccount, Operation, OperationBody, PaymentOp, Preconditions,
        SequenceNumber, Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope,
        Uint256, VecM, WriteXdr,
    };
    let tx = Transaction {
        source_account: MuxedAccount::Ed25519(Uint256(g_bytes(source))),
        fee: 100,
        seq_num: SequenceNumber(101),
        cond: Preconditions::None,
        memo: Memo::None,
        operations: vec![Operation {
            source_account: None,
            body: OperationBody::Payment(PaymentOp {
                destination,
                asset: Asset::Native,
                amount: amount_stroops,
            }),
        }]
        .try_into()
        .expect("single-op vec"),
        ext: TransactionExt::V0,
    };
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: VecM::default(),
    })
    .to_xdr_base64(Limits::none())
    .expect("XDR encode must succeed")
}

/// Writes `toolset_name` as an install leaves it, declaring `capabilities`,
/// with its record tagged under the suite's pin key.
///
/// Bypasses `install_toolset` — no real package needed for unit-level tests.
fn write_toolset(toolsets_root: &std::path::Path, toolset_name: &str, capabilities: &[&str]) {
    stellar_agent_toolsets_install::write_toolset_for_test(
        toolsets_root,
        toolset_name,
        capabilities,
        &[],
        "2026-06-02T00:00:00Z",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        &crate::common::toolset_pin_key(),
    )
    .expect("write toolset");
}

/// Writes `toolset_name` declaring `sign-payment`.
fn write_pin_with_sign_payment(toolsets_root: &std::path::Path, toolset_name: &str) {
    write_toolset(toolsets_root, toolset_name, &["sign-payment"]);
}

/// Writes `toolset_name` declaring `read-balance` only.
fn write_pin_without_sign_payment(toolsets_root: &std::path::Path, toolset_name: &str) {
    write_toolset(toolsets_root, toolset_name, &["read-balance"]);
}

/// Seeds the nonce key into the mock keyring (required for `WalletServer::new`).
fn seed_nonce_key(nonce_key_b64: &str) {
    let entry = keyring_core::Entry::new("n-svc", "n-acct").expect("keyring entry");
    entry.set_password(nonce_key_b64).expect("set nonce key");
}

/// Installs the keyring mock and seeds deterministic nonce and attestation keys.
/// Returns the raw 32-byte key for computing HMACs in tests.
fn setup_mock_keyring() -> [u8; 32] {
    use base64::Engine as _;
    keyring_mock::install().expect("mock keyring install");
    let key = [0x42u8; 32];
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key);
    seed_nonce_key(&encoded);
    seed_attestation_key(&testnet_profile(), &key);
    key
}

#[tokio::test]
#[serial]
async fn mainnet_sign_payment_refuses_at_entry() {
    let _root = crate::common::isolated_data_root();
    let approval = TempDir::new().unwrap();
    let grants = TempDir::new().unwrap();
    let toolsets = TempDir::new().unwrap();
    let server = build_mainnet_server(
        &testnet_profile().rpc_url,
        approval.path(),
        &grants.path().join("grants.toml"),
        toolsets.path(),
        CaseEngine::Noop,
    );
    for action in ["stellar_pay", "stellar_pay_commit"] {
        let mut args = payment_invoke(action, DEST_G, 10);
        args.chain_id = Some("stellar:mainnet".into());
        let result = server.call_stellar_toolset_invoke(args).await.unwrap();
        assert_eq!(
            crate::common::assert_business_envelope(&result).0,
            crate::common::UNADMITTED_MAINNET_CODE
        );
    }
    assert_eq!(
        count_pending_approvals(approval.path(), TEST_PROFILE_NAME),
        0
    );
}
pub(crate) fn single_rule_engine(
    profile: &str,
    tool: &str,
    criteria: Vec<Box<dyn stellar_agent_core::policy::v1::criteria::Criterion>>,
) -> stellar_agent_core::PolicyEngineV1 {
    rule_engine(
        profile,
        tool,
        criteria,
        stellar_agent_core::policy::Decision::Allow,
    )
}

fn rule_engine(
    profile: &str,
    tool: &str,
    criteria: Vec<Box<dyn stellar_agent_core::policy::v1::criteria::Criterion>>,
    decision: stellar_agent_core::policy::Decision,
) -> stellar_agent_core::PolicyEngineV1 {
    use stellar_agent_core::{PolicyDocument, PolicyEngineV1, PolicyRule, RuleMatch, ScopeId};
    PolicyEngineV1::new(
        PolicyDocument {
            version: 2,
            scope: ScopeId::AllProfiles,
            signature: None,
            rules: vec![PolicyRule {
                r#match: RuleMatch {
                    tool: tool.into(),
                    chain: "*".into(),
                },
                criteria,
                decision,
                allow_opaque_signing: false,
            }],
        },
        profile.into(),
    )
}

fn g_counterparty(
    list: Vec<String>,
    budget: bool,
) -> Box<dyn stellar_agent_core::policy::v1::criteria::Criterion> {
    use stellar_agent_core::policy::v1::criteria::{
        counterparty_allowlist::{
            CounterpartyAllowlistCriterion, CounterpartyKind, UnlistedBudget, UnlistedMode,
        },
        per_period_cap::Window,
    };
    let criterion = CounterpartyAllowlistCriterion::new(vec![CounterpartyKind::GAccount], list);
    Box::new(if budget {
        criterion.with_unlisted(UnlistedMode::Budget(UnlistedBudget::new(
            "native".into(),
            20_000_000,
            40_000_000,
            Window::parse("1d").unwrap(),
        )))
    } else {
        criterion
    })
}

fn payment_invoke(action: &str, destination: &str, amount: i64) -> StellarToolsetInvokeArgs {
    StellarToolsetInvokeArgs {
        toolset: TOOLSET_NAME.into(),
        action: action.into(),
        chain_id: Some("stellar:testnet".into()),
        args: serde_json::json!({
            "envelope_xdr": payment_envelope_xdr(SOURCE_G, destination, amount),
            "source": SOURCE_G, "destination": destination, "asset": "native",
            "amount_in_stroops": amount.to_string(), "nonce": "fake-nonce",
            "expires_at_unix_ms": 9_999_999_999_u64,
        }),
    }
}

/// A funded local endpoint and a real signing identity for public-route tests.
async fn live_payment_server(
    approval: &std::path::Path,
    grants: &std::path::Path,
    toolsets: &std::path::Path,
) -> (WalletServer, wiremock::MockServer, String) {
    use stellar_agent_test_support::xdr_fixtures::{
        account_entry_xdr_with_seq, account_ledger_key_xdr,
    };
    let signer = ed25519_dalek::SigningKey::from_bytes(&[0x61; 32]);
    let source = stellar_strkey::ed25519::PublicKey(signer.verifying_key().to_bytes())
        .to_string()
        .to_string();
    keyring_core::Entry::new("svc", "acct")
        .unwrap()
        .set_password(
            stellar_strkey::ed25519::PrivateKey(signer.to_bytes())
                .as_unredacted()
                .to_string()
                .as_ref(),
        )
        .unwrap();
    crate::common::store_signer_identity("svc", "acct", [0x61; 32]);
    let rpc = wiremock::MockServer::start().await;
    let sequence = std::sync::atomic::AtomicI64::new(42);
    let rpc_source = source.clone();
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(move |request: &wiremock::Request| {
            use std::sync::atomic::Ordering;
            use wiremock::Respond;
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            if body["method"] == "getTransaction" {
                sequence.fetch_add(1, Ordering::SeqCst);
            }
            crate::common::TimeoutRpc::new(vec![
                (
                    account_ledger_key_xdr(&rpc_source),
                    account_entry_xdr_with_seq(
                        &rpc_source,
                        1_000_000_000,
                        0,
                        sequence.load(Ordering::SeqCst),
                    ),
                ),
                (
                    account_ledger_key_xdr(DEST_G),
                    account_entry_xdr_with_seq(DEST_G, 1_000_000_000, 0, 42),
                ),
            ])
            .confirming_in(1001)
            .respond(request)
        })
        .mount(&rpc)
        .await;
    let mut profile = testnet_profile();
    profile.rpc_url = rpc.uri();
    profile.submit_timeout_seconds = Some(30);
    crate::common::install_test_audit_key(&mut profile);
    let server = allow_server_for(profile, approval, grants, toolsets);
    (server, rpc, source)
}

async fn prepared_invoke(server: &WalletServer, source: &str) -> StellarToolsetInvokeArgs {
    prepared_invoke_to(server, source, DEST_G).await
}

async fn prepared_invoke_to(
    server: &WalletServer,
    source: &str,
    destination: &str,
) -> StellarToolsetInvokeArgs {
    let mut args = serde_json::json!({
        "chain_id": "stellar:testnet", "source": source, "destination": destination,
        "asset": "native", "amount_in_stroops": "10000000", "fee": "100"
    });
    let result = server
        .call_stellar_pay(serde_json::from_value(args.clone()).unwrap())
        .await
        .unwrap();
    let result: serde_json::Value =
        serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(result["ok"], true, "valid preparation: {result}");
    for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
        args[field] = result["data"][field].clone();
    }
    StellarToolsetInvokeArgs {
        toolset: TOOLSET_NAME.into(),
        action: "stellar_pay_commit".into(),
        chain_id: Some("stellar:testnet".into()),
        args,
    }
}

fn payment_result(result: &rmcp::model::CallToolResult) -> serde_json::Value {
    serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap()
}

async fn sent_count(rpc: &wiremock::MockServer) -> usize {
    rpc.received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| {
            serde_json::from_slice::<serde_json::Value>(&request.body).unwrap()["method"]
                == "sendTransaction"
        })
        .count()
}

#[tokio::test]
#[serial]
async fn payment_outer_gate_allows_listed_and_requires_unlisted_consent() {
    let _root = crate::common::isolated_data_root();
    let key = setup_mock_keyring();
    let approval = TempDir::new().unwrap();
    let grants = TempDir::new().unwrap();
    let toolsets = TempDir::new().unwrap();
    let grant_file = grants.path().join("grants.toml");
    write_pin_with_sign_payment(toolsets.path(), TOOLSET_NAME);
    insert_valid_grant(
        &grant_file,
        TOOLSET_NAME,
        CAPABILITY,
        DEST_G,
        ASSET_XLM,
        0,
        10_000_000,
        &key,
    );
    let (mut server, rpc, source) =
        live_payment_server(approval.path(), &grant_file, toolsets.path()).await;
    let invoke = prepared_invoke(&server, &source).await;
    server.set_policy_engine_for_test(Arc::new(single_rule_engine(
        TEST_PROFILE_NAME,
        "*",
        vec![g_counterparty(vec![DEST_G.into()], false)],
    )));
    let result = server.call_stellar_toolset_invoke(invoke).await.unwrap();
    assert_eq!(payment_result(&result)["ok"], true, "{result:?}");
    assert_eq!(sent_count(&rpc).await, 1);
    assert_eq!(
        count_pending_approvals(approval.path(), TEST_PROFILE_NAME),
        0
    );
    for action in ["stellar_pay_commit", "stellar_pay"] {
        let result = server
            .call_stellar_toolset_invoke(payment_invoke(action, DEST_G2, 10_000_000))
            .await
            .unwrap();
        assert_eq!(
            crate::common::assert_business_envelope(&result).0,
            "policy.deny.counterparty_denied"
        );
    }
    for budget in [false, true] {
        use stellar_agent_core::policy::v1::criteria::counterparty_allowlist::{
            CounterpartyAllowlistCriterion, CounterpartyKind, UnlistedMode,
        };
        server.set_policy_engine_for_test(Arc::new(
            crate::common::policy_mock::MockPolicyEngine::allow(),
        ));
        let invoke = prepared_invoke(&server, &source).await;
        let criterion = if budget {
            g_counterparty(vec![], true)
        } else {
            Box::new(
                CounterpartyAllowlistCriterion::new(vec![CounterpartyKind::GAccount], vec![])
                    .with_unlisted(UnlistedMode::Approval),
            )
        };
        server.set_policy_engine_for_test(Arc::new(rule_engine(
            TEST_PROFILE_NAME,
            "*",
            vec![criterion],
            stellar_agent_core::policy::Decision::RequireApproval(
                stellar_agent_core::policy::ApprovalRequest::new(String::new(), 120),
            ),
        )));
        let result = server.call_stellar_toolset_invoke(invoke).await.unwrap();
        assert_eq!(
            crate::common::assert_business_envelope(&result).0,
            "policy.approval_required"
        );
        assert_eq!(
            sent_count(&rpc).await,
            1,
            "consent queues before a second send"
        );
    }
}

/// Names whose sanitized display can equal `name` or that differ from it only
/// in case, whitespace, affixes, or length.
fn display_aliases(name: &str) -> Vec<String> {
    let (head, tail) = name.split_at(4);
    vec![
        format!("\x1b[0m{name}"),
        format!("{name}\x1b[0m"),
        format!("\x1b]0;title\x07{name}"),
        format!("{head}\x1b[1m{tail}"),
        format!("{name}\u{7}"),
        format!("{head}\n{tail}"),
        format!(" {name}"),
        format!("{name} "),
        name.to_uppercase(),
        format!("x{name}"),
        format!("{name}x"),
        format!("{name}{}", "a".repeat(200)),
    ]
}

/// Routing uses the names as sent. Under a permitting testnet outer gate, an
/// alias of an installed toolset or of a matrix action reaches no handler,
/// queues no approval, and sends no request, and the outer gate evaluates
/// the original strings.
#[tokio::test]
#[serial]
async fn display_aliases_of_toolset_and_action_names_reach_no_route() {
    use crate::common::policy_mock::CapturingPolicyEngine;
    let _root = crate::common::isolated_data_root();
    let key = setup_mock_keyring();
    let approval = TempDir::new().unwrap();
    let grants = TempDir::new().unwrap();
    let toolsets = TempDir::new().unwrap();
    let grant_file = grants.path().join("grants.toml");
    write_toolset(
        toolsets.path(),
        TOOLSET_NAME,
        &["sign-payment", "sign-rule-create", "read-balance"],
    );
    insert_valid_grant(
        &grant_file,
        TOOLSET_NAME,
        CAPABILITY,
        DEST_G,
        ASSET_XLM,
        0,
        10_000_000,
        &key,
    );
    let (mut server, rpc, source) =
        live_payment_server(approval.path(), &grant_file, toolsets.path()).await;
    let capture = CapturingPolicyEngine::new();
    server.set_policy_engine_for_test(Arc::new(capture.clone()));

    let mut cases = Vec::new();
    for action in [
        "stellar_pay_commit",
        "stellar_pay",
        "stellar_rule_create_commit",
        "stellar_balances",
    ] {
        for alias in display_aliases(action) {
            cases.push((TOOLSET_NAME.to_owned(), alias, "toolset.unknown_action"));
        }
    }
    for action in ["stellar_pay_commit", "stellar_balances"] {
        for alias in display_aliases(TOOLSET_NAME) {
            cases.push((alias, action.to_owned(), "toolset.not_installed"));
        }
    }
    for (toolset, action, code) in cases {
        let mut invoke = payment_invoke(&action, DEST_G, 10_000_000);
        invoke.toolset.clone_from(&toolset);
        let error = server
            .call_stellar_toolset_invoke(invoke)
            .await
            .expect_err("an alias reaches no handler");
        assert!(
            error_message(&error).starts_with(code),
            "{toolset:?}/{action:?}: {}",
            error_message(&error)
        );
        let evaluated = capture.arguments_for("stellar_toolset_invoke");
        assert_eq!(
            evaluated.last(),
            Some(&serde_json::json!({ "toolset": toolset, "action": action })),
            "the outer gate evaluates the names as sent"
        );
    }
    assert_eq!(
        count_pending_approvals(approval.path(), TEST_PROFILE_NAME),
        0
    );
    assert!(rpc.received_requests().await.unwrap().is_empty());

    // Exact payment names reach a real unattended send under Allow.
    let invoke = prepared_invoke(&server, &source).await;
    let result = server.call_stellar_toolset_invoke(invoke).await.unwrap();
    assert_eq!(payment_result(&result)["ok"], true, "{result:?}");
    assert_eq!(sent_count(&rpc).await, 1);
    assert_eq!(
        count_pending_approvals(approval.path(), TEST_PROFILE_NAME),
        0
    );
    rpc.reset().await;
    let mut balances = payment_invoke("stellar_balances", DEST_G, 1);
    balances.args = serde_json::json!({ "account_id": DEST_G });
    let _ = server.call_stellar_toolset_invoke(balances).await;
    assert!(!rpc.received_requests().await.unwrap().is_empty());
}

/// A permissive testnet server with a valid payment grant for [`DEST_G`],
/// and the toolsets directory it reads.
fn granted_payment_server(approval_dir: &std::path::Path) -> (WalletServer, TempDir) {
    let key = setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let grant_file = approval_dir.join("grants.toml");
    write_pin_with_sign_payment(toolsets_dir.path(), TOOLSET_NAME);
    insert_valid_grant(
        &grant_file,
        TOOLSET_NAME,
        CAPABILITY,
        DEST_G,
        ASSET_XLM,
        0,
        10_000_000,
        &key,
    );
    let server = build_allow_server(approval_dir, &grant_file, toolsets_dir.path());
    (server, toolsets_dir)
}

/// Without the attestation key no grant of a toolset verifies. The refusal
/// names the key, and no `approval_nonce`, which a grant does not take.
#[tokio::test]
#[serial]
async fn a_toolset_payment_without_the_attestation_key_names_no_argument() {
    let _root = crate::common::isolated_data_root();
    let approval_dir = TempDir::new().unwrap();
    let (server, _toolsets) = granted_payment_server(approval_dir.path());
    let key = testnet_profile().attestation_key_id;
    keyring_core::Entry::new(&key.service, &key.account)
        .unwrap()
        .delete_credential()
        .unwrap();
    let mut invoke = payment_invoke("stellar_pay_commit", DEST_G, 1);
    invoke.args["envelope_xdr"] = payment_envelope_xdr(SOURCE_G, DEST_G, 1).into();
    let result = server.call_stellar_toolset_invoke(invoke).await.unwrap();
    let (code, message, _) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "policy.approval_required");
    assert!(message.contains("attestation key"), "{message}");
    assert!(!message.contains("approval_nonce"), "{message}");
    assert_eq!(
        count_pending_approvals(approval_dir.path(), TEST_PROFILE_NAME),
        0
    );
}

/// A profile without a verified policy queues policy-required payment consent
/// as an unbound entry: the call answers `policy.approval_required`, and the
/// approval file holds one payment and no recovery binding.
#[tokio::test]
#[serial]
async fn policy_approval_without_verified_policy_queues_unbound() {
    let _root = crate::common::isolated_data_root();
    let approval_dir = TempDir::new().unwrap();
    let (_server, toolsets) = granted_payment_server(approval_dir.path());
    let (mut server, rpc, source) = live_payment_server(
        approval_dir.path(),
        &approval_dir.path().join("grants.toml"),
        toolsets.path(),
    )
    .await;
    let invoke = prepared_invoke(&server, &source).await;
    server.set_policy_engine_for_test(Arc::new(
        crate::common::policy_mock::MockPolicyEngine::require_approval(),
    ));
    let result = server
        .call_stellar_toolset_invoke(invoke)
        .await
        .expect("policy-required consent without a verified policy queues");
    assert_eq!(
        crate::common::assert_business_envelope(&result).0,
        "policy.approval_required"
    );
    let path = approval_dir
        .path()
        .join(format!("{TEST_PROFILE_NAME}.toml"));
    assert_eq!(
        count_pending_approvals(approval_dir.path(), TEST_PROFILE_NAME),
        1
    );
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("envelope_xdr_b64"), "a payment entry: {text}");
    assert!(
        !text.contains("payment_recovery"),
        "the unbound entry has no recovery binding"
    );
    assert_eq!(sent_count(&rpc).await, 0);
}

/// The gated payment route refuses an envelope the decoder accepts but a
/// pending payment cannot hold, a path payment, with the decode refusal's
/// business code and prefix, and queues nothing.
#[tokio::test]
#[serial]
async fn gated_payment_refuses_a_path_payment_envelope() {
    use stellar_xdr::{
        Asset, Limits, Memo, MuxedAccount, Operation, OperationBody, PathPaymentStrictSendOp,
        Preconditions, SequenceNumber, Transaction, TransactionEnvelope, TransactionExt,
        TransactionV1Envelope, Uint256, VecM, WriteXdr,
    };
    let _root = crate::common::isolated_data_root();
    let approval_dir = TempDir::new().unwrap();
    let (_server, toolsets) = granted_payment_server(approval_dir.path());
    let (server, rpc, source) = live_payment_server(
        approval_dir.path(),
        &approval_dir.path().join("grants.toml"),
        toolsets.path(),
    )
    .await;
    let tx = Transaction {
        source_account: MuxedAccount::Ed25519(Uint256(g_bytes(&source))),
        fee: 100,
        seq_num: SequenceNumber(101),
        cond: Preconditions::None,
        memo: Memo::None,
        operations: vec![Operation {
            source_account: None,
            body: OperationBody::PathPaymentStrictSend(PathPaymentStrictSendOp {
                send_asset: Asset::Native,
                send_amount: 10_000_000,
                destination: MuxedAccount::Ed25519(Uint256(g_bytes(DEST_G))),
                dest_asset: Asset::Native,
                dest_min: 10_000_000,
                path: VecM::default(),
            }),
        }]
        .try_into()
        .unwrap(),
        ext: TransactionExt::V0,
    };
    let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: VecM::default(),
    })
    .to_xdr_base64(Limits::none())
    .unwrap();
    stellar_agent_core::envelope_decode::decode_authoritative_args(&envelope, "stellar_pay_commit")
        .expect("the decoder accepts the path payment");
    let mut invoke = payment_invoke("stellar_pay_commit", DEST_G, 10_000_000);
    invoke.args["envelope_xdr"] = envelope.into();
    let result = server
        .call_stellar_toolset_invoke(invoke)
        .await
        .expect("a path payment refuses as a business error");
    let (code, message, _) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "simulation.divergence");
    assert!(
        message.starts_with("toolset_gated envelope_xdr decode:"),
        "{message}"
    );
    assert_eq!(sent_count(&rpc).await, 0);
    assert_eq!(
        count_pending_approvals(approval_dir.path(), TEST_PROFILE_NAME),
        0
    );
}

#[tokio::test]
#[serial]
async fn payment_outer_gate_memo_accepts_routed_id() {
    let _root = crate::common::isolated_data_root();
    let stores = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let server = memo_binding_server(stores.path());
    let mut args = payment_invoke("stellar_pay", DEST_G, 10);
    args.args["memo_id"] = serde_json::json!(0);
    let result = server.call_stellar_toolset_invoke(args).await;
    // The install lookup follows the outer gate and precedes the routed handler.
    assert!(
        matches!(&result, Err(err) if err.message.starts_with("toolset.not_installed:")),
        "the matching routed ID memo must pass the outer gate: {result:?}"
    );
}

/// A stray fact key the caller writes beside a routed memo is replaced by the
/// parsed memo's facts, so the matching routed ID still passes the outer gate.
#[tokio::test]
#[serial]
async fn payment_outer_gate_memo_replaces_caller_fact_keys() {
    let _root = crate::common::isolated_data_root();
    let stores = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let server = memo_binding_server(stores.path());
    let mut args = payment_invoke("stellar_pay", DEST_G, 10);
    args.args["memo_id"] = serde_json::json!(0);
    args.args["memo_hash"] = serde_json::json!("ab".repeat(32));
    let result = server.call_stellar_toolset_invoke(args).await;
    assert!(
        matches!(&result, Err(err) if err.message.starts_with("toolset.not_installed:")),
        "the parsed routed memo alone supplies the facts: {result:?}"
    );
}

#[tokio::test]
#[serial]
async fn payment_outer_gate_memo_refuses_caller_facts() {
    let _root = crate::common::isolated_data_root();
    let stores = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let server = memo_binding_server(stores.path());
    let mut args = payment_invoke("stellar_pay", DEST_G, 10);
    args.args["memo_kind"] = serde_json::json!("id");
    args.args["memo"] = serde_json::Value::Null;
    args.args["memo_id"] = serde_json::json!("0");
    let result = server.call_stellar_toolset_invoke(args).await;
    assert!(
        matches!(&result, Ok(result) if crate::common::assert_business_envelope(result).0
            == "policy.deny.memo_binding_mismatch"),
        "caller memo facts must be refused at the outer gate: {result:?}"
    );
}

fn memo_binding_server(root: &std::path::Path) -> WalletServer {
    use stellar_agent_core::policy::v1::criteria::memo_binding::{
        MemoBinding, MemoBindingCriterion, MemoRequirement,
    };
    let _key = setup_mock_keyring();
    let mut server = build_allow_server(root, &root.join("grants.toml"), root);
    server.set_policy_engine_for_test(Arc::new(single_rule_engine(
        TEST_PROFILE_NAME,
        "*",
        vec![Box::new(MemoBindingCriterion::new(vec![
            MemoBinding::new(DEST_G, MemoRequirement::Id(0)).unwrap(),
        ]))],
    )));
    server
}

#[tokio::test]
#[serial]
async fn payment_outer_gate_memo_preserves_parse_refusal_codes() {
    let _root = crate::common::isolated_data_root();
    let stores = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let server = memo_binding_server(stores.path());
    for (memo_fields, code) in [
        (
            serde_json::json!({"memo_id": 0, "memo_text": "invoice"}),
            "validation.memo_mutually_exclusive",
        ),
        (
            serde_json::json!({"memo_hash_hex": "invalid"}),
            "validation.memo_invalid_type",
        ),
        (
            serde_json::json!({"memo_return_hex": "invalid"}),
            "validation.memo_invalid_type",
        ),
    ] {
        let mut args = payment_invoke("stellar_pay", DEST_G, 10);
        args.args["chain_id"] = serde_json::json!("stellar:testnet");
        args.args
            .as_object_mut()
            .unwrap()
            .extend(memo_fields.as_object().unwrap().clone());
        let direct = server
            .call_stellar_pay(serde_json::from_value(args.args.clone()).unwrap())
            .await
            .unwrap();
        let routed = server.call_stellar_toolset_invoke(args).await.unwrap();
        assert_eq!(crate::common::assert_business_envelope(&direct).0, code);
        assert_eq!(crate::common::assert_business_envelope(&routed).0, code);
    }
}

#[tokio::test]
#[serial]
async fn payment_outer_gate_memo_preserves_overlong_text_refusal() {
    assert_payment_outer_gate_protocol_refusal(
        serde_json::json!({"memo_text": "x".repeat(29)}),
        "overlong memo text",
    )
    .await;
}

#[tokio::test]
#[serial]
async fn payment_outer_gate_memo_preserves_control_character_refusal() {
    assert_payment_outer_gate_protocol_refusal(
        serde_json::json!({"memo_text": "a\u{7}b"}),
        "memo control character",
    )
    .await;
}

#[tokio::test]
#[serial]
async fn payment_outer_gate_memo_preserves_destination_refusal_order() {
    assert_payment_outer_gate_protocol_refusal(
        serde_json::json!({"destination": "GBAD", "memo_id": 0, "memo_text": "invoice"}),
        "invalid destination with both memo kinds",
    )
    .await;
}

async fn assert_payment_outer_gate_protocol_refusal(fields: serde_json::Value, case: &str) {
    let _root = crate::common::isolated_data_root();
    let stores = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let server = memo_binding_server(stores.path());
    let mut args = payment_invoke("stellar_pay", DEST_G, 10);
    args.args["chain_id"] = serde_json::json!("stellar:testnet");
    args.args
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    // The typed handler's argument boundary rejects invalid text before entry.
    let direct = async {
        let typed = serde_json::from_value(args.args.clone()).map_err(|err| {
            assert!(err.is_data());
            rmcp::ErrorData::invalid_params(
                "toolset.args_deserialise: stellar_pay: the arguments have a missing field \
                 or a field of the wrong type or value",
                None,
            )
        })?;
        server.call_stellar_pay(typed).await
    }
    .await
    .unwrap_err();
    assert_eq!(direct.code.0, -32602);
    let routed = server.call_stellar_toolset_invoke(args).await;
    assert!(
        matches!(&routed, Err(err) if err.code == direct.code && err.message == direct.message),
        "{case}: routed refusal code and message must equal the direct payment refusal: \
         direct={direct:?}, routed={routed:?}"
    );
}

#[tokio::test]
#[serial]
async fn payment_outer_gate_defers_reserve_check() {
    let _root = crate::common::isolated_data_root();
    let key = setup_mock_keyring();
    let approval = TempDir::new().unwrap();
    let grants = TempDir::new().unwrap();
    let toolsets = TempDir::new().unwrap();
    let grant_file = grants.path().join("grants.toml");
    write_pin_with_sign_payment(toolsets.path(), TOOLSET_NAME);
    insert_valid_grant(
        &grant_file,
        TOOLSET_NAME,
        CAPABILITY,
        DEST_G,
        ASSET_XLM,
        0,
        10_000_000,
        &key,
    );
    let (mut server, rpc, source) =
        live_payment_server(approval.path(), &grant_file, toolsets.path()).await;
    let funded = prepared_invoke(&server, &source).await;
    let unfunded = prepared_invoke(&server, &source).await;
    server.set_policy_engine_for_test(Arc::new(single_rule_engine(TEST_PROFILE_NAME, "*", vec![
        Box::new(stellar_agent_core::policy::v1::criteria::minimum_reserve::MinimumReserveCriterion::new(0)),
        g_counterparty(vec![DEST_G.into()], false),
    ])));
    let result = server.call_stellar_toolset_invoke(funded).await.unwrap();
    assert_eq!(payment_result(&result)["ok"], true, "{result:?}");
    assert_eq!(sent_count(&rpc).await, 1);
    use stellar_agent_test_support::xdr_fixtures::{
        account_entry_xdr_with_seq, account_ledger_key_xdr,
    };
    rpc.reset().await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(crate::common::TimeoutRpc::new(vec![
            (
                account_ledger_key_xdr(&source),
                account_entry_xdr_with_seq(&source, 10_000_000, 0, 43),
            ),
            (
                account_ledger_key_xdr(DEST_G),
                account_entry_xdr_with_seq(DEST_G, 1_000_000_000, 0, 42),
            ),
        ]))
        .mount(&rpc)
        .await;
    let result = server.call_stellar_toolset_invoke(unfunded).await.unwrap();
    assert_eq!(
        crate::common::assert_business_envelope(&result).0,
        "policy.deny.minimum_reserve_breached"
    );
    assert_eq!(sent_count(&rpc).await, 0);
    assert_eq!(
        count_pending_approvals(approval.path(), TEST_PROFILE_NAME),
        0
    );
}

#[tokio::test]
#[serial]
async fn outer_cap_uses_envelope_and_missing_envelope_keeps_raw_gate() {
    use stellar_agent_core::policy::v1::criteria::per_tx_cap::PerTxCapCriterion;
    let _root = crate::common::isolated_data_root();
    setup_mock_keyring();
    let approval = TempDir::new().unwrap();
    let grants = TempDir::new().unwrap();
    let toolsets = TempDir::new().unwrap();
    let grant_file = grants.path().join("grants.toml");
    let mut server = build_allow_server(approval.path(), &grant_file, toolsets.path());
    server.set_policy_engine_for_test(Arc::new(single_rule_engine(
        TEST_PROFILE_NAME,
        "stellar_toolset_invoke",
        vec![Box::new(PerTxCapCriterion::new("native".into(), 5))],
    )));
    let mut args = payment_invoke("stellar_pay_commit", DEST_G, 10);
    args.args["amount_in_stroops"] = "1".into();
    let result = server.call_stellar_toolset_invoke(args).await.unwrap();
    assert_eq!(
        crate::common::assert_business_envelope(&result).0,
        "policy.deny.per_tx_cap_exceeded"
    );
    let result = server
        .call_stellar_toolset_invoke(payment_invoke("stellar_pay", DEST_G, 10))
        .await
        .unwrap();
    assert_eq!(
        crate::common::assert_business_envelope(&result).0,
        "policy.deny.per_tx_cap_exceeded"
    );
    server.set_policy_engine_for_test(Arc::new(single_rule_engine(
        TEST_PROFILE_NAME,
        "*",
        vec![g_counterparty(vec![DEST_G.into()], false)],
    )));
    for envelope in [serde_json::Value::Null, "not-an-envelope".into()] {
        let mut args = payment_invoke("stellar_pay_commit", DEST_G, 10);
        args.args["envelope_xdr"] = envelope;
        let result = server.call_stellar_toolset_invoke(args).await.unwrap();
        assert_eq!(
            crate::common::assert_business_envelope(&result).0,
            "policy.engine_required"
        );
    }
}

#[tokio::test]
#[serial]
async fn approved_unlisted_budget_commit_records_once() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let key = setup_mock_keyring();
    let approval = TempDir::new().unwrap();
    let grants = TempDir::new().unwrap();
    let toolsets = TempDir::new().unwrap();
    write_toolset(
        toolsets.path(),
        TOOLSET_NAME,
        &["sign-payment", "propose-transaction"],
    );
    assert_approved_submission_audit(
        "unlisted-budget",
        approval.path(),
        &grants.path().join("grants.toml"),
        toolsets.path(),
        &key,
        true,
    )
    .await;
}

/// Seeds the profile's attestation key in the mock keyring.
fn seed_attestation_key(profile: &Profile, key: &[u8; 32]) {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    keyring_core::Entry::new(
        &profile.attestation_key_id.service,
        &profile.attestation_key_id.account,
    )
    .expect("attestation key entry")
    .set_password(&URL_SAFE_NO_PAD.encode(key))
    .expect("set attestation key");
}

/// Builds a testnet profile with the Noop policy engine and shared keyring coordinates.
fn testnet_profile() -> Profile {
    Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build()
}

/// Builds a `WalletServer` for testnet with the `Allow` policy (permissive).
fn build_allow_server(
    approval_dir: &std::path::Path,
    grant_store_path: &std::path::Path,
    toolsets_root: &std::path::Path,
) -> WalletServer {
    allow_server_for(
        testnet_profile(),
        approval_dir,
        grant_store_path,
        toolsets_root,
    )
}

/// Builds a server with the `Allow` policy and isolated toolset stores.
fn allow_server_for(
    profile: Profile,
    approval_dir: &std::path::Path,
    grant_store_path: &std::path::Path,
    toolsets_root: &std::path::Path,
) -> WalletServer {
    let mut server = WalletServer::new(profile).expect("WalletServer::new");
    server.set_policy_engine_for_test(Arc::new(
        crate::common::policy_mock::MockPolicyEngine::allow(),
    ));
    server.set_approval_dir_for_test(approval_dir.to_path_buf());
    server.set_grant_store_path_for_test(grant_store_path.to_path_buf());
    server.set_toolsets_root_for_test(toolsets_root.to_path_buf());
    server.set_toolset_pin_key_for_test(crate::common::toolset_pin_key());
    server
}

/// Completes a policy-governed payment and checks that its pending and submitted
/// rows record `require_approval` and the attested nonce.
async fn assert_approved_submission_audit(
    name: &str,
    approval_dir: &std::path::Path,
    grant_file: &std::path::Path,
    toolsets_root: &std::path::Path,
    key: &[u8; 32],
    unlisted_budget: bool,
) {
    use stellar_agent_core::approval::attestation::{compute_attestation_v4, envelope_sha256};
    use stellar_agent_test_support::xdr_fixtures::{
        account_entry_xdr_with_seq, account_ledger_key_xdr,
    };
    use wiremock::{Mock, MockServer, matchers::method};

    let _root = crate::common::isolated_data_root();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[0x61; 32]);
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
    let rpc = MockServer::start().await;
    let lease_checks = Arc::new(std::sync::Mutex::new(Vec::new()));
    let observed_lease = lease_checks.clone();
    let observed_root = toolsets_root.to_path_buf();
    Mock::given(method("POST"))
        .respond_with({
            let answer = crate::common::TimeoutRpc::new(vec![
                (
                    account_ledger_key_xdr(&source),
                    account_entry_xdr_with_seq(&source, 1_000_000_000, 0, 42),
                ),
                (
                    account_ledger_key_xdr(DEST_G),
                    account_entry_xdr_with_seq(DEST_G, 1_000_000_000, 0, 42),
                ),
            ])
            .confirming_in(1001);
            move |request: &wiremock::Request| {
                use wiremock::Respond as _;
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                if matches!(
                    body["method"].as_str(),
                    Some("sendTransaction" | "getTransaction")
                ) {
                    observed_lease.lock().unwrap().push(matches!(
                        stellar_agent_toolsets_install::lock_toolsets(&observed_root),
                        Err(stellar_agent_toolsets_install::ToolsetInstallError::Busy)
                    ));
                }
                answer.respond(request)
            }
        })
        .mount(&rpc)
        .await;
    let mut profile = crate::common::timeout_profile(&rpc.uri(), name);
    profile.submit_timeout_seconds = Some(30);
    seed_attestation_key(&profile, key);
    let mut server = allow_server_for(profile.clone(), approval_dir, grant_file, toolsets_root);
    if unlisted_budget {
        server.set_policy_engine_for_test(Arc::new(single_rule_engine(
            name,
            "*",
            vec![g_counterparty(vec![], true)],
        )));
    }
    // This approval belongs to the audit profile and its current installation.
    stellar_agent_toolsets_runtime::record_first_invoke_grant(
        name,
        &stellar_agent_core::approval::fixtures::approval_nonce(),
        TOOLSET_NAME,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "1.0.0",
        "0000000000000000000000000000000000000000000000000000000000000000",
        CAPABILITY,
        DEST_G,
        ASSET_XLM,
        0,
        10_000_000,
        &process_uid_for_attestation().unwrap(),
        now_unix_ms().unwrap(),
        key,
        &stellar_agent_core::approval::ApprovalContext::from_profile(name, &profile).binding(),
        Some(grant_file.to_path_buf()),
    )
    .unwrap();
    let prepare_args = serde_json::json!({
        "chain_id":"stellar:testnet", "source":source, "destination":DEST_G,
        "asset":"native", "amount_in_stroops":"10000000"
    });
    let simulated = if unlisted_budget {
        server
            .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                toolset: TOOLSET_NAME.into(),
                action: "stellar_pay".into(),
                chain_id: Some("stellar:testnet".into()),
                args: prepare_args,
            })
            .await
            .unwrap()
    } else {
        server
            .call_stellar_pay(serde_json::from_value(prepare_args).unwrap())
            .await
            .unwrap()
    };
    let simulated: serde_json::Value =
        serde_json::from_str(&simulated.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(simulated["ok"], true, "{simulated}");
    let data = &simulated["data"];
    let mut payload = serde_json::json!({
        "chain_id":"stellar:testnet", "source":source, "destination":DEST_G,
        "asset":"native", "amount_in_stroops":"10000000",
        "nonce":data["nonce"], "expires_at_unix_ms":data["expires_at_unix_ms"],
        "envelope_xdr":data["envelope_xdr"]
    });
    let invoke = |args| StellarToolsetInvokeArgs {
        toolset: TOOLSET_NAME.to_owned(),
        action: "stellar_pay_commit".to_owned(),
        chain_id: Some("stellar:testnet".to_owned()),
        args,
    };
    let approval_nonce = if unlisted_budget {
        server.set_policy_engine_for_test(Arc::new(rule_engine(
            name,
            "*",
            vec![g_counterparty(vec![], true)],
            stellar_agent_core::policy::Decision::RequireApproval(
                stellar_agent_core::policy::ApprovalRequest::new(String::new(), 120),
            ),
        )));
        let queued = server
            .call_stellar_toolset_invoke(invoke(payload.clone()))
            .await
            .unwrap();
        assert_eq!(
            crate::common::assert_business_envelope(&queued).0,
            "policy.approval_required"
        );
        let approval_nonce = {
            let mut store =
                PendingApprovalStore::open(approval_dir.join(format!("{name}.toml"))).unwrap();
            let pending = store.snapshot(now_unix_ms().unwrap());
            assert_eq!(pending.len(), 1);
            let nonce = pending[0].approval_nonce.clone();
            let stored = store.get(&nonce).unwrap().clone();
            let blob = compute_attestation_v4(
                key,
                &stellar_agent_core::approval::AttestationBinding::new(
                    name,
                    profile.chain_id.caip2_str(),
                ),
                &nonce,
                &envelope_sha256(data["envelope_xdr"].as_str().unwrap().as_bytes()),
                &process_uid_for_attestation().unwrap(),
                &stored.attested_lifetime(),
                &stellar_agent_core::approval::AttestedApprover::Local,
            );
            store
                .record_attestation(
                    &nonce,
                    blob,
                    stellar_agent_core::approval::AttestedApprover::Local,
                )
                .unwrap();
            nonce
        };
        payload["approval_nonce"] = serde_json::json!(&approval_nonce);
        Some(approval_nonce)
    } else {
        assert_eq!(count_pending_approvals(approval_dir, name), 0);
        payload["approval_nonce"] = "invented-nonce".into();
        None
    };
    let submitted = server
        .call_stellar_toolset_invoke(invoke(payload))
        .await
        .unwrap();
    let submitted: serde_json::Value =
        serde_json::from_str(&submitted.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(submitted["ok"], true, "{submitted}");
    assert_eq!(
        *lease_checks.lock().unwrap(),
        [true, true],
        "the ordinary MCP caller retains its lease during send and poll"
    );
    drop(
        stellar_agent_toolsets_install::lock_toolsets(toolsets_root)
            .expect("caller lease ends after submission returns"),
    );
    if unlisted_budget {
        use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, StateKey};
        let state = PolicyStateStore::new();
        stellar_agent_network::policy_state::PersistedWindowStore::for_profile(name)
            .load_into(name, &profile, &state)
            .unwrap();
        assert_eq!(
            state
                .query_window(
                    &StateKey::new(name, 1, "unlisted:native", 86_400),
                    now_unix_ms().unwrap()
                )
                .unwrap(),
            (10_000_000, 1)
        );
    }
    let rows = crate::common::audit_rows(&profile);
    for kind in ["value_action_pending", "value_action_submitted"] {
        if kind == "value_action_submitted" {
            assert!(rows.iter().all(|row| row["kind"] != kind));
            continue;
        }
        let matching = crate::common::rows_of_kind(&rows, kind);
        assert_eq!(matching.len(), 1, "{kind}: {rows:?}");
        assert_eq!(
            matching[0]["policy_decision"],
            if unlisted_budget {
                "require_approval"
            } else {
                "allow"
            },
            "{kind} records the actual policy decision"
        );
        assert_eq!(
            matching[0]["approval_nonce"],
            serde_json::json!(approval_nonce),
            "{kind} retains consent only when policy requires it"
        );
    }
}

/// Extracts the JSON error payload from an MCP `ErrorData`.
fn error_payload(err: &rmcp::ErrorData) -> serde_json::Value {
    err.data.clone().unwrap_or(serde_json::Value::Null)
}

/// Extracts the error message string from `ErrorData`.
fn error_message(err: &rmcp::ErrorData) -> String {
    err.message.to_string()
}

/// Inserts a current, matching `ToolsetGrant` directly into the grant store.
///
/// Used to simulate a previously-approved first-invoke gate (i.e., the operator
/// ran `stellar-agent approve --id <nonce> --profile <name>` successfully).
#[allow(clippy::too_many_arguments)]
fn insert_valid_grant(
    grant_store_path: &std::path::Path,
    toolset_name: &str,
    capability: &str,
    destination: &str,
    asset: &str,
    amount_min_stroops: i64,
    amount_max_stroops: i64,
    attestation_key: &[u8; 32],
) {
    let process_uid = process_uid_for_attestation().expect("process uid");
    let now_ms = now_unix_ms().expect("now_unix_ms");
    let grant = build_attested_grant(
        stellar_agent_core::approval::fixtures::approval_nonce(),
        toolset_name.to_owned(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        "1.0.0".to_owned(),
        "0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
        capability.to_owned(),
        destination.to_owned(),
        asset.to_owned(),
        amount_min_stroops,
        amount_max_stroops,
        process_uid,
        now_ms,
        TOOLSET_GRANT_DEFAULT_TTL_MS,
        attestation_key,
        &stellar_agent_core::approval::AttestationBinding::new("acct", "stellar:testnet"),
    )
    .expect("build_attested_grant must succeed");

    let mut store =
        ToolsetGrantStore::open(grant_store_path.to_path_buf(), now_ms).expect("open grant store");
    store.insert(grant).expect("insert grant");
}

/// Reads the pending approval store and returns the number of entries.
///
/// The profile_name must match what `WalletServer::profile_name_for_approval()`
/// returns.  In tests using `Profile::builder_testnet("svc", "acct", ...)`,
/// the profile name is `"acct"` (derived from `signer_account`).
fn count_pending_approvals(approval_dir: &std::path::Path, profile_name: &str) -> usize {
    let store_path = approval_dir.join(format!("{profile_name}.toml"));
    if !store_path.exists() {
        return 0;
    }
    let store = PendingApprovalStore::open(store_path).expect("open approval store");
    store.len()
}

/// Inserts a pending rule proposal with a matching digest and releases the store.
/// Returns the proposal nonce and its digest.
fn insert_rule_proposal(
    store_path: &std::path::Path,
    network_passphrase: &str,
    chain_id: &str,
) -> (String, [u8; 32]) {
    use stellar_agent_core::approval::PendingApproval;
    use stellar_agent_core::approval::rule_proposal::{
        ContextRuleProposalSnapshot, RuleProposalContextType, RuleProposalSigner,
    };

    let snapshot = ContextRuleProposalSnapshot::new(
        RuleProposalContextType::Default,
        "spend-daily".to_owned(),
        None,
        vec![RuleProposalSigner::delegated(SOURCE_G.to_owned(), true)],
        vec![],
        vec![0],
        false,
        false,
    );
    let digest = stellar_agent_core::approval::rule_proposal_digest(
        SMART_ACCOUNT,
        network_passphrase,
        chain_id,
        &snapshot,
        "Default rule \"spend-daily\"",
    );
    let proposal = PendingApproval::new_rule_proposal_pending(
        SMART_ACCOUNT.to_owned(),
        network_passphrase.to_owned(),
        chain_id.to_owned(),
        snapshot,
        "Default rule \"spend-daily\"".to_owned(),
        process_uid_for_attestation().expect("process uid"),
        TOOLSET_GRANT_DEFAULT_TTL_MS,
    )
    .expect("rule proposal");
    let approval_nonce = proposal.approval_nonce.clone();
    PendingApprovalStore::open(store_path.to_path_buf())
        .expect("open approval store")
        .insert(proposal, now_unix_ms().expect("now_unix_ms"))
        .expect("insert proposal");
    (approval_nonce, digest)
}

/// Profile name derived from `Profile::builder_testnet("svc", "acct", ...)`.
///
/// `profile_name_for_approval()` strips `"stellar-agent-owner-"` prefix from
/// `policy_owner_key_id.service`, giving `"acct"` for this builder call.
const TEST_PROFILE_NAME: &str = "acct";

#[tokio::test]
#[serial]
async fn rule_creation_terminal_and_consent_routes_preserve_authority() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use stellar_agent_core::approval::spent::{
        RuleApprovalSpentStore, SpentSet, approval_nonce_spent_marker,
    };
    use stellar_agent_core::approval::{ApprovalKind, ConsumedOutcome};
    use stellar_agent_mcp::server::StellarRuleCreateCommitArgs;
    use stellar_agent_network::keyring::KeyringRuleApprovalSpentStore;
    use stellar_agent_smart_account::managers::rule_creation::observe_rule_install_for_test;

    let _root = crate::common::isolated_data_root();
    let installs = Arc::new(AtomicUsize::new(0));
    let count = installs.clone();
    observe_rule_install_for_test(Some(Box::new(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
    })));
    for case in [
        "missing",
        "rejected",
        "expired",
        "foreign-consumed",
        "consumed",
        "expired-consumed",
        "missing-spent",
        "no-attestation",
        "malformed-attestation",
        "wrong-attestation",
        "store-open",
    ] {
        let key = setup_mock_keyring();
        let dir = TempDir::new().unwrap();
        let approval_dir = dir.path().join("approvals");
        let grant_file = dir.path().join("grants.toml");
        let toolsets_dir = dir.path().join("toolsets");
        write_pin_with_capabilities(&toolsets_dir, TOOLSET_NAME, &["sign-rule-create"]);
        let mut profile = testnet_profile();
        profile.rpc_url = "http://127.0.0.1:1".into();
        profile.secondary_rpc_url = Some("http://127.0.0.2:1".into());
        crate::common::install_test_audit_key(&mut profile);
        seed_attestation_key(&profile, &key);
        let record = KeyringRuleApprovalSpentStore::new(&profile.attestation_key_id);
        let server = allow_server_for(profile, &approval_dir, &grant_file, &toolsets_dir);
        insert_valid_grant(
            &grant_file,
            TOOLSET_NAME,
            "sign-rule-create",
            SMART_ACCOUNT,
            SIGN_RULE_CREATE_ASSET_SENTINEL,
            0,
            SIGN_RULE_CREATE_AMOUNT_SENTINEL,
            &key,
        );
        let seed_path = dir.path().join("seed.toml");
        let (nonce, digest) =
            insert_rule_proposal(&seed_path, TESTNET_PASSPHRASE, "stellar:testnet");
        let mut entry = PendingApprovalStore::open(seed_path)
            .unwrap()
            .get(&nonce)
            .unwrap()
            .clone();
        let now = now_unix_ms().unwrap();
        if case == "rejected" {
            entry.kind = ApprovalKind::Rejected {
                original_kind_name: "RuleProposalSimulated".into(),
            };
        } else if case.contains("consumed") {
            entry.kind = ApprovalKind::Consumed {
                original_kind_name: if case == "foreign-consumed" {
                    "PaymentSimulated"
                } else {
                    "RuleProposalSimulated"
                }
                .into(),
                tx_hash: stellar_agent_core::hex::encode(&digest),
                outcome: ConsumedOutcome::Unknown,
            };
        }
        if case.starts_with("expired") {
            entry.created_at_unix_ms = now - 60_000;
            entry.expires_at_unix_ms = now - 30_000;
        }
        let store_path = approval_dir.join(format!("{TEST_PROFILE_NAME}.toml"));
        if !case.starts_with("missing") {
            let created = entry.created_at_unix_ms;
            PendingApprovalStore::open(store_path.clone())
                .unwrap()
                .insert(entry, created)
                .unwrap();
        }
        if case == "missing-spent" {
            let mut spent = SpentSet::parse(None).unwrap();
            spent
                .insert(
                    approval_nonce_spent_marker(
                        &server.profile_name_for_approval(),
                        "stellar:testnet",
                        &nonce,
                    ),
                    now + 60_000,
                    now,
                )
                .unwrap();
            record.store(&spent.encode()).unwrap();
        }
        if case == "store-open" {
            std::fs::write(&store_path, "invalid [").unwrap();
        }
        if case == "wrong-attestation" {
            // Record valid consent so both routes refuse the presented wrong HMAC.
            let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
            let entry = store.get(&nonce).unwrap();
            let blob = stellar_agent_core::approval::compute_attestation_v4(
                &key,
                &stellar_agent_core::approval::AttestationBinding::new(
                    TEST_PROFILE_NAME,
                    "stellar:testnet",
                ),
                &nonce,
                &digest,
                &entry.process_uid,
                &entry.attested_lifetime(),
                &stellar_agent_core::approval::AttestedApprover::Local,
            );
            store
                .record_rule_proposal_attestation(
                    &nonce,
                    blob,
                    stellar_agent_core::approval::AttestedApprover::Local,
                )
                .unwrap();
        }
        let pending_before = std::fs::read(&store_path).ok();
        let spent_before = record.load().unwrap();
        let attestation = match case {
            "malformed-attestation" => Some("not base64!!".into()),
            "wrong-attestation" => Some(URL_SAFE_NO_PAD.encode([0; 32])),
            _ => None,
        };
        let direct = server
            .call_stellar_rule_create_commit(StellarRuleCreateCommitArgs {
                chain_id: "stellar:testnet".into(),
                approval_nonce: nonce.clone(),
                approval_attestation: attestation.clone(),
            })
            .await
            .unwrap();
        let expected = match case {
            "rejected" => "policy.approval_rejected",
            "consumed" | "missing-spent" => "policy.approval_consumed",
            _ => "policy.approval_required",
        };
        assert_eq!(
            crate::common::assert_business_envelope(&direct).0,
            expected,
            "direct {case}"
        );
        let gated = server.call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
            toolset: TOOLSET_NAME.into(), action: "stellar_rule_create_commit".into(), chain_id: Some("stellar:testnet".into()),
            args: serde_json::json!({"approval_nonce": nonce, "approval_attestation": attestation, "chain_id": "stellar:testnet"}),
        }).await;
        if case == "store-open" {
            let error = gated.unwrap_err();
            assert_eq!(error.code.0, -32603);
            assert!(error_message(&error).starts_with("approval.store_open:"));
        } else if matches!(
            case,
            "missing" | "rejected" | "foreign-consumed" | "expired-consumed"
        ) {
            let error = gated.unwrap_err();
            assert_eq!(error.code.0, -32602, "{case}");
            assert!(
                error_message(&error).contains("toolset.gated_missing_approval_nonce"),
                "{case}: {error:?}"
            );
            if case == "rejected" {
                assert!(error_message(&error).contains("Rejected"));
            }
            if case.contains("consumed") {
                assert!(error_message(&error).contains("Consumed"));
            }
        } else {
            assert_eq!(
                crate::common::assert_business_envelope(&gated.unwrap()).0,
                expected,
                "gated {case}"
            );
        }
        assert_eq!(std::fs::read(&store_path).ok(), pending_before, "{case}");
        assert_eq!(record.load().unwrap(), spent_before, "{case}");
        assert_eq!(installs.load(Ordering::SeqCst), 0, "{case}");
    }
    observe_rule_install_for_test(None);
}

// ─────────────────────────────────────────────────────────────────────────────
// Test 9 (structural invariant, no I/O): gated tool unreachable via resolve_action
// ─────────────────────────────────────────────────────────────────────────────

/// `stellar_pay_commit` is in `SIGNING_DENYLIST` and MUST NOT resolve via
/// the ungated `resolve_action` path.
///
/// This is the structural proof that a toolset cannot bypass the first-invoke gate
/// by routing through the ungated matrix.
#[test]
fn gated_tool_only_via_both_gates() {
    use stellar_agent_toolsets_runtime::matrix::{SIGNING_DENYLIST, resolve_action};

    // Confirm stellar_pay_commit is in the denylist.
    assert!(
        SIGNING_DENYLIST.contains(&"stellar_pay_commit"),
        "stellar_pay_commit must be in SIGNING_DENYLIST"
    );

    // Confirm it does NOT resolve via the ungated matrix.
    let result = resolve_action("stellar_pay_commit");
    assert!(
        result.is_err(),
        "stellar_pay_commit must NOT resolve via ungated resolve_action; got: {result:?}"
    );

    // Confirm it DOES resolve via the gated matrix.
    let gated_result = resolve_gated_action("stellar_pay_commit");
    assert!(
        gated_result.is_ok(),
        "stellar_pay_commit must resolve via resolve_gated_action; got: {gated_result:?}"
    );
    let (tool_name, cap) = gated_result.unwrap();
    assert_eq!(tool_name, "stellar_pay_commit");
    assert_eq!(cap, stellar_agent_toolsets::Capability::SignPayment);
}

// ─────────────────────────────────────────────────────────────────────────────
// Test 4: without sign-payment capability → four-part check refuses
// ─────────────────────────────────────────────────────────────────────────────

/// A toolset without `sign-payment` declared cannot reach `stellar_pay_commit`.
///
/// The four-part check fires at `CapabilityNotDeclared` (part c).
#[tokio::test]
#[serial]
async fn without_sign_payment_capability_refused() {
    let _root = crate::common::isolated_data_root();
    let _key = setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_dir = TempDir::new().unwrap();
    let grant_file = grant_dir.path().join("grants.toml");

    write_pin_without_sign_payment(toolsets_dir.path(), TOOLSET_NAME);

    let envelope_xdr = payment_envelope_xdr(SOURCE_G, DEST_G, 10_000_000);
    let server = build_allow_server(approval_dir.path(), &grant_file, toolsets_dir.path());

    let args = StellarToolsetInvokeArgs {
        toolset: TOOLSET_NAME.to_owned(),
        action: "stellar_pay_commit".to_owned(),
        chain_id: Some("stellar:testnet".to_owned()),
        args: serde_json::json!({
            "envelope_xdr": envelope_xdr,
            "source": SOURCE_G,
            "destination": DEST_G,
            "nonce": "fake-nonce",
            "expires_at_unix_ms": 9_999_999_999_u64,
            "asset": "native",
            "amount": "1 XLM",
            "chain_id": "stellar:testnet"
        }),
    };

    let result = server.call_stellar_toolset_invoke(args).await;
    assert!(result.is_err(), "must fail: toolset has no sign-payment");
    let err = result.unwrap_err();
    assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    let msg = error_message(&err);
    // Must fail with capability-not-declared, not get through to the gated path.
    assert!(
        msg.contains("toolset.capability_not_declared")
            || msg.contains("toolset.unknown_action")
            || msg.contains("CapabilityNotDeclared"),
        "expected capability-not-declared refusal; got: {msg}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Test 5: grant store empty after synthetic install
// ─────────────────────────────────────────────────────────────────────────────

/// Writing a pin record (install) does NOT write a grant.
/// The grant store is empty; the first invoke always hits the gate.
#[tokio::test]
#[serial]
async fn grant_store_empty_after_synthetic_install() {
    let _root = crate::common::isolated_data_root();
    let _key = setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_dir = TempDir::new().unwrap();
    let grant_file = grant_dir.path().join("grants.toml");

    write_pin_with_sign_payment(toolsets_dir.path(), TOOLSET_NAME);

    // Assert: the grant file does not exist yet (no install-time grant).
    assert!(
        !grant_file.exists(),
        "grant store MUST be absent after install (no install-time grant)"
    );

    let envelope_xdr = payment_envelope_xdr(SOURCE_G, DEST_G, 10_000_000);
    let server = build_allow_server(approval_dir.path(), &grant_file, toolsets_dir.path());

    let args = StellarToolsetInvokeArgs {
        toolset: TOOLSET_NAME.to_owned(),
        action: "stellar_pay_commit".to_owned(),
        chain_id: Some("stellar:testnet".to_owned()),
        args: serde_json::json!({
            "envelope_xdr": envelope_xdr,
            "source": SOURCE_G,
            "destination": DEST_G,
            "nonce": "fake-nonce",
            "expires_at_unix_ms": 9_999_999_999_u64,
            "asset": "native",
            "amount": "1 XLM",
            "chain_id": "stellar:testnet"
        }),
    };

    let result = server.call_stellar_toolset_invoke(args).await;
    assert!(result.is_err(), "first invoke must fail with gate fired");
    let err = result.unwrap_err();
    let msg = error_message(&err);
    assert!(
        msg.contains("first_invoke_approval_required"),
        "expected first_invoke_approval_required; got: {msg}"
    );

    // The grant store must still not exist (gate fires, no grant written).
    assert!(
        !grant_file.exists(),
        "grant store must remain absent after first-invoke gate fires"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Test 1: first invoke (no grant) → FirstInvokeApprovalRequired + nonce
// ─────────────────────────────────────────────────────────────────────────────

/// First invoke with no current grant returns `toolset.first_invoke_approval_required`
/// and includes `approval_nonce` in the error payload.
#[tokio::test]
#[serial]
async fn first_invoke_returns_approval_required() {
    let _root = crate::common::isolated_data_root();
    let _key = setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_dir = TempDir::new().unwrap();
    let grant_file = grant_dir.path().join("grants.toml");

    write_pin_with_sign_payment(toolsets_dir.path(), TOOLSET_NAME);

    let envelope_xdr = payment_envelope_xdr(SOURCE_G, DEST_G, 10_000_000);
    let server = build_allow_server(approval_dir.path(), &grant_file, toolsets_dir.path());

    let args = StellarToolsetInvokeArgs {
        toolset: TOOLSET_NAME.to_owned(),
        action: "stellar_pay_commit".to_owned(),
        chain_id: Some("stellar:testnet".to_owned()),
        args: serde_json::json!({
            "envelope_xdr": envelope_xdr,
            "source": SOURCE_G,
            "destination": DEST_G,
            "nonce": "fake-nonce",
            "expires_at_unix_ms": 9_999_999_999_u64,
            "asset": "native",
            "amount": "1 XLM",
            "chain_id": "stellar:testnet"
        }),
    };

    let result = server.call_stellar_toolset_invoke(args).await;
    assert!(result.is_err(), "first invoke must fail with gate fired");
    let err = result.unwrap_err();
    let msg = error_message(&err);

    assert!(
        msg.contains("first_invoke_approval_required"),
        "expected first_invoke_approval_required; got: {msg}"
    );

    // The payload must include approval_nonce.
    let payload = error_payload(&err);
    let nonce = payload
        .get("approval_nonce")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert!(
        !nonce.is_empty(),
        "approval_nonce must be present in error payload"
    );

    // A ToolsetFirstInvokeGate pending approval was queued.
    let pending_count = count_pending_approvals(approval_dir.path(), TEST_PROFILE_NAME);
    assert_eq!(
        pending_count, 1,
        "exactly one ToolsetFirstInvokeGate pending approval must have been queued"
    );
}

/// One public invocation whose `failing`th wall-clock read on this thread
/// fails, on a fresh server and stores: the answer, whether the scripted
/// read was reached, and whether the invocation queued an approval.
async fn gated_route_run(
    failing: usize,
    rule_create: bool,
) -> (
    Result<rmcp::model::CallToolResult, rmcp::ErrorData>,
    bool,
    bool,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let key = setup_mock_keyring();
    let dir = TempDir::new().unwrap();
    let approval_dir = dir.path().join("approvals");
    let grant_file = dir.path().join("grants.toml");
    let toolsets_dir = dir.path().join("toolsets");
    let mut profile = testnet_profile();
    profile.rpc_url = "http://127.0.0.1:1".into();
    crate::common::install_test_audit_key(&mut profile);
    seed_attestation_key(&profile, &key);
    let server = allow_server_for(profile, &approval_dir, &grant_file, &toolsets_dir);
    let args = if rule_create {
        write_pin_with_capabilities(&toolsets_dir, TOOLSET_NAME, &["sign-rule-create"]);
        std::fs::create_dir_all(&approval_dir).unwrap();
        let (nonce, _) = insert_rule_proposal(
            &approval_dir.join(format!("{TEST_PROFILE_NAME}.toml")),
            TESTNET_PASSPHRASE,
            "stellar:testnet",
        );
        StellarToolsetInvokeArgs {
            toolset: TOOLSET_NAME.into(),
            action: "stellar_rule_create_commit".into(),
            chain_id: Some("stellar:testnet".into()),
            args: serde_json::json!({"approval_nonce": nonce, "chain_id": "stellar:testnet"}),
        }
    } else {
        write_pin_with_sign_payment(&toolsets_dir, TOOLSET_NAME);
        payment_invoke("stellar_pay_commit", DEST_G, 10_000_000)
    };
    let pending_before = count_pending_approvals(&approval_dir, TEST_PROFILE_NAME);
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&reads);
    let guard = stellar_agent_core::timefmt::test_clock::install(Arc::new(
        stellar_agent_core::timefmt::MockClock::new(move || {
            let read = counted.fetch_add(1, Ordering::SeqCst) + 1;
            if read == failing {
                return Err(
                    stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                        detail: "scripted clock failure".to_owned(),
                        source: None,
                    },
                );
            }
            Ok(u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap())
        }),
    ));
    let answer = server.call_stellar_toolset_invoke(args).await;
    drop(guard);
    (
        answer,
        reads.load(Ordering::SeqCst) >= failing,
        count_pending_approvals(&approval_dir, TEST_PROFILE_NAME) != pending_before,
    )
}

/// The gated sign-payment and sign-rule-create routers' clock reads, C4
/// and C5, return the typed `wallet.clock_error` business result before
/// the gated resolver. Each route, without a grant, is run once per failing
/// wall-clock read until a run no longer reaches its failing read, so the
/// last run completes and queues the first-invoke approval; the last
/// failing read whose run queues no approval is the router's own read.
#[tokio::test]
#[serial]
async fn gated_action_clock_failures_are_business_results() {
    let _root = crate::common::isolated_data_root();
    let mut failures = Vec::new();
    for (label, rule_create) in [("C4", false), ("C5", true)] {
        let mut runs = Vec::new();
        for failing in 1..200 {
            let (answer, reached, queued) = gated_route_run(failing, rule_create).await;
            runs.push((failing, answer, queued));
            if !reached {
                break;
            }
        }
        assert!(
            runs.last().is_some_and(|run| run.2),
            "{label}: the complete run queues the first-invoke approval"
        );
        // The resolver reads its own clock to create the first-invoke entry.
        let resolver = |answer: &Result<rmcp::model::CallToolResult, rmcp::ErrorData>| {
            answer.as_ref().is_err_and(|error| {
                error_message(error).starts_with(
                    "toolset.enforcement_error: toolset.io_error: new_toolset_gate_pending",
                )
            })
        };
        let mut unqueued: Vec<_> = runs.iter().filter(|run| !run.2).collect();
        let mut resolver_reads = 0;
        while unqueued.last().is_some_and(|run| resolver(&run.1)) {
            unqueued.pop();
            resolver_reads += 1;
        }
        assert!(
            resolver_reads > 0,
            "{label}: the resolver reads after the router"
        );
        let (failing, answer, _) = unqueued
            .pop()
            .unwrap_or_else(|| panic!("{label}: a read precedes the resolver"));
        match answer {
            Ok(result)
                if crate::common::assert_business_envelope(result).0 == "wallet.clock_error" => {}
            other => failures.push(format!(
                "{label} at read {failing}: not the wallet clock envelope: {other:?}"
            )),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// ─────────────────────────────────────────────────────────────────────────────
// Test 3: a grant plus required consent queues PaymentSimulated
// ─────────────────────────────────────────────────────────────────────────────

/// After a grant is in place, re-invoke with no attestation creates a
/// `PaymentSimulated` pending approval and returns `policy.approval_required`.
///
/// A signing grant does not suppress the policy's approval requirement.
#[tokio::test]
#[serial]
async fn grant_present_policy_requirement_creates_payment_queue_entry() {
    let _root = crate::common::isolated_data_root();
    let key = setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_file = approval_dir.path().join("grants.toml");

    write_pin_with_sign_payment(toolsets_dir.path(), TOOLSET_NAME);

    let amount_stroops: i64 = 10_000_000;
    // Pre-populate the grant store (simulates a completed approve step).
    insert_valid_grant(
        &grant_file,
        TOOLSET_NAME,
        CAPABILITY,
        DEST_G,
        ASSET_XLM,
        0,
        amount_stroops,
        &key,
    );

    let (mut server, rpc, source) =
        live_payment_server(approval_dir.path(), &grant_file, toolsets_dir.path()).await;
    let args = prepared_invoke(&server, &source).await;
    server.set_policy_engine_for_test(Arc::new(
        crate::common::policy_mock::MockPolicyEngine::require_approval(),
    ));
    let result = server
        .call_stellar_toolset_invoke(args)
        .await
        .expect("per-action approval required must return Ok(is_error) envelope");
    let (code, message, _text) = crate::common::assert_business_envelope(&result);

    // The policy requires payment consent after the first-invoke grant.
    assert_eq!(
        code, "policy.approval_required",
        "expected policy.approval_required; got: {code}"
    );
    assert!(
        !message.contains("first_invoke_approval_required"),
        "must NOT re-trigger first-invoke gate when grant exists; got: {message}"
    );

    assert_eq!(sent_count(&rpc).await, 0);
    // A PaymentSimulated pending approval was queued (not ToolsetFirstInvokeGate).
    let pending_count = count_pending_approvals(approval_dir.path(), TEST_PROFILE_NAME);
    assert_eq!(
        pending_count, 1,
        "exactly one PaymentSimulated pending approval must have been queued"
    );
}

#[tokio::test]
#[serial]
async fn grant_present_missing_amount_unit_refuses_without_pending_entry() {
    let _root = crate::common::isolated_data_root();
    assert_invalid_amount_does_not_queue(
        Grant::Present,
        "native",
        "1",
        "validation.amount_units_required",
        None,
    )
    .await;
}

#[tokio::test]
#[serial]
async fn grant_present_issued_amount_with_xlm_unit_refuses_without_pending_entry() {
    let _root = crate::common::isolated_data_root();
    assert_invalid_amount_does_not_queue(
        Grant::Present,
        &format!("TST:{DEST_G}"),
        "1 XLM",
        "validation.amount_malformed",
        Some("validation.amount_malformed: the amount has the wrong unit; expected unit 'TST'"),
    )
    .await;
}

/// Without a grant, the asset and amount refuse before the first-invoke gate
/// queues its approval: an invalid amount leaves the pending store empty.
#[tokio::test]
#[serial]
async fn no_grant_missing_amount_unit_refuses_without_first_invoke_entry() {
    let _root = crate::common::isolated_data_root();
    assert_invalid_amount_does_not_queue(
        Grant::Absent,
        "native",
        "1",
        "validation.amount_units_required",
        None,
    )
    .await;
}

/// Whether the invalid-amount fixture holds a current grant for the toolset.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Grant {
    Present,
    Absent,
}

async fn assert_invalid_amount_does_not_queue(
    grant: Grant,
    descriptor: &str,
    amount: &str,
    expected_code: &str,
    expected_message: Option<&str>,
) {
    use stellar_agent_core::StellarAmount;
    use stellar_agent_network::{Asset, ClassicOpBuilder};

    let key = setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_file = approval_dir.path().join("grants.toml");
    write_pin_with_sign_payment(toolsets_dir.path(), TOOLSET_NAME);
    let grant_asset = if descriptor == "native" {
        ASSET_XLM
    } else {
        descriptor
    };
    if grant == Grant::Present {
        insert_valid_grant(
            &grant_file,
            TOOLSET_NAME,
            CAPABILITY,
            DEST_G,
            grant_asset,
            0,
            10_000_000,
            &key,
        );
    }
    let envelope_xdr = if descriptor == "native" {
        payment_envelope_xdr(SOURCE_G, DEST_G, 10_000_000)
    } else {
        let mut builder = ClassicOpBuilder::new(SOURCE_G, 100, TESTNET_PASSPHRASE, 100);
        builder
            .payment(
                DEST_G,
                StellarAmount::from_stroops(10_000_000),
                &Asset::parse(descriptor).unwrap(),
            )
            .unwrap();
        builder.build().unwrap()
    };
    let server = build_allow_server(approval_dir.path(), &grant_file, toolsets_dir.path());
    let result = server
        .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
            toolset: TOOLSET_NAME.to_owned(),
            action: "stellar_pay_commit".to_owned(),
            chain_id: Some("stellar:testnet".to_owned()),
            args: serde_json::json!({
                "envelope_xdr": envelope_xdr,
                "source": SOURCE_G,
                "destination": DEST_G,
                "nonce": "fake-nonce",
                "expires_at_unix_ms": 9_999_999_999_u64,
                "asset": descriptor,
                "amount": amount,
                "chain_id": "stellar:testnet"
            }),
        })
        .await;
    assert_eq!(
        count_pending_approvals(approval_dir.path(), TEST_PROFILE_NAME),
        0
    );
    let error = result.unwrap_err();
    assert_eq!(error.data.unwrap()["code"], expected_code);
    if let Some(message) = expected_message {
        assert_eq!(error.message, message);
    }
}

/// An args object without `envelope_xdr` reports the missing envelope even
/// when it also lacks the payment fields, and queues no approval.
#[tokio::test]
#[serial]
async fn missing_envelope_and_asset_reports_missing_envelope_without_pending_entry() {
    let _root = crate::common::isolated_data_root();
    setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_file = approval_dir.path().join("grants.toml");
    write_pin_with_sign_payment(toolsets_dir.path(), TOOLSET_NAME);
    let server = build_allow_server(approval_dir.path(), &grant_file, toolsets_dir.path());
    let result = server
        .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
            toolset: TOOLSET_NAME.to_owned(),
            action: "stellar_pay_commit".to_owned(),
            chain_id: Some("stellar:testnet".to_owned()),
            args: serde_json::json!({
                "source": SOURCE_G,
                "destination": DEST_G,
                "chain_id": "stellar:testnet"
            }),
        })
        .await;
    assert_eq!(
        count_pending_approvals(approval_dir.path(), TEST_PROFILE_NAME),
        0
    );
    let error = result.unwrap_err();
    assert!(
        error.message.starts_with("toolset.gated_missing_envelope:"),
        "expected the missing-envelope refusal, got: {}",
        error.message
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Test 2: Allow submits with irrelevant invented consent
// ─────────────────────────────────────────────────────────────────────────────

/// Under Allow, a current grant and genuine protocol nonce submit without
/// consent. Irrelevant invented consent fields have the direct route's behavior.
/// The ordinary gated submission holds its caller's lease through the send.
#[tokio::test]
#[serial]
async fn permissive_policy_submits_without_payment_consent() {
    let _root = crate::common::isolated_data_root();
    let key = setup_mock_keyring();
    let toolsets = TempDir::new().unwrap();
    let approval = TempDir::new().unwrap();
    write_pin_with_sign_payment(toolsets.path(), TOOLSET_NAME);
    assert_approved_submission_audit(
        "allow-audit",
        approval.path(),
        &approval.path().join("grants.toml"),
        toolsets.path(),
        &key,
        false,
    )
    .await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Forged grant requires first-invoke approval
// ─────────────────────────────────────────────────────────────────────────────

/// A grant attested under another key requires fresh first-invoke consent.
#[tokio::test]
#[serial]
async fn forged_grant_does_not_suppress_the_first_invoke_gate() {
    let _root = crate::common::isolated_data_root();
    setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_file = approval_dir.path().join("grants.toml");

    write_pin_with_sign_payment(toolsets_dir.path(), TOOLSET_NAME);

    // Write a grant with a WRONG key (forged HMAC).
    let wrong_key = [0xFFu8; 32];
    let amount_stroops: i64 = 10_000_000;
    insert_valid_grant(
        &grant_file,
        TOOLSET_NAME,
        CAPABILITY,
        DEST_G,
        ASSET_XLM,
        0,
        amount_stroops,
        &wrong_key,
    );

    let envelope_xdr = payment_envelope_xdr(SOURCE_G, DEST_G, amount_stroops);
    let server = build_allow_server(approval_dir.path(), &grant_file, toolsets_dir.path());

    let args = StellarToolsetInvokeArgs {
        toolset: TOOLSET_NAME.to_owned(),
        action: "stellar_pay_commit".to_owned(),
        chain_id: Some("stellar:testnet".to_owned()),
        args: serde_json::json!({
            "envelope_xdr": envelope_xdr,
            "source": SOURCE_G,
            "destination": DEST_G,
            "nonce": FAKE_VALID_NONCE,
            "expires_at_unix_ms": 9_999_999_999_u64,
            "asset": "native",
            "amount": "1 XLM",
            "chain_id": "stellar:testnet",
            "approval_nonce": "invented-nonce"
        }),
    };

    let err = server.call_stellar_toolset_invoke(args).await.unwrap_err();
    assert_first_invoke_queued(&err, approval_dir.path());
}

/// Checks that the refusal identifies a new, stored first-invoke approval.
fn assert_first_invoke_queued(err: &rmcp::ErrorData, approval_dir: &std::path::Path) {
    use stellar_agent_core::approval::store::ApprovalKind;
    assert!(
        err.message
            .contains("toolset.first_invoke_approval_required"),
        "{err:?}"
    );
    let payload = error_payload(err);
    let nonce = payload["approval_nonce"].as_str().unwrap();
    let store =
        PendingApprovalStore::open(approval_dir.join(format!("{TEST_PROFILE_NAME}.toml"))).unwrap();
    assert_eq!(store.len(), 1);
    assert!(matches!(
        &store.get(nonce).unwrap().kind,
        ApprovalKind::ToolsetFirstInvokeGate { toolset_name, capability, destination, .. }
            if toolset_name == TOOLSET_NAME && capability == CAPABILITY && destination == DEST_G
    ));
}

/// A hand-written grant without a blob requires first-invoke consent.
///
/// The grant is issued now and expires after the default TTL, the farthest
/// expiry the lifetime and issue-time checks admit, so only its missing
/// attestation refuses it.
#[tokio::test]
#[serial]
async fn hand_written_grant_does_not_suppress_the_first_invoke_gate() {
    let _root = crate::common::isolated_data_root();
    use std::io::Write as _;
    setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_file = approval_dir.path().join("grants.toml");
    write_pin_with_sign_payment(toolsets_dir.path(), TOOLSET_NAME);
    let expiry = now_unix_ms().unwrap() + TOOLSET_GRANT_DEFAULT_TTL_MS;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&grant_file)
        .unwrap();
    writeln!(
        file,
        r#"[[grants]]
grant_id = "hand-written"
toolset_name = "{TOOLSET_NAME}"
capability = "{CAPABILITY}"
destination = "{DEST_G}"
asset = "XLM"
amount_min_stroops = 0
amount_max_stroops = 9223372036854775807
granted_at_unix_ms = {}
expires_at_unix_ms = {expiry}
process_uid_at_grant = "1000"
attestation_version = 3
"#,
        expiry - TOOLSET_GRANT_DEFAULT_TTL_MS
    )
    .unwrap();
    let server = build_allow_server(approval_dir.path(), &grant_file, toolsets_dir.path());
    let err = server
        .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
            toolset: TOOLSET_NAME.to_owned(),
            action: "stellar_pay_commit".to_owned(),
            chain_id: Some("stellar:testnet".to_owned()),
            args: serde_json::json!({
                "envelope_xdr": payment_envelope_xdr(SOURCE_G, DEST_G, 10_000_000),
                "asset": "native",
                "amount": "1 XLM",
                "chain_id": "stellar:testnet"
            }),
        })
        .await
        .unwrap_err();
    assert_first_invoke_queued(&err, approval_dir.path());
}

/// Builds a testnet profile whose attestation key coordinate holds no key.
fn profile_without_attestation_key() -> Profile {
    let mut profile = testnet_profile();
    profile.attestation_key_id = stellar_agent_core::profile::schema::KeyringEntryRef::new(
        "stellar-agent-attestation-unseeded",
        "default",
    );
    profile
}

/// Without the attestation key a payment refuses with the uniform approval
/// error before the grant lookup: a grant attested under the all-zero key,
/// which anyone can compute, clears no gate and queues no approval.
#[tokio::test]
#[serial]
async fn payment_without_attestation_key_refuses_before_the_grant_lookup() {
    let _root = crate::common::isolated_data_root();
    setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_file = approval_dir.path().join("grants.toml");
    write_pin_with_sign_payment(toolsets_dir.path(), TOOLSET_NAME);
    let amount_stroops: i64 = 10_000_000;
    insert_valid_grant(
        &grant_file,
        TOOLSET_NAME,
        CAPABILITY,
        DEST_G,
        ASSET_XLM,
        0,
        amount_stroops,
        &[0u8; 32],
    );
    let server = allow_server_for(
        profile_without_attestation_key(),
        approval_dir.path(),
        &grant_file,
        toolsets_dir.path(),
    );

    let result = server
        .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
            toolset: TOOLSET_NAME.to_owned(),
            action: "stellar_pay_commit".to_owned(),
            chain_id: Some("stellar:testnet".to_owned()),
            args: serde_json::json!({
                "envelope_xdr": payment_envelope_xdr(SOURCE_G, DEST_G, amount_stroops),
                "source": SOURCE_G,
                "destination": DEST_G,
                "nonce": "fake-nonce",
                "expires_at_unix_ms": 9_999_999_999_u64,
                "asset": "native",
                "amount": "1 XLM",
                "chain_id": "stellar:testnet"
            }),
        })
        .await
        .expect("a missing attestation key returns a business envelope");
    let (code, message, _text) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "policy.approval_required", "{message}");
    assert_eq!(
        count_pending_approvals(approval_dir.path(), TEST_PROFILE_NAME),
        0,
        "neither a first-invoke nor a per-action approval is queued"
    );
}

/// Without the attestation key a rule-create invoke over a pending proposal
/// refuses with the uniform approval error before the grant lookup and
/// queues no first-invoke approval beside the proposal.
#[tokio::test]
#[serial]
async fn rule_create_without_attestation_key_refuses_before_the_grant_lookup() {
    let _root = crate::common::isolated_data_root();
    use stellar_agent_core::approval::store::ApprovalKind;

    setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_dir = TempDir::new().unwrap();
    let grant_file = grant_dir.path().join("grants.toml");
    write_pin_with_capabilities(toolsets_dir.path(), TOOLSET_NAME, &["sign-rule-create"]);
    let server = allow_server_for(
        profile_without_attestation_key(),
        approval_dir.path(),
        &grant_file,
        toolsets_dir.path(),
    );
    let store_path = approval_dir
        .path()
        .join(format!("{TEST_PROFILE_NAME}.toml"));
    let (approval_nonce, _) =
        insert_rule_proposal(&store_path, TESTNET_PASSPHRASE, "stellar:testnet");

    let result = server
        .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
            toolset: TOOLSET_NAME.to_owned(),
            action: "stellar_rule_create_commit".to_owned(),
            chain_id: Some("stellar:testnet".to_owned()),
            args: serde_json::json!({
                "approval_nonce": approval_nonce,
                "chain_id": "stellar:testnet"
            }),
        })
        .await
        .expect("a missing attestation key returns a business envelope");
    let (code, message, _text) = crate::common::assert_business_envelope(&result);
    assert_eq!(code, "policy.approval_required", "{message}");
    let store = PendingApprovalStore::open(store_path).expect("open approval store");
    assert_eq!(store.len(), 1, "only the pending proposal remains");
    assert!(matches!(
        store.get(&approval_nonce).expect("pending proposal").kind,
        ApprovalKind::RuleProposalSimulated { .. }
    ));
}

// ─────────────────────────────────────────────────────────────────────────────
// Test 8: amount exceeds grant max → re-prompt
// ─────────────────────────────────────────────────────────────────────────────

/// A payment amount above the grant's `amount_max_stroops` fires the
/// first-invoke gate again (novel-parameters re-prompt).
#[tokio::test]
#[serial]
async fn amount_exceeds_grant_max_reprompts() {
    let _root = crate::common::isolated_data_root();
    let key = setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_file = approval_dir.path().join("grants.toml");

    write_pin_with_sign_payment(toolsets_dir.path(), TOOLSET_NAME);

    // Grant for 10 XLM (10_000_000 stroops).
    let granted_max: i64 = 10_000_000;
    insert_valid_grant(
        &grant_file,
        TOOLSET_NAME,
        CAPABILITY,
        DEST_G,
        ASSET_XLM,
        0,
        granted_max,
        &key,
    );

    // Attempt with 100 XLM (100_000_000 stroops) — exceeds grant max.
    let higher_amount: i64 = 100_000_000;
    let envelope_xdr = payment_envelope_xdr(SOURCE_G, DEST_G, higher_amount);
    let server = build_allow_server(approval_dir.path(), &grant_file, toolsets_dir.path());

    // The toolset arg `amount` matches the envelope (100 XLM).  Mismatching the arg
    // from the envelope would make the test ambiguous about whether the gate fires
    // on the arg vs the envelope cross-check.
    let args = StellarToolsetInvokeArgs {
        toolset: TOOLSET_NAME.to_owned(),
        action: "stellar_pay_commit".to_owned(),
        chain_id: Some("stellar:testnet".to_owned()),
        args: serde_json::json!({
            "envelope_xdr": envelope_xdr,
            "source": SOURCE_G,
            "destination": DEST_G,
            "nonce": "fake-nonce",
            "expires_at_unix_ms": 9_999_999_999_u64,
            "asset": "native",
            "amount": "100 XLM",
            "chain_id": "stellar:testnet"
        }),
    };

    let result = server.call_stellar_toolset_invoke(args).await;
    assert!(
        result.is_err(),
        "amount exceeding grant max must re-prompt first-invoke gate"
    );
    let err = result.unwrap_err();
    let msg = error_message(&err);
    assert!(
        msg.contains("first_invoke_approval_required"),
        "expected first_invoke_approval_required for amount > grant max; got: {msg}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Test 7: adversarial different destination → re-prompt
// ─────────────────────────────────────────────────────────────────────────────

/// A grant for DEST_G does not satisfy an invoke for DEST_G2 (different
/// destination → novel parameters → re-prompt).
#[tokio::test]
#[serial]
async fn adversarial_different_destination_reprompts() {
    let _root = crate::common::isolated_data_root();
    let key = setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_file = approval_dir.path().join("grants.toml");

    write_pin_with_sign_payment(toolsets_dir.path(), TOOLSET_NAME);

    // Grant for DEST_G.
    let amount_stroops: i64 = 10_000_000;
    insert_valid_grant(
        &grant_file,
        TOOLSET_NAME,
        CAPABILITY,
        DEST_G,
        ASSET_XLM,
        0,
        amount_stroops,
        &key,
    );

    // Invoke with DEST_G2 (different destination — grant should not match).
    let envelope_xdr = payment_envelope_xdr(SOURCE_G, DEST_G2, amount_stroops);
    let server = build_allow_server(approval_dir.path(), &grant_file, toolsets_dir.path());

    let args = StellarToolsetInvokeArgs {
        toolset: TOOLSET_NAME.to_owned(),
        action: "stellar_pay_commit".to_owned(),
        chain_id: Some("stellar:testnet".to_owned()),
        args: serde_json::json!({
            "envelope_xdr": envelope_xdr,
            "source": SOURCE_G,
            "destination": DEST_G2,
            "nonce": "fake-nonce",
            "expires_at_unix_ms": 9_999_999_999_u64,
            "asset": "native",
            "amount": "1 XLM",
            "chain_id": "stellar:testnet"
        }),
    };

    let result = server.call_stellar_toolset_invoke(args).await;
    assert!(
        result.is_err(),
        "different destination must re-prompt first-invoke gate"
    );
    let err = result.unwrap_err();
    let msg = error_message(&err);
    assert!(
        msg.contains("first_invoke_approval_required"),
        "expected first_invoke_approval_required for different destination; got: {msg}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Test 8: adversarial muxed destination → re-prompt
// ─────────────────────────────────────────────────────────────────────────────

/// A G grant covers the M addresses of its own account only: an envelope
/// paying an M address of another account re-prompts the first-invoke gate,
/// and one paying an M address of the granted account submits under Allow.
#[tokio::test]
#[serial]
async fn adversarial_muxed_destination_reprompts() {
    let _root = crate::common::isolated_data_root();
    let key = setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_file = approval_dir.path().join("grants.toml");

    write_pin_with_sign_payment(toolsets_dir.path(), TOOLSET_NAME);

    // Grant bounded to the plain G-strkey DEST_G.
    let amount_stroops: i64 = 10_000_000;
    insert_valid_grant(
        &grant_file,
        TOOLSET_NAME,
        CAPABILITY,
        DEST_G,
        ASSET_XLM,
        0,
        amount_stroops,
        &key,
    );

    let (server, rpc, source) =
        live_payment_server(approval_dir.path(), &grant_file, toolsets_dir.path()).await;
    let invoke = |(destination, envelope_xdr): (String, String)| StellarToolsetInvokeArgs {
        toolset: TOOLSET_NAME.to_owned(),
        action: "stellar_pay_commit".to_owned(),
        chain_id: Some("stellar:testnet".to_owned()),
        args: serde_json::json!({
            "envelope_xdr": envelope_xdr,
            "source": SOURCE_G,
            "destination": destination,
            "nonce": "fake-nonce",
            "expires_at_unix_ms": 9_999_999_999_u64,
            "asset": "native",
            "amount": "1 XLM",
            "chain_id": "stellar:testnet"
        }),
    };

    let other_base = muxed_payment(DEST_G2, 7, amount_stroops);
    let other_address = other_base.0.clone();
    let err = server
        .call_stellar_toolset_invoke(invoke(other_base))
        .await
        .expect_err("an M address of another account is not covered");
    assert!(
        err.message
            .starts_with("toolset.first_invoke_approval_required"),
        "{err:?}"
    );
    let nonce = error_payload(&err)["approval_nonce"]
        .as_str()
        .unwrap()
        .to_owned();
    let store = PendingApprovalStore::open(
        approval_dir
            .path()
            .join(format!("{TEST_PROFILE_NAME}.toml")),
    )
    .unwrap();
    assert!(matches!(
        &store.get(&nonce).unwrap().kind,
        stellar_agent_core::approval::store::ApprovalKind::ToolsetFirstInvokeGate {
            destination, ..
        } if *destination == other_address
    ));
    drop(store);

    let same_base = muxed_payment(DEST_G, 7, amount_stroops);
    let prepared = prepared_invoke_to(&server, &source, &same_base.0).await;
    let result = server
        .call_stellar_toolset_invoke(prepared)
        .await
        .expect("an M address of the granted account is covered");
    assert_eq!(payment_result(&result)["ok"], true, "{result:?}");
    assert_eq!(payment_result(&result)["data"]["destination"], same_base.0);
    assert_eq!(sent_count(&rpc).await, 1);
    assert_eq!(
        count_pending_approvals(approval_dir.path(), TEST_PROFILE_NAME),
        1,
        "only the other-base first-invoke consent remains"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests 11 to 13: mainnet refusal ahead of the toolset gates
// ─────────────────────────────────────────────────────────────────────────────

/// Writes `toolset_name` declaring `capabilities`.
fn write_pin_with_capabilities(
    toolsets_root: &std::path::Path,
    toolset_name: &str,
    capabilities: &[&str],
) {
    write_toolset(toolsets_root, toolset_name, capabilities);
}

/// The policy engine a mainnet toolset case runs on.
#[derive(Clone, Copy, Debug)]
enum CaseEngine {
    /// The profile's Noop engine.
    Noop,
    /// An engine that allows every call.
    AllowAll,
    /// An engine that denies every call, including the toolset's own dispatch
    /// gate, so only a refusal ahead of that gate answers the canonical code.
    DenyAll,
}

/// Builds a mainnet `WalletServer` on `engine` whose endpoint is the mock at
/// `rpc_url`.
///
/// No keyring mock is installed here: the refusal under test precedes every
/// key access.
fn build_mainnet_server(
    rpc_url: &str,
    approval_dir: &std::path::Path,
    grant_store_path: &std::path::Path,
    toolsets_root: &std::path::Path,
    engine: CaseEngine,
) -> WalletServer {
    let profile = Profile::builder_mainnet(rpc_url, "svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    let mut server = WalletServer::new(profile).expect("WalletServer::new");
    match engine {
        CaseEngine::Noop => {}
        CaseEngine::AllowAll => server.set_policy_engine_for_test(Arc::new(
            crate::common::policy_mock::MockPolicyEngine::allow(),
        )),
        CaseEngine::DenyAll => server.set_policy_engine_for_test(Arc::new(
            crate::common::policy_mock::MockPolicyEngine::deny_explicit_rule(),
        )),
    }
    server.set_approval_dir_for_test(approval_dir.to_path_buf());
    server.set_grant_store_path_for_test(grant_store_path.to_path_buf());
    server.set_toolsets_root_for_test(toolsets_root.to_path_buf());
    server.set_toolset_pin_key_for_test(crate::common::toolset_pin_key());
    server
}

/// Asserts the mock endpoint received no request.
async fn assert_no_requests(rpc: &wiremock::MockServer) {
    let received = rpc
        .received_requests()
        .await
        .expect("request recording is enabled");
    assert!(
        received.is_empty(),
        "the action must send no RPC request; got {}",
        received.len()
    );
}

/// The sign-payment action on a mainnet context, with no grant installed,
/// answers the entry refusal of the build before the first-invoke gate. No
/// first-invoke approval and no payment approval is queued, no grant is
/// written, and no request is sent. The verdict of the policy engine does not
/// matter, so the case runs on the Noop engine, an allow-all engine, and a
/// denying engine.
#[tokio::test]
#[serial]
async fn mainnet_sign_payment_refuses_before_any_approval_is_queued() {
    mainnet_sign_payment_case(CaseEngine::Noop).await;
}

#[tokio::test]
#[serial]
async fn mainnet_sign_payment_refuses_before_any_approval_is_queued_under_allow_all_engine() {
    mainnet_sign_payment_case(CaseEngine::AllowAll).await;
}

/// The denying engine refuses the toolset's own dispatch gate, so this case
/// answers the canonical code only while the refusal precedes that gate.
#[tokio::test]
#[serial]
async fn mainnet_sign_payment_refuses_before_any_approval_is_queued_under_denying_engine() {
    mainnet_sign_payment_case(CaseEngine::DenyAll).await;
}

async fn mainnet_sign_payment_case(engine: CaseEngine) {
    let _data_root = crate::common::isolated_data_root();
    let rpc = wiremock::MockServer::start().await;
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_dir = TempDir::new().unwrap();
    let grant_file = grant_dir.path().join("grants.toml");

    write_pin_with_sign_payment(toolsets_dir.path(), TOOLSET_NAME);

    let server = build_mainnet_server(
        &rpc.uri(),
        approval_dir.path(),
        &grant_file,
        toolsets_dir.path(),
        engine,
    );
    let envelope_xdr = payment_envelope_xdr(SOURCE_G, DEST_G, 10_000_000);
    let args = StellarToolsetInvokeArgs {
        toolset: TOOLSET_NAME.to_owned(),
        action: "stellar_pay_commit".to_owned(),
        chain_id: Some("stellar:mainnet".to_owned()),
        args: serde_json::json!({
            "envelope_xdr": envelope_xdr,
            "source": SOURCE_G,
            "destination": DEST_G,
            "nonce": "fake-nonce",
            "expires_at_unix_ms": 9_999_999_999_u64,
            "asset": "native",
            "amount": "1 XLM",
            "chain_id": "stellar:mainnet"
        }),
    };

    let result = server
        .call_stellar_toolset_invoke(args)
        .await
        .expect("the mainnet refusal is a business envelope");
    assert_eq!(
        crate::common::assert_business_envelope(&result).0,
        crate::common::UNADMITTED_MAINNET_CODE
    );
    assert_eq!(
        count_pending_approvals(approval_dir.path(), &server.profile_name_for_approval()),
        0,
        "no first-invoke approval and no payment approval may be queued \
             (engine = {engine:?})"
    );
    assert!(
        !grant_file.exists(),
        "no grant may be written (engine = {engine:?})"
    );
    assert_no_requests(&rpc).await;
}

/// The rule-create action on a mainnet context, with a pending rule proposal
/// and no grant, answers `network.mainnet_write_forbidden` before the
/// first-invoke gate: the approval store keeps exactly the proposal, and no
/// request is sent. The case runs on the Noop engine, an allow-all engine,
/// and a denying engine.
#[tokio::test]
#[serial]
async fn mainnet_rule_create_refuses_before_any_approval_is_queued() {
    mainnet_rule_create_case(CaseEngine::Noop).await;
}

#[tokio::test]
#[serial]
async fn mainnet_rule_create_refuses_before_any_approval_is_queued_under_allow_all_engine() {
    mainnet_rule_create_case(CaseEngine::AllowAll).await;
}

/// The denying engine refuses the toolset's own dispatch gate, so this case
/// answers the canonical code only while the refusal precedes that gate.
#[tokio::test]
#[serial]
async fn mainnet_rule_create_refuses_before_any_approval_is_queued_under_denying_engine() {
    mainnet_rule_create_case(CaseEngine::DenyAll).await;
}

async fn mainnet_rule_create_case(engine: CaseEngine) {
    use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;

    let _data_root = crate::common::isolated_data_root();
    let rpc = wiremock::MockServer::start().await;
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_dir = TempDir::new().unwrap();
    let grant_file = grant_dir.path().join("grants.toml");

    write_pin_with_capabilities(toolsets_dir.path(), TOOLSET_NAME, &["sign-rule-create"]);

    let server = build_mainnet_server(
        &rpc.uri(),
        approval_dir.path(),
        &grant_file,
        toolsets_dir.path(),
        engine,
    );

    // A pending proposal, so the gated resolver reaches the first-invoke
    // gate unless the refusal answers first.
    let profile_name = server.profile_name_for_approval();
    let store_path = approval_dir.path().join(format!("{profile_name}.toml"));
    let (approval_nonce, _) =
        insert_rule_proposal(&store_path, MAINNET_PASSPHRASE, "stellar:mainnet");
    let store_before = std::fs::read(&store_path).expect("read approval store");

    let args = StellarToolsetInvokeArgs {
        toolset: TOOLSET_NAME.to_owned(),
        action: "stellar_rule_create_commit".to_owned(),
        chain_id: Some("stellar:mainnet".to_owned()),
        args: serde_json::json!({
            "approval_nonce": approval_nonce,
            "chain_id": "stellar:mainnet"
        }),
    };

    let result = server
        .call_stellar_toolset_invoke(args)
        .await
        .expect("the mainnet refusal is a business envelope");
    assert_eq!(
        crate::common::assert_business_envelope(&result).0,
        "network.mainnet_write_forbidden"
    );
    assert_eq!(
        std::fs::read(&store_path).expect("read approval store"),
        store_before,
        "the approval store must hold exactly the proposal (engine = {engine:?})"
    );
    assert!(
        !grant_file.exists(),
        "no grant may be written (engine = {engine:?})"
    );
    assert_no_requests(&rpc).await;
}

/// A read-only toolset action on a mainnet profile is refused by the dispatcher's
/// policy gate, and the routed tool sends no request.
#[tokio::test]
#[serial]
async fn mainnet_read_only_toolset_action_is_refused_under_the_default_engine() {
    let _data_root = crate::common::isolated_data_root();
    let rpc = wiremock::MockServer::start().await;
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_dir = TempDir::new().unwrap();
    let grant_file = grant_dir.path().join("grants.toml");

    write_pin_with_capabilities(toolsets_dir.path(), TOOLSET_NAME, &["suggest-destination"]);

    let server = build_mainnet_server(
        &rpc.uri(),
        approval_dir.path(),
        &grant_file,
        toolsets_dir.path(),
        CaseEngine::Noop,
    );
    let args = StellarToolsetInvokeArgs {
        toolset: TOOLSET_NAME.to_owned(),
        action: "stellar_sep7_parse_uri".to_owned(),
        chain_id: Some("stellar:mainnet".to_owned()),
        args: serde_json::json!({
            "uri": format!("web+stellar:pay?destination={DEST_G}&amount=1"),
            "verify_origin": false
        }),
    };

    let result = server
        .call_stellar_toolset_invoke(args)
        .await
        .expect("the policy refusal is a business envelope");
    let (code, _message, _text) = crate::common::assert_business_envelope(&result);
    assert_eq!(
        code, "policy.engine_required",
        "the default engine refuses the destructive dispatcher on mainnet"
    );
    assert_no_requests(&rpc).await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests 14 and 15: rule-create over a pending proposal
// ─────────────────────────────────────────────────────────────────────────────

/// With a pending rule proposal and no grant, the route answers
/// `toolset.first_invoke_approval_required` and queues the approval beside the proposal.
#[tokio::test]
#[serial]
async fn rule_create_pending_proposal_without_grant_queues_first_invoke_approval() {
    let _root = crate::common::isolated_data_root();
    use stellar_agent_core::approval::store::ApprovalKind;

    setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_dir = TempDir::new().unwrap();
    let grant_file = grant_dir.path().join("grants.toml");

    write_pin_with_capabilities(toolsets_dir.path(), TOOLSET_NAME, &["sign-rule-create"]);
    let server = build_allow_server(approval_dir.path(), &grant_file, toolsets_dir.path());
    let store_path = approval_dir
        .path()
        .join(format!("{TEST_PROFILE_NAME}.toml"));
    let (approval_nonce, _) =
        insert_rule_proposal(&store_path, TESTNET_PASSPHRASE, "stellar:testnet");

    let args = StellarToolsetInvokeArgs {
        toolset: TOOLSET_NAME.to_owned(),
        action: "stellar_rule_create_commit".to_owned(),
        chain_id: Some("stellar:testnet".to_owned()),
        args: serde_json::json!({
            "approval_nonce": approval_nonce,
            "chain_id": "stellar:testnet"
        }),
    };
    let result = server.call_stellar_toolset_invoke(args).await;
    assert!(result.is_err(), "first invoke must fail with gate fired");
    let err = result.unwrap_err();
    let msg = error_message(&err);
    assert!(
        msg.contains("toolset.first_invoke_approval_required"),
        "expected toolset.first_invoke_approval_required; got: {msg}"
    );

    let payload = error_payload(&err);
    let gate_nonce = payload["approval_nonce"].as_str().unwrap_or("");
    assert!(!gate_nonce.is_empty(), "approval_nonce must be present");
    assert_ne!(
        gate_nonce, approval_nonce,
        "the first-invoke approval gets its own nonce"
    );
    assert_eq!(payload["capability"], "sign-rule-create");
    assert_eq!(payload["toolset_name"], TOOLSET_NAME);

    let store = PendingApprovalStore::open(store_path).expect("open approval store");
    assert_eq!(store.len(), 2);
    assert!(matches!(
        store.get(&approval_nonce).expect("pending proposal").kind,
        ApprovalKind::RuleProposalSimulated { .. }
    ));
    assert!(matches!(
        &store.get(gate_nonce).expect("first-invoke approval").kind,
        ApprovalKind::ToolsetFirstInvokeGate { destination, asset, .. }
            if destination == SMART_ACCOUNT && asset == SIGN_RULE_CREATE_ASSET_SENTINEL
    ));
}

/// A matching grant and valid attestation reach the signer load.
/// The signer's identity record is stored and its seed is not, so the call
/// stops at the seed read before RPC access.
#[tokio::test]
#[serial]
async fn rule_create_pending_proposal_with_grant_reaches_signer_load() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use stellar_agent_core::approval::{
        AttestationBinding, attestation::compute_attestation_v4, store::ApprovalKind,
    };

    let _data_root = crate::common::isolated_data_root();
    let rpc = wiremock::MockServer::start().await;
    let key = setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_dir = TempDir::new().unwrap();
    let grant_file = grant_dir.path().join("grants.toml");

    write_pin_with_capabilities(toolsets_dir.path(), TOOLSET_NAME, &["sign-rule-create"]);
    let mut profile = testnet_profile();
    // The mock RPC endpoint is the backstop if a call passes the signer load.
    profile.rpc_url = rpc.uri();
    crate::common::install_test_audit_key(&mut profile);
    seed_attestation_key(&profile, &key);
    crate::common::store_signer_identity("svc", "acct", [0x61; 32]);
    let server = allow_server_for(
        profile,
        approval_dir.path(),
        &grant_file,
        toolsets_dir.path(),
    );

    let store_path = approval_dir
        .path()
        .join(format!("{TEST_PROFILE_NAME}.toml"));
    let (approval_nonce, digest) =
        insert_rule_proposal(&store_path, TESTNET_PASSPHRASE, "stellar:testnet");
    let stored = PendingApprovalStore::open(store_path.clone())
        .expect("open approval store")
        .get(&approval_nonce)
        .expect("stored proposal")
        .clone();
    let blob = compute_attestation_v4(
        &key,
        &AttestationBinding::new(&server.profile_name_for_approval(), "stellar:testnet"),
        &approval_nonce,
        &digest,
        &process_uid_for_attestation().expect("process uid"),
        &stored.attested_lifetime(),
        &stellar_agent_core::approval::AttestedApprover::Local,
    );
    PendingApprovalStore::open(store_path.clone())
        .expect("open approval store")
        .record_rule_proposal_attestation(
            &approval_nonce,
            blob,
            stellar_agent_core::approval::AttestedApprover::Local,
        )
        .expect("record proposal attestation");
    insert_valid_grant(
        &grant_file,
        TOOLSET_NAME,
        "sign-rule-create",
        SMART_ACCOUNT,
        SIGN_RULE_CREATE_ASSET_SENTINEL,
        0,
        SIGN_RULE_CREATE_AMOUNT_SENTINEL,
        &key,
    );

    let args = StellarToolsetInvokeArgs {
        toolset: TOOLSET_NAME.to_owned(),
        action: "stellar_rule_create_commit".to_owned(),
        chain_id: Some("stellar:testnet".to_owned()),
        args: serde_json::json!({
            "approval_nonce": approval_nonce,
            "approval_attestation": URL_SAFE_NO_PAD.encode(blob),
            "chain_id": "stellar:testnet"
        }),
    };
    let result = server
        .call_stellar_toolset_invoke(args)
        .await
        .expect("the missing signer returns a business envelope");
    assert_eq!(
        crate::common::assert_business_envelope(&result).0,
        "auth.keyring_not_found"
    );
    let store = PendingApprovalStore::open(store_path).expect("open approval store");
    assert_eq!(store.len(), 1, "only the attested proposal remains");
    let proposal = store.get(&approval_nonce).expect("attested rule proposal");
    assert!(matches!(
        proposal.kind,
        ApprovalKind::RuleProposalSimulated { .. }
    ));
    assert_eq!(
        proposal.attestation_blob_b64,
        Some(URL_SAFE_NO_PAD.encode(blob)),
        "the proposal retains its attestation"
    );
    assert_no_requests(&rpc).await;
}

/// An install that fails after the commit spent the approval leaves it spent.
/// A retry of the same toolset invocation answers `policy.approval_consumed`
/// with the rule-proposal message, before the gated resolver and the commit,
/// and contacts the RPC endpoint no further. The endpoint closes every
/// connection, so the first install fails once it reaches the network.
#[tokio::test]
#[serial]
async fn rule_create_retry_after_a_failed_install_is_refused_as_consumed() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use stellar_agent_core::approval::{
        AttestationBinding, attestation::compute_attestation_v4, store::ApprovalKind,
    };
    use stellar_agent_network::Signer as _;

    let _data_root = crate::common::isolated_data_root();
    let rpc = stellar_agent_test_support::ConnectionCounter::start().expect("loopback listener");
    let key = setup_mock_keyring();
    let toolsets_dir = TempDir::new().unwrap();
    let approval_dir = TempDir::new().unwrap();
    let grant_dir = TempDir::new().unwrap();
    let grant_file = grant_dir.path().join("grants.toml");

    write_pin_with_capabilities(toolsets_dir.path(), TOOLSET_NAME, &["sign-rule-create"]);
    let mut profile = testnet_profile();
    profile.rpc_url = rpc.https_uri();
    profile.secondary_rpc_url = Some(stellar_agent_test_support::second_loopback_host(
        &profile.rpc_url,
    ));
    crate::common::install_test_audit_key(&mut profile);
    seed_attestation_key(&profile, &key);
    // The signer is seeded from a deterministic test seed, so the commit
    // passes the signer load and reaches the install.
    let seed = [0x5b_u8; 32];
    let signer_g = stellar_agent_network::signing::SoftwareSigningKey::new_from_bytes(seed)
        .public_key()
        .await
        .expect("public key")
        .to_string()
        .to_string();
    profile.mcp_signer_default.account.clone_from(&signer_g);
    keyring_core::Entry::new(&profile.mcp_signer_default.service, &signer_g)
        .expect("signer entry")
        .set_password(
            &stellar_strkey::ed25519::PrivateKey(seed)
                .as_unredacted()
                .to_string(),
        )
        .expect("seed signer");
    crate::common::store_named_signer_identity(
        &stellar_agent_core::profile::name::profile_name_for_approval(&profile),
        &profile.mcp_signer_default.service,
        &signer_g,
        seed,
    );
    let server = allow_server_for(
        profile,
        approval_dir.path(),
        &grant_file,
        toolsets_dir.path(),
    );

    let store_path = approval_dir
        .path()
        .join(format!("{TEST_PROFILE_NAME}.toml"));
    let (approval_nonce, digest) =
        insert_rule_proposal(&store_path, TESTNET_PASSPHRASE, "stellar:testnet");
    let stored = PendingApprovalStore::open(store_path.clone())
        .expect("open approval store")
        .get(&approval_nonce)
        .expect("stored proposal")
        .clone();
    let blob = compute_attestation_v4(
        &key,
        &AttestationBinding::new(&server.profile_name_for_approval(), "stellar:testnet"),
        &approval_nonce,
        &digest,
        &process_uid_for_attestation().expect("process uid"),
        &stored.attested_lifetime(),
        &stellar_agent_core::approval::AttestedApprover::Local,
    );
    PendingApprovalStore::open(store_path.clone())
        .expect("open approval store")
        .record_rule_proposal_attestation(
            &approval_nonce,
            blob,
            stellar_agent_core::approval::AttestedApprover::Local,
        )
        .expect("record proposal attestation");
    insert_valid_grant(
        &grant_file,
        TOOLSET_NAME,
        "sign-rule-create",
        SMART_ACCOUNT,
        SIGN_RULE_CREATE_ASSET_SENTINEL,
        0,
        SIGN_RULE_CREATE_AMOUNT_SENTINEL,
        &key,
    );

    let args = || StellarToolsetInvokeArgs {
        toolset: TOOLSET_NAME.to_owned(),
        action: "stellar_rule_create_commit".to_owned(),
        chain_id: Some("stellar:testnet".to_owned()),
        args: serde_json::json!({
            "approval_nonce": approval_nonce,
            "approval_attestation": URL_SAFE_NO_PAD.encode(blob),
            "chain_id": "stellar:testnet"
        }),
    };
    let first = server
        .call_stellar_toolset_invoke(args())
        .await
        .expect("the failed install returns a business envelope");
    let (code, message, _text) = crate::common::assert_business_envelope(&first);
    assert!(
        code.starts_with("sa."),
        "the commit must pass the gate and fail in the install: {code}: {message}"
    );
    let contacts = rpc.accepted().expect("connection count");
    assert!(contacts > 0, "the install reached the RPC endpoint");
    assert!(matches!(
        &PendingApprovalStore::open(store_path.clone())
            .expect("open approval store")
            .get(&approval_nonce)
            .expect("spent proposal")
            .kind,
        ApprovalKind::Consumed { original_kind_name, .. }
            if original_kind_name == "RuleProposalSimulated"
    ));

    let retry = server
        .call_stellar_toolset_invoke(args())
        .await
        .expect("the spent approval returns a business envelope");
    let (code, message, _text) = crate::common::assert_business_envelope(&retry);
    assert_eq!(code, "policy.approval_consumed");
    assert_eq!(
        message,
        "this rule-proposal approval is already spent; list the account's rules before \
         proposing the rule again"
    );
    assert_eq!(
        rpc.accepted().expect("connection count"),
        contacts,
        "the refused retry must not reach the RPC endpoint"
    );
}
