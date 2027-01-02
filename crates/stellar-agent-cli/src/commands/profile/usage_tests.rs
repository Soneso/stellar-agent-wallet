#![allow(clippy::unwrap_used, reason = "isolated command and server fixtures")]

use super::super::enable_protections::tests::persisted_files;
use super::*;
use crate::commands::approve::status::tests::{dispatch, dispatch_raw};
use serial_test::serial;
use std::sync::Arc;
use stellar_agent_core::{
    approval::protected_fixtures::ProtectedConsentFixture,
    profile::{caip2::Caip2, halt, schema::canonical_data_root},
    timefmt::MockClock,
};
use stellar_agent_mcp::server::WalletServer;
use stellar_agent_test_support::webauthn::fixture_authenticator;

const NAME: &str = "usage";
const COMMAND: &[&str] = &["profile", "policy", "usage", "--output", "json"];

async fn tool(server: &WalletServer) -> Value {
    let result = server.policy_usage_for_test().await.unwrap();
    serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap()
}

fn rate_policy(tool: &str, version: &str) -> String {
    format!(
        "{version}\nscope = \"profile:{NAME}\"\n[[rules]]\nmatch = {{tool = \"{tool}\", chain = \"*\"}}\ncriteria = [{{kind = \"rate_limit\", window = \"1h\", max_calls = 5}}]\ndecision = \"allow\"\n"
    )
}

fn record_call(profile: &Profile) {
    use stellar_agent_core::policy::v1::criteria::state_store::{
        StateKey, WindowEntry, WindowLimit,
    };
    let store = PersistedWindowStore::for_profile(NAME);
    let now = stellar_agent_network::clock::now_ms().unwrap();
    store
        .record_and_persist(
            profile,
            &[WindowEntry::new(
                StateKey::new(NAME, 1, "rate_limit", 3600),
                now,
                1,
                WindowLimit::Count {
                    window: "1h".into(),
                    max_calls: 5,
                },
            )],
        )
        .unwrap();
}

fn refused(reply: &Value, code: &str) {
    assert_eq!(reply["error"]["code"], code, "{reply}");
    assert!(reply.get("data").is_none());
}

fn assert_restart(stale: &Value) {
    refused(stale, "policy.total_epoch_stale");
    assert!(
        stale["error"]["message"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("restart")
    );
}

fn standard(engine: PolicyEngineKind) -> ProtectedConsentFixture {
    ProtectedConsentFixture::without_policy(None, NAME, |profile| {
        *profile = Profile::builder_testnet_named(NAME, "usage-sign", "key", "usage-nonce", "key")
            .policy_engine(engine)
            .build();
    })
}

#[tokio::test]
#[serial(clock)]
#[serial]
async fn usage_matches_the_idle_server_until_the_owner_signs_again() {
    for chain in [None, Some(Caip2::Testnet), Some(Caip2::Mainnet)] {
        let fx = match chain {
            None => standard(PolicyEngineKind::V1),
            Some(chain) => ProtectedConsentFixture::on_chain(NAME, chain),
        };
        let write = |sequence| {
            let body = if chain.is_some() {
                fx.policy_body(sequence, &[&fixture_authenticator()])
            } else {
                format!("version = 2\nscope = \"profile:{NAME}\"\nsequence = {sequence}\n")
            };
            fx.write_signed(&format!(
                "{body}\n[[rules]]\nmatch = {{tool = \"stellar_policy_usage\", chain = \"{}\"}}\ncriteria = [{{ kind = \"rate_limit\", window = \"1h\", max_calls = 5 }}]\ndecision = \"allow\"\n",
                fx.profile().chain_id.caip2_str()
            ));
            fx.pin_policy();
        };
        write(2);
        let mut server = WalletServer::new(fx.profile().clone()).unwrap();
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let _time = stellar_agent_network::clock::set_now_ms_for_test(now);
        server.set_clock_for_test(Arc::new(MockClock::new(move || Ok(now))));
        halt::write_halt(
            &canonical_data_root().unwrap(),
            NAME,
            &halt::HaltMarker::now(None).unwrap(),
        )
        .unwrap();
        let before = persisted_files(fx.home());
        let keys = stellar_agent_test_support::keyring_mock::record_mutations().unwrap();
        let (rc, cli) = dispatch(NAME, COMMAND).await;
        assert_eq!(rc, 0, "{cli}");
        let mcp = tool(&server).await;
        assert_eq!(cli["data"], mcp["data"], "{mcp}");
        assert_eq!(
            cli["data"]["note"],
            "Payments with an open result count as used. Windows roll and do not follow calendar days. Signing the rules again restarts the total budget. A remaining balance grants no permission. The cap per payment, the amount from which the owner must approve, and the allowed recipients are not part of this answer."
        );
        assert_eq!(cli["data"]["policy"], "signed");
        assert_eq!(
            cli["data"]["limits"].as_array().unwrap().last().unwrap()["left"],
            5
        );
        let (rc, table) =
            dispatch_raw(NAME, &["profile", "policy", "usage", "--output", "table"]).await;
        assert_eq!(rc, 0);
        assert!(table.contains("calls  -  1h  5  0  5"), "{table}");
        assert!(table.contains(cli["data"]["note"].as_str().unwrap()));
        assert_eq!(persisted_files(fx.home()), before);
        assert!(keys.mutations().is_empty());
        write(3);
        assert_restart(&tool(&server).await);
        let pin = stellar_agent_core::profile::schema::policy_pin_entry_ref(
            &fx.profile().policy_window_state_key_id,
        );
        keyring_core::Entry::new(&pin.service, &pin.account)
            .unwrap()
            .delete_credential()
            .unwrap();
        for reply in [tool(&server).await, dispatch(NAME, COMMAND).await.1] {
            refused(&reply, "policy.pin_absent");
        }
    }
}

#[tokio::test]
#[serial(clock)]
#[serial]
async fn usage_distinguishes_unpinned_rules_missing_owners_and_noop() {
    let fx = standard(PolicyEngineKind::V1);
    let v1 = "version = 1";
    let v2 = "version = 2\nsequence = 1";
    fx.write_signed(&rate_policy("stellar_policy_usage", v2));
    let before = persisted_files(fx.home());
    let keys = stellar_agent_test_support::keyring_mock::record_mutations().unwrap();
    let first = dispatch(NAME, COMMAND).await.1;
    assert_eq!(first["data"]["limits"][0]["used"], 0, "{first}");
    assert_eq!(persisted_files(fx.home()), before);
    assert!(keys.mutations().is_empty());
    fx.write_signed(&rate_policy("stellar_policy_usage", v1));
    let server = WalletServer::new(fx.profile().clone()).unwrap();
    record_call(fx.profile());
    assert_eq!(
        dispatch(NAME, COMMAND).await.1["data"]["limits"][0]["used"],
        1
    );
    fx.write_signed(&rate_policy("stellar_balances", v2));
    assert_eq!(tool(&server).await["data"]["limits"][0]["used"], 1);
    refused(&dispatch(NAME, COMMAND).await.1, "policy.pin_absent");
    let server = WalletServer::new(fx.profile().clone()).unwrap();
    fx.write_signed(&rate_policy(
        "stellar_policy_usage",
        "version = 2\nsequence = 2",
    ));
    fx.pin_policy();
    refused(&tool(&server).await, "policy.deny.no_matching_rule");
    let mut profile = fx.profile().clone();
    profile.policy.engine = PolicyEngineKind::Noop;
    let code = |profile: &Profile| read(NAME, profile).unwrap_err().error.unwrap().code;
    assert_eq!(code(&profile), "policy.engine_selection_unsigned");
    let owner = &profile.policy_owner_key_id;
    keyring_core::Entry::new(&owner.service, &owner.account)
        .unwrap()
        .delete_credential()
        .unwrap();
    assert_eq!(code(&profile), "policy.missing_owner_key");
    assert_eq!(code(fx.profile()), "policy.engine_unavailable");
}

#[tokio::test]
#[serial(clock)]
#[serial]
async fn usage_clock_and_scope_refusals_do_not_return_limits() {
    let fx = standard(PolicyEngineKind::V1);
    let raw = "version = 2\nscope = \"profile:usage,project:other\"\nsequence = 1\n[[rules]]\nmatch = {tool = \"*\", chain = \"*\"}\ncriteria = []\ndecision = \"allow\"\n";
    fx.write_signed(raw);
    let (_, reply) = dispatch(NAME, COMMAND).await;
    refused(&reply, "policy.deny.no_matching_rule");
    let _clock = stellar_agent_network::clock::set_clock_error_for_test();
    let (_, reply) = dispatch(NAME, COMMAND).await;
    assert_eq!(reply["error"]["code"], "wallet.clock_error", "{reply}");
}

#[tokio::test]
#[serial(clock)]
#[serial]
async fn usage_noop_tracks_the_first_pin_and_the_next_signature() {
    use stellar_agent_test_support::keyring_mock::DefaultStoreGuard;

    let fx = standard(PolicyEngineKind::Noop);
    let unenrolled = {
        let _empty = DefaultStoreGuard::install(keyring_core::mock::Store::new().unwrap());
        let server = WalletServer::new(fx.profile().clone()).unwrap();
        assert_eq!(tool(&server).await["data"]["policy"], "none");
        server
    };
    let sign = |sequence| {
        fx.write_signed(&rate_policy(
            "stellar_policy_usage",
            &format!("version = 2\nsequence = {sequence}\nengine = \"noop\""),
        ));
    };
    sign(1);
    assert_eq!(dispatch(NAME, COMMAND).await.1["data"]["policy"], "none");
    record_call(fx.profile());
    refused(&dispatch(NAME, COMMAND).await.1, "policy.pin_absent");
    fx.pin_policy();
    assert_restart(&tool(&unenrolled).await);
    let signed = WalletServer::new(fx.profile().clone()).unwrap();
    for reply in [tool(&signed).await, dispatch(NAME, COMMAND).await.1] {
        assert_eq!(reply["data"]["policy"], "none", "{reply}");
        assert_eq!(reply["data"]["limits"], serde_json::json!([]));
    }
    sign(2);
    refused(&dispatch(NAME, COMMAND).await.1, "policy.total_epoch_stale");
    fx.pin_policy();
    assert_restart(&tool(&signed).await);
}

#[tokio::test]
#[serial(clock)]
#[serial]
async fn usage_explains_when_a_newer_signature_takes_effect() {
    let fx = standard(PolicyEngineKind::V1);
    let sign = |sequence| {
        fx.write_signed(&rate_policy(
            "stellar_policy_usage",
            &format!("version = 2\nsequence = {sequence}"),
        ));
    };
    sign(1);
    let running = WalletServer::new(fx.profile().clone()).unwrap();
    let store = PersistedWindowStore::for_profile(NAME);
    let pin = || {
        stellar_agent_core::policy::v1::verified::read_pin_without_creating(
            store.path(),
            fx.profile(),
        )
        .unwrap()
    };
    let original = pin();
    assert!(matches!(original, PinState::Present(_)));
    sign(2);
    assert_eq!(tool(&running).await["data"]["policy"], "signed");
    let (rc, reply) = dispatch(NAME, COMMAND).await;
    assert_eq!(rc, 1, "{reply}");
    refused(&reply, "policy.total_epoch_stale");
    assert_eq!(
        reply["error"]["message"],
        "The signed rules are newer than the rules that the wallet used last. Start or restart the MCP server, or make the next payment with `stellar-agent`; then run this command again."
    );
    assert_eq!(pin(), original);
    let _server = WalletServer::new(fx.profile().clone()).unwrap();
    assert_ne!(pin(), original);
    assert_eq!(dispatch(NAME, COMMAND).await.0, 0);
}

#[tokio::test]
#[serial(clock)]
#[serial]
async fn usage_refuses_a_rule_that_requires_approval() {
    let fx = standard(PolicyEngineKind::V1);
    fx.write_signed(
        &rate_policy("stellar_policy_usage", "version = 2\nsequence = 1")
            .replace("\"allow\"", "\"require_approval\""),
    );
    let server = WalletServer::new(fx.profile().clone()).unwrap();
    refused(&tool(&server).await, "policy.approval_required_unsupported");
}
