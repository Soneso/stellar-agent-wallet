//! MCP startup policy construction: the advisory, typed policy causes, the
//! installation binding of a selected startup, and the closed mainnet
//! read-only tool set.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    reason = "test fixtures fail loudly"
)]

use ed25519_dalek::SigningKey;
use serial_test::serial;
use stellar_agent_core::{
    policy::{
        McpToolRegistration,
        v1::{
            canonical::canonical_bytes,
            protected_minimum::PROTECTED_READ_ONLY_TOOLS,
            signature::{digest, sign},
        },
    },
    profile::{
        schema::{KeyringEntryRef, Profile, default_policy_dir},
        signer_identity::SignerIdentityRecord,
    },
};
use stellar_agent_mcp::server::WalletServer;
use stellar_agent_test_support::{CaptureWriter, StellarAgentHomeGuard, keyring_mock};

#[test]
fn protected_read_only_tools_match_registry_both_directions() {
    use std::collections::BTreeSet;
    let mut registry: BTreeSet<&str> = inventory::iter::<McpToolRegistration>
        .into_iter()
        .filter(|r| r.read_only_hint)
        .map(|r| r.name)
        .collect();
    registry.insert("stellar_transaction_status");
    assert_eq!(
        registry,
        PROTECTED_READ_ONLY_TOOLS.iter().copied().collect()
    );
    assert!(!registry.contains("stellar_sep43_sign_message"));
    assert!(!registry.contains("stellar_sep53_sign_message"));
    assert!(!registry.contains("stellar_toolset_invoke"));
}

#[test]
#[serial]
fn startup_advisory_is_emitted_only_when_transaction_status_is_unmatched() {
    keyring_mock::install().unwrap();
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    assert!(
        home.path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let _home = StellarAgentHomeGuard::new(home.path());
    let dir = default_policy_dir().unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    let key = SigningKey::from_bytes(&[11; 32]);
    let pk = key.verifying_key().to_bytes();
    let coordinate = KeyringEntryRef::default_owner_key("operator");
    keyring_core::Entry::new(&coordinate.service, &coordinate.account)
        .unwrap()
        .set_password(&stellar_strkey::ed25519::PublicKey(pk).to_string())
        .unwrap();
    for (tool, warning) in [
        ("stellar_balances", true),
        ("stellar_transaction_status", false),
        ("*", false),
    ] {
        let body = format!(
            "version = 1\nscope = \"profile:operator\"\n[[rules]]\n\
                match = {{tool = \"{tool}\", chain = \"*\"}}\ncriteria = []\n\
                decision = \"allow\"\n"
        );
        let signature = sign(&digest(&canonical_bytes(&body).unwrap()), &key);
        std::fs::write(
            dir.join("operator.toml"),
            format!(
                "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                stellar_strkey::ed25519::PublicKey(pk),
                stellar_agent_core::hex::encode(&signature)
            ),
        )
        .unwrap();
        let capture = CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(capture.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        WalletServer::new(Profile::builder_testnet_named("operator", "s", "a", "n", "a").build())
            .unwrap();
        assert_eq!(
            capture
                .captured_str()
                .matches("policy.transaction_status_unmatched")
                .count(),
            usize::from(warning)
        );
    }
}
#[test]
#[serial]
fn policy_failure_preserves_typed_cause_and_wire_code() {
    use stellar_agent_core::policy::{BuildRegistryError, PolicyError};
    keyring_mock::install().unwrap();
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    assert!(
        home.path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let _home = StellarAgentHomeGuard::new(home.path());
    let dir = default_policy_dir().unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    let key = SigningKey::from_bytes(&[11; 32]);
    let pk = key.verifying_key().to_bytes();
    let coordinate = KeyringEntryRef::default_owner_key("operator");
    keyring_core::Entry::new(&coordinate.service, &coordinate.account)
        .unwrap()
        .set_password(&stellar_strkey::ed25519::PublicKey(pk).to_string())
        .unwrap();
    let profile = Profile::builder_testnet_named("operator", "s", "a", "n", "a").build();
    for sequence in [2, 1] {
        let body = format!(
            "version = 2\nscope = \"profile:operator\"\nsequence = {sequence}\n[[rules]]\n\
                match = {{tool = \"stellar_balances\", chain = \"*\"}}\ncriteria = []\n\
                decision = \"allow\"\n"
        );
        let signature = sign(&digest(&canonical_bytes(&body).unwrap()), &key);
        std::fs::write(
            dir.join("operator.toml"),
            format!(
                "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                stellar_strkey::ed25519::PublicKey(pk),
                stellar_agent_core::hex::encode(&signature)
            ),
        )
        .unwrap();
        let result = WalletServer::new(profile.clone());
        if sequence == 2 {
            assert!(result.is_ok());
        } else {
            let Err(error) = result else {
                panic!("rollback accepted")
            };
            assert!(matches!(
                &error,
                BuildRegistryError::PolicyFileLoadFailed {
                    source: PolicyError::SequenceRollback,
                    ..
                }
            ));
            let BuildRegistryError::PolicyFileLoadFailed { source, .. } = error else {
                unreachable!()
            };
            assert_eq!(source.wire_code(), "policy.sequence_rollback");
        }
    }
}
#[test]
#[serial]
fn noop_does_not_require_an_owner_namespace() {
    keyring_mock::install().unwrap();
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    assert!(
        home.path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let _home = StellarAgentHomeGuard::new(home.path());
    let mut profile = Profile::builder_testnet_named("operator", "s", "a", "n", "a").build();
    profile.policy.engine = stellar_agent_core::profile::schema::PolicyEngineKind::Noop;
    profile.policy_owner_key_id.service = "unrelated-service".into();
    assert!(WalletServer::new(profile).is_ok());
}
/// The startup builder passes the operator's selection, so a protected policy
/// bound to another installation nonce, or a name not selected by flag,
/// refuses in both builds. Construction without a selection does
/// not verify the binding.
#[tokio::test]
#[serial]
async fn selected_startup_verifies_the_installation_binding() {
    use sha2::Digest as _;
    use stellar_agent_core::{
        audit_log::BindingCheck,
        error::ValidationError,
        policy::BuildRegistryError,
        profile::{
            name::ProfileNameSource,
            schema::{default_profile_dir, protections_enablement_entry_ref},
        },
    };
    use stellar_agent_mcp::transport::{build_selected_server, build_server};
    for mainnet in [false, true] {
        keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = StellarAgentHomeGuard::new(home.path());
        let mut profile = Profile::builder_mainnet_named(
            "operator",
            "https://rpc.example.invalid",
            "stellar-agent-signer-operator",
            &stellar_strkey::ed25519::PublicKey([21; 32]).to_string(),
            "n",
            "a",
        )
        .build();
        if !mainnet {
            profile = Profile::builder_testnet_named(
                "operator",
                "stellar-agent-signer-operator",
                &stellar_strkey::ed25519::PublicKey([21; 32]).to_string(),
                "n",
                "a",
            )
            .rpc_url("https://rpc.example.invalid")
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .build();
        }
        stellar_agent_core::approval::protected_fixtures::set_fixture_oracle(&mut profile);
        stellar_agent_core::profile::loader::save_to_dir(
            "operator",
            &profile,
            &default_profile_dir().unwrap(),
        )
        .unwrap();
        let key = SigningKey::from_bytes(&[11; 32]);
        let pk = key.verifying_key().to_bytes();
        let owner = KeyringEntryRef::default_owner_key("operator");
        keyring_core::Entry::new(&owner.service, &owner.account)
            .unwrap()
            .set_password(&stellar_strkey::ed25519::PublicKey(pk).to_string())
            .unwrap();
        let identity = stellar_agent_core::profile::schema::signer_identity_entry_ref(
            &profile.mcp_signer_default,
        );
        let record = SignerIdentityRecord::signed_for_test([21; 32], "operator", &profile, &key);
        keyring_core::Entry::new(&identity.service, &identity.account)
            .unwrap()
            .set_password(&record.render().unwrap())
            .unwrap();
        let nonce = "installation-nonce";
        let mut body = include_str!("../../../stellar-agent-core/tests/fixtures/policy-v2.toml")
            .replace(
                &"0".repeat(64),
                &stellar_agent_core::hex::encode(&sha2::Sha256::digest(nonce.as_bytes())),
            );
        if !mainnet {
            body = body
                .replace("stellar:mainnet", "stellar:testnet")
                .replace("[mainnet]", "[mainnet]\nchain = \"stellar:testnet\"");
        }
        let chain = profile.chain_id.caip2_str();
        body.push_str(&format!("\n[[rules]]\nmatch = {{ chain = \"{chain}\", tool = \"stellar_sep43_get_network\" }}\ncriteria = []\ndecision = \"allow\"\n"));
        let dir = default_policy_dir().unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("operator.toml");
        let signed =
            stellar_agent_core::approval::protected_fixtures::signed_policy_text(&body, &key);
        let mut unbound = signed.parse::<toml_edit::DocumentMut>().unwrap();
        stellar_agent_core::approval::protected_fixtures::remove_installation_binding(
            unbound["mainnet"].as_table_like_mut().unwrap(),
        );
        let selected =
            |source| build_selected_server(profile.clone(), source, BindingCheck::Enforce);
        for tampered in [true, false] {
            let text = if tampered {
                unbound.to_string()
            } else {
                unbound.remove("signature");
                stellar_agent_core::approval::protected_fixtures::signed_policy_text(
                    &unbound.to_string(),
                    &key,
                )
            };
            std::fs::write(&path, text).unwrap();
            let Err(BuildRegistryError::PolicyFileLoadFailed { source, .. }) =
                selected(ProfileNameSource::Flag)
            else {
                panic!("startup must refuse the policy");
            };
            if tampered {
                assert_eq!(source.wire_code(), "policy.owner_signature_invalid");
            } else {
                assert_eq!(source.wire_code(), "policy.protections_unbound");
                assert_eq!(
                    source.to_string(),
                    stellar_agent_test_support::rejected_value::PROTECTIONS_UNBOUND
                );
            }
        }
        std::fs::write(&path, signed).unwrap();
        drop(build_server(profile.clone(), BindingCheck::Enforce).unwrap());
        let coordinate = protections_enablement_entry_ref(&profile.policy_window_state_key_id);
        let entry = keyring_core::Entry::new(&coordinate.service, &coordinate.account).unwrap();
        entry.set_password(nonce).unwrap();
        let refusal = |binding| {
            BuildRegistryError::PolicyEngineError {
                detail: ValidationError::ProtectionsEnablementInvalid { binding }.to_string(),
            }
            .to_string()
        };
        let rpc = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::body_partial_json(
            serde_json::json!({"method": "getNetwork"}),
        ))
        .respond_with(stellar_agent_test_support::EchoIdResponder::new(
            stellar_agent_test_support::signed_envelope::get_network_result(
                &profile.network_passphrase,
            ),
        ))
        .expect(u64::from(!mainnet))
        .mount(&rpc)
        .await;
        let server = WalletServer::new_with_selection_and_routes_for_test(
            profile.clone(),
            ProfileNameSource::Flag,
            &default_profile_dir().unwrap(),
            &[("rpc.example.invalid", &rpc.uri())],
        )
        .unwrap()
        .with_audit_binding_check(BindingCheck::Enforce);
        assert_selected_tools(server, &profile).await;
        let by_env = selected(ProfileNameSource::Env);
        assert!(by_env.is_err());
        if let Err(error) = by_env {
            assert_eq!(error.to_string(), refusal("source"));
        }
        entry.set_password("changed").unwrap();
        let rebound = selected(ProfileNameSource::Flag);
        assert!(rebound.is_err());
        if let Err(error) = rebound {
            assert_eq!(error.to_string(), refusal("nonce_digest"));
        }
        assert!(build_server(profile, BindingCheck::Enforce).is_ok());
    }
}

async fn assert_selected_tools(server: WalletServer, profile: &Profile) {
    use rmcp::ServiceExt as _;
    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    let (client, transport) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(async move {
        server
            .serve(tokio::io::split(transport))
            .await
            .unwrap()
            .waiting()
            .await
            .unwrap();
    });
    let (read, mut write) = tokio::io::split(client);
    let mut lines = BufReader::new(read).lines();
    let chain = profile.chain_id.caip2_str();
    for (id, method, params) in [
        (
            1,
            "initialize",
            json!({"protocolVersion":"2024-11-05", "capabilities":{}, "clientInfo":{"name":"binding-test","version":"0"}}),
        ),
        (
            2,
            "tools/call",
            json!({"name":"stellar_sep43_get_network", "arguments":{"chain_id":chain}}),
        ),
        (
            3,
            "tools/call",
            json!({"name":"stellar_pay", "arguments":{"chain_id":chain,"source":format!("{}", stellar_strkey::ed25519::PublicKey([21;32])),"destination":format!("{}", stellar_strkey::ed25519::PublicKey([22;32])),"amount":"10 XLM","asset":"native"}}),
        ),
    ] {
        if id == 3 && profile.chain_id.is_mainnet() && stellar_agent_core::build_info::MAINNET_WRITE
        {
            break;
        }
        let message = json!({"jsonrpc":"2.0", "id":id, "method":method, "params":params});
        write
            .write_all(format!("{message}\n").as_bytes())
            .await
            .unwrap();
        let response = loop {
            let line = tokio::time::timeout(std::time::Duration::from_secs(10), lines.next_line())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let response: Value = serde_json::from_str(&line).unwrap();
            if response["id"] == id {
                break response;
            }
        };
        if id == 1 {
            assert!(response.get("result").is_some(), "{response}");
            write
                .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
                .await
                .unwrap();
        } else {
            let envelope: Value =
                serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap())
                    .unwrap();
            if id == 2 {
                assert_eq!(response["result"]["isError"], false, "{response}");
                assert_eq!(
                    envelope["data"]["network"],
                    if profile.chain_id.is_mainnet() {
                        "PUBLIC"
                    } else {
                        "TESTNET"
                    }
                );
                assert_eq!(
                    envelope["data"]["networkPassphrase"],
                    profile.network_passphrase
                );
            } else {
                assert_eq!(
                    envelope["error"]["code"],
                    if profile.chain_id.is_mainnet() {
                        crate::common::UNADMITTED_MAINNET_CODE
                    } else {
                        "validation.business_id_required"
                    },
                    "{envelope}"
                );
            }
        }
    }
    drop(write);
    drop(lines);
    task.await.unwrap();
}
