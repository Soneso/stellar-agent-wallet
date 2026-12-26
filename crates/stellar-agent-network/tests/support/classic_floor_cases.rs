//! Fixtures for behavioral tests of the two classic floor delegates.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]
use serde_json::json;
use std::sync::Arc;
use stellar_agent_core::{
    PolicyEngine as _, PolicyEngineV1,
    policy::{
        Decision, ToolDescriptor, ToolValueKind,
        v1::{
            AccountReservesView, PolicyStateStore,
            verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
        },
    },
    profile::schema::{PolicyEngineKind, Profile, default_policy_dir},
};
use stellar_agent_network::{
    StellarRpcClient,
    policy_state::{FloorSource, PersistedWindowStore, ledger},
};
use stellar_agent_test_support::{
    keyring_mock,
    xdr_fixtures::{account_entry_xdr, account_ledger_key_xdr, trustline_ledger_key_xdr},
};
use wiremock::{Mock, MockServer, Request, ResponseTemplate, matchers::method};

pub const SOURCE: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
pub const OTHER: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

pub struct Fixture {
    pub profile: Profile,
    pub engine: Arc<PolicyEngineV1>,
    pub rpc: MockServer,
    pub client: StellarRpcClient,
}

impl Fixture {
    pub async fn new(case: &'static str) -> Self {
        keyring_mock::install().unwrap();
        let mut profile = Profile::builder_testnet_named(
            "floor-read",
            "floor-signer",
            "floor-account",
            "floor-nonce",
            "floor-account",
        )
        .build();
        profile.policy.engine = PolicyEngineKind::V1;
        let owner = ed25519_dalek::SigningKey::from_bytes(&[0x57; 32]);
        let owner_key = owner.verifying_key().to_bytes();
        let owner_entry = &profile.policy_owner_key_id;
        keyring_core::Entry::new(&owner_entry.service, &owner_entry.account)
            .unwrap()
            .set_password(
                &stellar_agent_core::profile::owner_key::encode_owner_public_key(&owner_key),
            )
            .unwrap();
        let policy_body = "version = 2\nscope = \"profile:floor-read\"\nsequence = 1\n\n\
             [[rules]]\nmatch = { tool = \"*\", chain = \"stellar:testnet\" }\n\
             criteria = [{ kind = \"balance_floor\", min_stroops = \"10\" }]\n\
             decision = \"allow\"\n";
        let canonical =
            stellar_agent_core::policy::v1::canonical::canonical_bytes(policy_body).unwrap();
        let digest = stellar_agent_core::policy::v1::signature::digest(&canonical);
        let signature = stellar_agent_core::policy::v1::signature::sign(&digest, &owner);
        let owner_g = stellar_strkey::ed25519::PublicKey(owner_key).to_string();
        let signed = format!(
            "{policy_body}\n[signature]\nowner_id = {:?}\nsig = {:?}\n",
            owner_g.as_str(),
            hex::encode(signature),
        );
        let policy_dir = default_policy_dir().unwrap();
        std::fs::create_dir_all(&policy_dir).unwrap();
        let policy_path = policy_dir.join("floor-read.toml");
        std::fs::write(&policy_path, signed).unwrap();

        let store = PersistedWindowStore::for_profile("floor-read");
        if let Some(parent) = store.path().parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let verified = load_verified_policy(
            &PolicyLoad {
                path: &policy_path,
                profile: &profile,
                profile_name: "floor-read",
                owner_pubkey: &owner_key,
                owner_source: OwnerKeySource::Keyring,
                window_path: store.path(),
            },
            PolicyStateStore::new(),
            PinMode::Advance,
        )
        .unwrap();
        let policy_digest = verified.digest();
        let engine = verified.engine();

        let now = stellar_agent_network::clock::now_ms().unwrap();
        if case != "missing-coverage" {
            let _clock =
                stellar_agent_network::clock::set_now_ms_for_test(if case == "old-coverage" {
                    now + 600_000
                } else {
                    now - 600_000
                });
            store.record_and_persist(&profile, &[]).unwrap();
        }
        if matches!(case, "covered" | "unknown-amounts") {
            let mint = ledger::MintRequest {
                pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
                chain: profile.chain_id,
                binding: ledger::DomainBinding::Transaction {
                    unsigned_envelope_sha256: [1; 32],
                    tx_hash: [2; 32],
                    source: SOURCE.to_owned(),
                    sequence: 100,
                    max_time: None,
                },
                consumer: stellar_agent_network::checked::CheckedConsumer::CliPay,
                policy_sequence: 1,
                policy_digest,
                authority: ledger::MintAuthority::Policy(ledger::PolicyAuthorityBinding {
                    policy_digest,
                    policy_sequence: 1,
                    rule_index: 0,
                    evaluated_at_ms: now,
                    governing_until_ms: now + 600_000,
                    scope: stellar_agent_core::protected::decision::AuthorityScope::Classic,
                }),
                chain_deadline_ms: None,
                restriction_end_ms: None,
                authorization_ttl_ms: 120_000,
                bindings: stellar_agent_network::checked::digest::BindingFacts {
                    endpoint: None,
                    signer: [2; 32],
                    policy: [3; 32],
                    enablement: [4; 32],
                    witness: None,
                    reservation: None,
                    authority: [7; 32],
                    audit: [8; 32],
                    restriction: None,
                },
                holds: vec![],
                parent: None,
                operation: None,
                intent_digest: None,
                predecessor: None,
                approval_operation: None,
                floor: None,
                native_reservation: (case != "unknown-amounts").then_some(
                    ledger::NativeReservation {
                        debit_stroops: 2_999_900,
                        fee_stroops: 100,
                    },
                ),
            };
            store.mint_authorization(&profile, &mint).unwrap();
        }
        let rpc = MockServer::start().await;
        Mock::given(method("POST")).respond_with(move |request: &Request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let method = body["method"].as_str().unwrap();
            let result = match method {
                "getHealth" => json!({"status": if case == "readiness" { "unhealthy" } else { "healthy" },
                    "latestLedger": 2000, "oldestLedger": 1, "ledgerRetentionWindow": 1999,
                    "oldestLedgerCloseTime": 1, "latestLedgerCloseTime": now / 1000}),
                "getLedgers" => json!({"latestLedger": 2000, "oldestLedger": 1,
                    "latestLedgerCloseTime": (now / 1000).to_string(),
                    "oldestLedgerCloseTime": 1, "cursor": "2000", "ledgers": []}),
                "getLedgerEntries" => {
                    let keys = body["params"]["keys"].as_array().unwrap();
                    let entries: Vec<_> = [(SOURCE, 40_000_000), (OTHER, 900_000_000)].into_iter()
                        .filter(|(address, _)| case != "read" && keys.contains(&json!(account_ledger_key_xdr(address))))
                        .map(|(address, balance)| json!({"key": account_ledger_key_xdr(address),
                            "xdr": account_entry_xdr(address, balance, 0), "lastModifiedLedgerSeq": 1999})).collect();
                    json!({"entries": entries, "latestLedger": 2000})
                }
                other => panic!("unexpected RPC method in read-only delegate test: {other}"),
            };
            let response = ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0", "id": body["id"], "result": result,
            }));
            if case == "deadline" && method == "getLedgerEntries" {
                response.set_delay(std::time::Duration::from_secs(2))
            } else { response }
        }).mount(&rpc).await;
        let client = StellarRpcClient::new(&rpc.uri()).unwrap();
        Self {
            profile,
            engine,
            rpc,
            client,
        }
    }

    pub fn assets(&self) -> [stellar_agent_network::Asset; 1] {
        [stellar_agent_network::Asset::parse(&format!("USDC:{OTHER}")).unwrap()]
    }

    pub fn window_exists(&self) -> bool {
        stellar_agent_network::policy_state::PersistedWindowStore::for_profile("floor-read")
            .path()
            .exists()
    }

    pub async fn assert_source(&self, floor: &FloorSource) {
        assert_eq!(floor.balance_stroops().unwrap(), 40_000_000);
        assert_eq!(
            floor.unspendable_native_stroops(5_000_000).unwrap(),
            10_000_000
        );
        assert_eq!(
            floor.effective_native_reservations_stroops(),
            Some(3_000_000)
        );
        assert_eq!(floor.observation().unwrap().ledger_sequence, 2000);
        assert_eq!(
            floor.holds_trustline(&format!("USDC:{OTHER}"), &self.profile.network_passphrase),
            Some(false)
        );
        let reads: Vec<serde_json::Value> = self
            .rpc
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .filter(|b: &serde_json::Value| b["method"] == "getLedgerEntries")
            .collect();
        assert_eq!(reads.len(), 1);
        assert_eq!(
            reads[0]["params"]["keys"],
            json!([
                account_ledger_key_xdr(SOURCE),
                trustline_ledger_key_xdr(SOURCE, "USDC", OTHER),
            ])
        );
        self.assert_floor_boundaries(floor);
    }

    pub fn assert_floor_boundaries(&self, floor: &FloorSource) {
        use stellar_agent_core::policy::DenyReason;
        use stellar_agent_core::policy::v1::criteria::balance_floor::MAX_OBSERVATION_AGE_MS;
        let mut tool =
            ToolDescriptor::from_registration(&stellar_agent_core::policy::McpToolRegistration {
                name: "stellar_pay",
                destructive_hint: true,
                read_only_hint: false,
                chain_id_required: true,
                value_kind: ToolValueKind::MovesValue,
            });
        tool.chain_id = "stellar:testnet".to_owned();
        let observed = floor.observation().unwrap().observed_at_ms;
        for (now, asset, amount, fee, expected) in [
            (
                observed + MAX_OBSERVATION_AGE_MS - 1,
                "native".to_owned(),
                36_999_990,
                0,
                Decision::Allow,
            ),
            (
                observed + MAX_OBSERVATION_AGE_MS,
                "native".to_owned(),
                36_999_989,
                1,
                Decision::Allow,
            ),
            (
                observed + MAX_OBSERVATION_AGE_MS + 1,
                "native".to_owned(),
                1,
                0,
                Decision::Deny(DenyReason::AccountStale {
                    age_ms: MAX_OBSERVATION_AGE_MS + 1,
                }),
            ),
            (
                observed - 1,
                "native".to_owned(),
                1,
                0,
                Decision::Deny(DenyReason::AccountUnread),
            ),
            (
                observed,
                "native".to_owned(),
                36_999_991,
                0,
                Decision::Deny(DenyReason::AccountFloorRefused {
                    min_stroops: 10,
                    balance_after_stroops: 9,
                }),
            ),
            (
                observed,
                "native".to_owned(),
                36_999_990,
                1,
                Decision::Deny(DenyReason::AccountFloorRefused {
                    min_stroops: 10,
                    balance_after_stroops: 9,
                }),
            ),
            (
                observed,
                format!("USDC:{OTHER}"),
                100,
                36_999_990,
                Decision::Allow,
            ),
            (
                observed,
                format!("USDC:{OTHER}"),
                100,
                36_999_991,
                Decision::Deny(DenyReason::AccountFloorRefused {
                    min_stroops: 10,
                    balance_after_stroops: 9,
                }),
            ),
        ] {
            let actual = self
                .engine
                .evaluate(
                    &tool,
                    &json!({
                        "asset": asset, "destination": OTHER, "amount_stroops": amount.to_string(),
                        "total_fee_stroops": fee,
                    }),
                    &self.profile,
                    Some(floor),
                    None,
                    None,
                    None,
                    None,
                    now,
                )
                .unwrap();
            assert_eq!(actual, expected, "{now} {asset} {amount} {fee}");
        }
    }
}
