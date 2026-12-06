//! Live acceptance of the submit path's oracle verifier on Stellar Testnet
//! (features `testnet-acceptance` and `test-hooks`).
//!
//! The test funds an ephemeral account through Friendbot, then submits two
//! ordinary payments through the manifest's primary endpoint: one that
//! applies and one to an unfunded destination, which the network includes as
//! failed. It then drives the production verifier through
//! `confirm_oracle_failure_for_test` against the manifest's oracle under the
//! protected Testnet requirements:
//!
//! - the failed hash returns the code the primary's own answer maps to;
//! - the applied hash, and a hash that names no transaction, confirm nothing.
//!
//! The verifier runs without a grant, so no signed-host scope applies; the
//! public protected-Testnet routes stay latched. Missing configuration fails
//! the test. Credentials stay in the process environment and are never
//! printed.
//!
//! The serialized driver delegates this target to the credentialed execution
//! job, which runs the prebuilt binary from the uncredentialed oracle build.

#![cfg(all(feature = "testnet-acceptance", feature = "test-hooks"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "a live acceptance test fails with fixed reasons and prints its evidence"
)]

use std::time::Duration;

use ed25519_dalek::SigningKey as DalekSigningKey;
use rand_core::OsRng;
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::profile::{ProtectionRequirements, ProtectionSetting};
use stellar_agent_network::builder::{Asset, ClassicOpBuilder};
use stellar_agent_network::signing::software::SoftwareSigningKey;
use stellar_agent_network::submit::{compute_local_tx_hash_hex, confirm_oracle_failure_for_test};
use stellar_agent_network::{
    StellarRpcClient, fetch_account, fund_with_friendbot, submit_transaction_and_wait,
};
use stellar_xdr::{Limits, ReadXdr as _, TransactionEnvelope};

#[path = "../../stellar-agent-cli/tests/acceptance/providers.rs"]
mod providers;

const PASSPHRASE: &str = "Test SDF Network ; September 2015";
const FRIENDBOT_URL: &str = "https://friendbot.stellar.org";
const FUNDING_RPC_URL: &str = "https://soroban-testnet.stellar.org";
const TIMEOUT: Duration = Duration::from_secs(60);
const VERIFY_ATTEMPTS: usize = 12;
const VERIFY_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);
const VERIFY_RETRY_DELAY: Duration = Duration::from_secs(5);

struct Process;
impl providers::Environment for Process {
    fn get(&self, name: &str) -> Result<String, std::env::VarError> {
        std::env::var(name)
    }

    fn present(&self, name: &str) -> bool {
        std::env::var_os(name).is_some()
    }
}

/// Validates the complete manifest before either role resolves credentials or builds a client.
fn oracle_clients(
    env: &impl providers::Environment,
) -> Result<(StellarRpcClient, StellarRpcClient), providers::Refusal> {
    let (manifest, _) = providers::configuration(env)?;
    Ok((
        role_client(env, &manifest.primary, "primary"),
        role_client(env, &manifest.oracle, "oracle"),
    ))
}

/// The client of manifest role `role`, with its credential from the role's
/// fixed process slots when its authentication mode is `credential`.
fn role_client(
    env: &impl providers::Environment,
    record: &providers::Role,
    role: &str,
) -> StellarRpcClient {
    let url = &record.url;
    match &record.authentication {
        providers::Authentication::Public {} => {
            StellarRpcClient::new(url).expect("the role URL builds a client")
        }
        providers::Authentication::Credential { placement, .. } => {
            let slot = role.to_ascii_uppercase();
            let value = env
                .get(&format!("STELLAR_AGENT_ACCEPTANCE_{slot}_CREDENTIAL"))
                .unwrap_or_else(|_| panic!("{role}: the credential slot is unset"));
            StellarRpcClient::with_credential(url, placement, zeroize::Zeroizing::new(value))
                .unwrap_or_else(|error| panic!("{role}: {}", error.code()))
        }
    }
}

/// An ephemeral account: its G strkey and its signing key.
fn ephemeral_account() -> (String, SoftwareSigningKey) {
    let mut seed = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut seed);
    let key = DalekSigningKey::from_bytes(&seed);
    let account = stellar_strkey::ed25519::PublicKey(key.verifying_key().to_bytes())
        .to_string()
        .as_str()
        .to_owned();
    (account, SoftwareSigningKey::new_from_bytes(seed))
}

/// A signed native payment of `stroops` from `source` to `destination`.
async fn payment(
    client: &StellarRpcClient,
    source: &str,
    key: &SoftwareSigningKey,
    destination: &str,
    stroops: i64,
) -> String {
    let account = fetch_account(client, source, &[])
        .await
        .expect("the funded source account is readable");
    let mut builder = ClassicOpBuilder::new(source, account.sequence_number, PASSPHRASE, 100);
    builder
        .payment(
            destination,
            stellar_agent_core::StellarAmount::from_stroops(stroops),
            &Asset::Native,
        )
        .expect("a valid payment operation");
    builder.build_and_sign(key).await.expect("signed payment")
}

fn local_hash(envelope_xdr: &str) -> [u8; 32] {
    let envelope = TransactionEnvelope::from_xdr_base64(envelope_xdr, Limits::none()).unwrap();
    let hex = compute_local_tx_hash_hex(&envelope, PASSPHRASE).unwrap();
    stellar_agent_core::hex::decode_hex32(&hex).unwrap()
}

/// The verifier's answer for `hash`, asked again while the oracle has not
/// seen the transaction yet: at most 12 attempts of 30 seconds and 12 sleeps
/// of 5 seconds, totaling at most 420 seconds plus scheduling overhead.
async fn verify(
    oracle: &StellarRpcClient,
    hash: [u8; 32],
    retry_not_found: bool,
) -> Result<&'static str, String> {
    let requirements =
        ProtectionRequirements::derive(Caip2::Testnet, Some(ProtectionSetting::MainnetEquivalent))
            .expect("protected Testnet requirements");
    let mut answer = Err(String::new());
    for _ in 0..VERIFY_ATTEMPTS {
        let deadline = tokio::time::Instant::now() + VERIFY_ATTEMPT_TIMEOUT;
        answer = confirm_oracle_failure_for_test(oracle, requirements, hash, deadline).await;
        let pending = matches!(&answer, Err(reason) if reason.contains("\"NOT_FOUND\""));
        if !(retry_not_found && pending) {
            break;
        }
        tokio::time::sleep(VERIFY_RETRY_DELAY).await;
    }
    answer
}

#[tokio::test(flavor = "multi_thread")]
async fn production_verifier_classifies_live_testnet_answers() {
    let (primary, oracle) = oracle_clients(&Process)
        .unwrap_or_else(|error| panic!("provider configuration refused: {error:?}"));

    let (source, key) = ephemeral_account();
    fund_with_friendbot(FRIENDBOT_URL, &source, PASSPHRASE, FUNDING_RPC_URL)
        .await
        .expect("Friendbot funds the ephemeral source");

    // An applied self-payment through ordinary submission on the primary.
    let applied = payment(&primary, &source, &key, &source, 1).await;
    let applied = submit_transaction_and_wait(&primary, &applied, TIMEOUT, PASSPHRASE, None, None)
        .await
        .expect("the self-payment applies");
    let applied_hash = stellar_agent_core::hex::decode_hex32(&applied.tx_hash).unwrap();

    // A payment to an unfunded destination is included as failed.
    let (unfunded, _) = ephemeral_account();
    let failed = payment(&primary, &source, &key, &unfunded, 10_000_000).await;
    let failed_hash = local_hash(&failed);
    let primary_failure =
        submit_transaction_and_wait(&primary, &failed, TIMEOUT, PASSPHRASE, None, None)
            .await
            .expect_err("a payment to an unfunded destination fails on chain");

    let confirmed = verify(&oracle, failed_hash, true).await;
    assert_eq!(
        confirmed,
        Ok(primary_failure.code()),
        "the oracle confirms the real failure with the same code"
    );
    let success = verify(&oracle, applied_hash, true).await.unwrap_err();
    assert!(
        success.contains("the oracle reported \"SUCCESS\""),
        "an applied transaction confirms no failure: {success}"
    );
    let mut mismatched = failed_hash;
    mismatched[0] ^= 0xff;
    let unknown = verify(&oracle, mismatched, false).await.unwrap_err();
    assert!(
        unknown.contains("the oracle reported \"NOT_FOUND\""),
        "a hash that names no transaction confirms nothing: {unknown}"
    );
    eprintln!(
        "{}",
        evidence(
            &oracle,
            &failed_hash,
            primary_failure.code(),
            &applied.tx_hash
        )
    );
}

fn evidence(
    oracle: &StellarRpcClient,
    failed_hash: &[u8; 32],
    code: &str,
    applied_hash: &str,
) -> String {
    format!(
        "oracle outcome evidence: oracle={} failed={} code={} applied={} mismatched=not_found",
        stellar_agent_network::redact_url_authority(oracle.url()),
        stellar_agent_core::hex::encode(failed_hash),
        code,
        applied_hash,
    )
}

#[test]
fn evidence_omits_private_oracle_path_and_query() {
    let oracle = StellarRpcClient::new(
        "https://oracle.example.invalid:8443/PRIVATE_PATH_SENTINEL?tenant=PRIVATE_QUERY_SENTINEL",
    )
    .unwrap();
    let line = evidence(&oracle, &[0; 32], "ledger.op_failed", &"01".repeat(32));
    assert!(
        !line.contains("PRIVATE_PATH_SENTINEL"),
        "private path reached evidence"
    );
    assert!(
        !line.contains("PRIVATE_QUERY_SENTINEL"),
        "private query reached evidence"
    );
    assert!(line.contains("oracle=https://oracle.example.invalid:8443 failed="));
}

#[test]
fn unvalidated_manifest_refuses_before_credentials_and_clients() {
    struct Offline {
        manifest: String,
        credential_reads: std::cell::Cell<usize>,
    }
    impl providers::Environment for Offline {
        fn get(&self, name: &str) -> Result<String, std::env::VarError> {
            match name {
                providers::MANIFEST => Ok(self.manifest.clone()),
                providers::ENVIRONMENT => Ok("offline".into()),
                name if name.ends_with("_SECRET_REF") => Ok("OFFLINE_REFERENCE".into()),
                _ => {
                    self.credential_reads.set(self.credential_reads.get() + 1);
                    Err(std::env::VarError::NotPresent)
                }
            }
        }
        fn present(&self, _: &str) -> bool {
            false
        }
    }
    let mut valid = String::from(
        "schema = 1\nenvironment = 'offline'\nconfiguration = 'offline'\nchain = 'stellar:testnet'\npairwise_independent = true\n[platform]\nreference = 'offline'\nno_secret = true\nsecret_refs = []\n[remote]\norigin = 'https://approve.example.invalid'\nrp = 'approve.example.invalid'\nreference = 'offline'\n[remote.tls]\nreference = 'offline'\nno_secret = true\nsecret_refs = []\n",
    );
    for role in ["primary", "secondary", "oracle"] {
        valid.push_str(&format!("[{role}]\nurl = 'https://{role}.example.invalid/rpc'\nhost = '{role}.example.invalid'\noperator = '{role}'\n"));
        if role != "primary" {
            valid.push_str("independent_of_primary = true\n");
        }
        valid.push_str(&format!("[{role}.authentication]\nmode = 'public'\n"));
    }
    for manifest in [
        valid.replace("oracle.example.invalid", "primary.example.invalid"),
        valid.replace("operator = 'oracle'", "operator = 'primary'"),
        valid.replace("oracle.example.invalid", "primary.example.invalid").replace(
            "mode = 'public'",
            "mode = 'credential'\nsecret_ref = 'OFFLINE_REFERENCE'\nplacement = { kind = 'header', name = 'Authorization' }",
        ),
        valid.replace("schema = 1", "schema = 2"),
        valid.replace("stellar:testnet", "stellar:mainnet"),
        valid.replace("environment = 'offline'", "environment = 'wrong'"),
        valid.replace(
            "pairwise_independent = true",
            "pairwise_independent = false",
        ),
    ] {
        let env = Offline {
            manifest,
            credential_reads: std::cell::Cell::new(0),
        };
        let before = stellar_agent_network::client::constructions_on_this_thread();
        assert!(
            oracle_clients(&env).is_err(),
            "unvalidated manifest was accepted"
        );
        assert_eq!(
            env.credential_reads.get(),
            0,
            "credentials preceded validation"
        );
        assert_eq!(
            stellar_agent_network::client::constructions_on_this_thread(),
            before,
            "clients preceded validation"
        );
    }
    let env = Offline {
        manifest: valid,
        credential_reads: std::cell::Cell::new(0),
    };
    let (primary, oracle) = oracle_clients(&env).unwrap();
    assert_eq!(primary.url(), "https://primary.example.invalid/rpc");
    assert_eq!(oracle.url(), "https://oracle.example.invalid/rpc");
    assert_eq!(env.credential_reads.get(), 0);
}

#[test]
fn role_credentials_use_validated_placement_and_fixed_slots() {
    struct Offline<'a> {
        slot: String,
        value: Option<&'a str>,
        reads: std::cell::Cell<usize>,
    }
    impl providers::Environment for Offline<'_> {
        fn get(&self, name: &str) -> Result<String, std::env::VarError> {
            assert_eq!(
                name, self.slot,
                "credential must come from its role's fixed slot"
            );
            self.reads.set(self.reads.get() + 1);
            self.value
                .map(str::to_owned)
                .ok_or(std::env::VarError::NotPresent)
        }
        fn present(&self, _: &str) -> bool {
            false
        }
    }
    for role in ["primary", "oracle"] {
        let record = providers::Role {
            url: format!("https://{role}.example.invalid/rpc"),
            host: format!("{role}.example.invalid"),
            operator: role.into(),
            independent_of_primary: (role == "oracle").then_some(true),
            authentication: providers::Authentication::Credential {
                secret_ref: format!("OFFLINE_{}", role.to_ascii_uppercase()),
                placement: stellar_agent_core::profile::schema::RpcCredentialPlacement::Header {
                    name: "Authorization".into(),
                },
            },
        };
        for value in [Some("offline-sentinel"), None, Some("unusable\nvalue")] {
            let env = Offline {
                slot: format!(
                    "STELLAR_AGENT_ACCEPTANCE_{}_CREDENTIAL",
                    role.to_ascii_uppercase()
                ),
                value,
                reads: std::cell::Cell::new(0),
            };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                role_client(&env, &record, role)
            }));
            assert_eq!(env.reads.get(), 1);
            if value == Some("offline-sentinel") {
                assert_eq!(result.unwrap().url(), record.url);
            } else {
                assert!(
                    result.is_err(),
                    "missing or unusable credentials must refuse"
                );
            }
        }
    }
}
