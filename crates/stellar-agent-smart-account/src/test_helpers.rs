//! Manager builders for tests and live acceptance suites.
//!
//! A [`ContextRuleManager`] under test shares one audit writer with its
//! [`SignersManager`], as production does: the CLI and MCP builders wire the
//! same `Arc<Mutex<AuditWriter>>` into both. A rule's install rows, its
//! override and pin rows and its signer-set state rows therefore land in one
//! log, and a later signer verb reads the baseline the install recorded.
//!
//! The builders target the Stellar testnet passphrase and the
//! `stellar:testnet` chain id under the profile label `test-profile`.
//! Offline signing tests install the mock keyring under their shared serial lock.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
use tempfile::TempDir;

use crate::SaError;
use crate::managers::auth_entry::PreSubmitBudget;
use crate::managers::rules::{ContextRuleManager, ContextRuleManagerConfig};
use crate::managers::signers::{RuleLockGuard, SignersManager, SignersManagerConfig};

/// The chain id the builders configure.
const TEST_CHAIN_ID: &str = "stellar:testnet";

/// The profile label the builders configure.
const TEST_PROFILE: &str = "test-profile";

/// Returns the refusal from the simulation that checked the signed authorization.
///
/// # Panics
///
/// Panics if the request lacks an expiration ledger, an envelope was sent,
/// or the inner error belongs to another phase.
#[must_use]
#[allow(clippy::panic, reason = "acceptance test assertion")]
pub fn signed_simulation_refusal(error: &SaError) -> &str {
    let Some(request) = error.signed_request() else {
        panic!("expected a signed simulation: {error:?}");
    };
    assert!(request.ledger.is_some());
    assert_eq!(request.envelope_hash, None);
    let SaError::DeploymentFailed {
        phase: "simulate",
        redacted_reason,
    } = error.inner()
    else {
        panic!("expected a simulation refusal: {error:?}");
    };
    redacted_reason
}

/// Checks the spending policy's refusal of an over-limit signed invocation.
///
/// # Panics
///
/// Panics if the simulation reports another refusal or omits the policy code.
pub fn assert_spending_limit_exceeded(error: &SaError) {
    let redacted_reason = signed_simulation_refusal(error);
    assert!(
        redacted_reason.contains("[OZ:SpendingLimitExceeded]"),
        "expected SpendingLimitExceeded (3221); got: {redacted_reason}"
    );
    assert!(
        !redacted_reason.contains("[OZ:NotAllowed]"),
        "must not be misclassified as NotAllowed (3223): {redacted_reason}"
    );
}

/// Builds a [`SignersManager`] over `primary_rpc_url` and `secondary_rpc_url`
/// that writes to `audit_writer`, whose log file is `audit_log_path`.
///
/// # Panics
///
/// Panics when [`SignersManager::new`] refuses the configuration, which only
/// happens for an RPC URL the test supplied that does not parse.
#[must_use]
#[allow(
    clippy::expect_used,
    reason = "a test builder: a URL the test supplies that does not parse is a test bug"
)]
pub fn signers_manager_for_tests(
    primary_rpc_url: &str,
    secondary_rpc_url: &str,
    audit_writer: Arc<Mutex<AuditWriter>>,
    audit_log_path: PathBuf,
    timeout: Duration,
) -> Arc<SignersManager> {
    let config = SignersManagerConfig::new(
        primary_rpc_url.to_owned(),
        secondary_rpc_url.to_owned(),
        audit_writer,
        audit_log_path,
        TESTNET_PASSPHRASE.to_owned(),
        TEST_PROFILE.to_owned(),
        timeout,
        TEST_CHAIN_ID.to_owned(),
    );
    let config = config
        .with_intent_admission(crate::signing::intent_test_helpers::shared_no_value_admission());
    Arc::new(SignersManager::new(config).expect("SignersManager::new accepts the test URLs"))
}

/// Builds the [`ContextRuleManagerConfig`] of a rule manager over
/// `primary_rpc_url` (and `secondary_rpc_url` when given) with
/// `signers_manager` and `audit_writer`.
///
/// Pass the writer `signers_manager` writes to. A suite that needs another
/// setting, such as a session-rule horizon cap, adds it to the returned
/// config before building the manager.
#[must_use]
pub fn rule_manager_config_for_tests(
    primary_rpc_url: &str,
    secondary_rpc_url: Option<&str>,
    signers_manager: Arc<SignersManager>,
    audit_writer: Arc<Mutex<AuditWriter>>,
    timeout: Duration,
) -> ContextRuleManagerConfig {
    let config = ContextRuleManagerConfig::new(
        primary_rpc_url.to_owned(),
        TESTNET_PASSPHRASE.to_owned(),
        timeout,
        TEST_CHAIN_ID.to_owned(),
    )
    .with_intent_admission(crate::signing::intent_test_helpers::shared_no_value_admission())
    .with_signers_manager(signers_manager)
    .with_audit_writer(audit_writer);
    match secondary_rpc_url {
        Some(url) => config.with_secondary_rpc_url(url.to_owned()),
        None => config,
    }
}

/// Builds a [`ContextRuleManager`] and its [`SignersManager`] over one new
/// audit log in a temporary directory, as production wires them.
///
/// Both managers use `primary_rpc_url` and `secondary_rpc_url`, the second as
/// the ledger witness of a signing verb. Returns the two managers, the audit
/// log's path and the directory that holds it, which the caller keeps for as
/// long as it uses the managers.
///
/// # Panics
///
/// Panics when the temporary directory or the audit log cannot be created,
/// or when a manager refuses an RPC URL the test supplied.
#[must_use]
#[allow(
    clippy::expect_used,
    reason = "a test builder: a temporary audit log that cannot be created is an environment \
              failure the test cannot recover from"
)]
pub fn managers_for_tests(
    primary_rpc_url: &str,
    secondary_rpc_url: &str,
    timeout: Duration,
) -> (ContextRuleManager, Arc<SignersManager>, PathBuf, TempDir) {
    let dir = tempfile::tempdir().expect("a temporary directory for the audit log");
    let audit_log_path = dir.path().join("audit.jsonl");
    let audit_writer = Arc::new(Mutex::new(
        AuditWriter::open(audit_log_path.clone(), None).expect("the temporary audit log opens"),
    ));
    let signers_manager = signers_manager_for_tests(
        primary_rpc_url,
        secondary_rpc_url,
        Arc::clone(&audit_writer),
        audit_log_path.clone(),
        timeout,
    );
    let rule_manager = rule_manager_for_tests(
        primary_rpc_url,
        Some(secondary_rpc_url),
        Arc::clone(&signers_manager),
        audit_writer,
        timeout,
    );
    (rule_manager, signers_manager, audit_log_path, dir)
}

/// Builds a [`ContextRuleManager`] from [`rule_manager_config_for_tests`].
///
/// # Panics
///
/// Panics when [`ContextRuleManager::new`] refuses the configuration, which
/// only happens for an RPC URL the test supplied that does not parse.
#[must_use]
#[allow(
    clippy::expect_used,
    reason = "a test builder: a URL the test supplies that does not parse is a test bug"
)]
pub fn rule_manager_for_tests(
    primary_rpc_url: &str,
    secondary_rpc_url: Option<&str>,
    signers_manager: Arc<SignersManager>,
    audit_writer: Arc<Mutex<AuditWriter>>,
    timeout: Duration,
) -> ContextRuleManager {
    ContextRuleManager::new(rule_manager_config_for_tests(
        primary_rpc_url,
        secondary_rpc_url,
        signers_manager,
        audit_writer,
        timeout,
    ))
    .expect("ContextRuleManager::new accepts the test URLs")
}

/// A held lock on one rule of one smart account, from [`hold_rule_lock`].
///
/// The lock is held until the value is dropped, so a test can hold a rule's
/// lock without a verb in flight.
pub struct HeldRuleLock(RuleLockGuard);

impl std::fmt::Debug for HeldRuleLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldRuleLock")
            .field("rule_id", &self.0.rule_id())
            .field("smart_account", &self.0.smart_account_redacted())
            .finish()
    }
}

/// Acquires the lock `manager` takes for rule `rule_id` of the smart account
/// `smart_account_strkey`, waiting at most `budget`, and holds it in the
/// returned value.
///
/// # Errors
///
/// [`SaError::AuthEntryConstructionFailed`] at stage `rule_lock` when the
/// lock is not acquired within `budget`.
pub async fn hold_rule_lock(
    manager: &SignersManager,
    smart_account_strkey: &str,
    rule_id: u32,
    budget: Duration,
) -> Result<HeldRuleLock, SaError> {
    manager
        .acquire_rule_lock(smart_account_strkey, rule_id, PreSubmitBudget::new(budget))
        .await
        .map(HeldRuleLock)
}

/// Encodes the controller event that the wallet looks for after confirmation.
///
/// # Panics
///
/// Panics for invalid fixture addresses, symbols or XDR.
#[allow(clippy::expect_used, reason = "invalid event fixtures fail the test")]
pub fn timelock_event_b64(
    contract: &str,
    topic: &str,
    operation_id: &crate::timelock::TimelockOperationId,
) -> String {
    use stellar_xdr::{
        ContractEvent, ContractEventBody, ContractEventType, ContractEventV0, ContractId,
        ExtensionPoint, Hash, Limits, ScBytes, ScSymbol, ScVal, WriteXdr,
    };
    let contract = stellar_strkey::Contract::from_string(contract).expect("strkey");
    ContractEvent {
        ext: ExtensionPoint::V0,
        contract_id: Some(ContractId(Hash(contract.0))),
        type_: ContractEventType::Contract,
        body: ContractEventBody::V0(ContractEventV0 {
            topics: vec![
                ScVal::Symbol(ScSymbol(topic.try_into().expect("symbol"))),
                ScVal::Bytes(ScBytes(
                    operation_id
                        .as_bytes()
                        .to_vec()
                        .try_into()
                        .expect("32 bytes"),
                )),
            ]
            .try_into()
            .expect("topics"),
            data: ScVal::Void,
        }),
    }
    .to_xdr_base64(Limits::none())
    .expect("event XDR")
}
