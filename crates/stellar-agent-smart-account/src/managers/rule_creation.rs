//! Rule creation with separate operator and single-proposal authority.

use stellar_agent_core::approval::{
    ContextRuleProposalSnapshot, PendingApproval, rule_proposal_digest,
};
use stellar_agent_core::smart_account::rule_id::ContextRuleId;
use stellar_agent_network::signing::Signer;
use stellar_xdr::ScAddress;

use super::rules::{
    ContextRuleDefinition, ContextRuleManager, InstallRuleOutput, SimulateInstallRuleOutput,
    context_rule_definition_from_snapshot, parse_c_strkey_to_smart_account,
};
use crate::error::SaError;

/// Resolved arguments for the existing rule installation engine.
pub struct RuleInstallRequest {
    /// Contract receiving the rule.
    pub smart_account: ScAddress,
    /// Fully resolved rule, including signer and policy bytes.
    pub definition: ContextRuleDefinition,
    /// Existing rules authorizing the installation.
    pub auth_rule_ids: Vec<ContextRuleId>,
    /// Audit correlation for this attempt.
    pub request_id: String,
    /// Operator acknowledgement of mutable referenced contracts.
    pub accept_mutable_verifier: bool,
    /// Operator acknowledgement of unknown referenced code.
    pub accept_unknown_verifier: bool,
}

/// Stored proposal fields used to reconstruct and verify immutable authority.
pub struct RuleProposalIdentity<'a> {
    /// Stored contract address.
    pub smart_account: &'a str,
    /// Stored network passphrase.
    pub passphrase: &'a str,
    /// Stored chain identifier.
    pub chain_id: &'a str,
    /// Chain admitted by the surface.
    pub expected_chain_id: &'a str,
    /// Fully resolved stored definition.
    pub snapshot: &'a ContextRuleProposalSnapshot,
    /// Stored display summary, included in the digest.
    pub summary: &'a str,
    /// Stored digest to compare with the reconstruction.
    pub digest: [u8; 32],
    /// Audit correlation for this attempt.
    pub request_id: String,
}

/// A reconstructed request whose digest agrees with the stored proposal.
pub struct CheckedProposal {
    request: RuleInstallRequest,
    digest: [u8; 32],
}

impl CheckedProposal {
    /// Digest that the dedicated attestation gate must authenticate.
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

/// Locked storage operations. Implementations retain both locks until dropped.
/// Each method performs only its named write; the coordinator orders them.
pub trait RuleProposalSpend {
    /// Surface-specific storage refusal.
    type Error;
    /// Persist both nonce and proposal markers together.
    ///
    /// # Errors
    /// Returns the original storage refusal, including ambiguous writes.
    fn record(&mut self, digest: &[u8; 32]) -> Result<(), Self::Error>;
    /// Persist the immutable consumed tombstone with Unknown outcome.
    ///
    /// # Errors
    /// Returns the original consumption refusal. False never permits install.
    fn consume(&mut self, digest: &[u8; 32]) -> Result<bool, Self::Error>;
}

/// Acquires both stores and revalidates the proposal after local install checks.
/// The returned session retains the spent-coordinate and pending-store locks.
pub type AcquireRuleProposal<'a, E> =
    Box<dyn FnOnce() -> Result<Box<dyn RuleProposalSpend<Error = E> + Send + 'a>, E> + Send + 'a>;

/// A single-use request minted only after both durable writes succeed.
struct SpentProposal {
    request: RuleInstallRequest,
}

/// An admitted stage of rule creation. Proposal verification precedes surface
/// attestation, audit draining and signer acquisition; Commit follows them.
pub enum RuleCreation<'a, E> {
    /// Check stored identity without consulting mutable metadata.
    Check(RuleProposalIdentity<'a>),
    /// Simulate without signing, then persist exactly one resolved proposal.
    Propose {
        /// Existing rule manager.
        manager: &'a ContextRuleManager,
        /// Resolved arguments.
        request: RuleInstallRequest,
        /// Fee-paying account for unsigned simulation.
        source: &'a str,
        /// Storage adapter invoked only after successful simulation.
        persist: Box<dyn FnOnce() -> Result<PendingApproval, E> + Send + 'a>,
    },
    /// Explicit operator authority, without proposal storage.
    Operator {
        /// Existing rule manager, retaining failure audit semantics.
        manager: &'a ContextRuleManager,
        /// Operator-selected arguments.
        request: RuleInstallRequest,
        /// Admitted operator signer.
        signer: &'a (dyn Signer + Send + Sync),
    },
    /// Attested proposal authority, spent before the installation attempt.
    Commit {
        /// Existing rule manager.
        manager: &'a ContextRuleManager,
        /// Checked proposal authenticated by the surface's dedicated gate.
        checked: CheckedProposal,
        /// Enrolled signer acquired after consent drains.
        signer: &'a (dyn Signer + Send + Sync),
        /// Acquire spent before pending, then revalidate current proposal authority.
        acquire: AcquireRuleProposal<'a, E>,
    },
}

/// Successful result of the selected stage.
pub enum RuleCreationOutput {
    /// Reconstructed, digest-checked proposal for attestation.
    Checked(CheckedProposal),
    /// Unsigned simulation and its durably stored proposal.
    Proposed(SimulateInstallRuleOutput, Box<PendingApproval>),
    /// Existing manager's installation output.
    Installed(InstallRuleOutput),
}

/// Workflow refusals retain the surface's original storage and engine errors.
pub enum RuleCreationError<E> {
    /// Stored identity does not describe the admitted proposal.
    Divergence(String),
    /// Original manager error.
    Manager(SaError),
    /// Original storage error, without a rollback assumption.
    Storage(E),
    /// Consumption returned false; installation is forbidden.
    NotConsumed,
}

/// Coordinates reconstruction, simulation/persistence, or authorized install.
/// Both locks are dropped before the installation future is entered. Operator
/// installs retain the engine's own preflight and failure-audit behavior.
///
/// # Errors
/// Returns identity divergence, local/installation refusal, or a storage error.
/// A post-spend error never refunds proposal authority.
pub async fn coordinate_rule_creation<E>(
    step: RuleCreation<'_, E>,
) -> Result<RuleCreationOutput, RuleCreationError<E>> {
    use RuleCreationError::{Divergence, Manager, NotConsumed, Storage};
    let (manager, request, signer) = match step {
        RuleCreation::Check(identity) => {
            if identity.chain_id != identity.expected_chain_id {
                return Err(Divergence(
                    "pending approval was proposed for a different chain_id".into(),
                ));
            }
            let smart_account = parse_c_strkey_to_smart_account(identity.smart_account)
                .map_err(|e| Divergence(format!("stored smart_account invalid: {e}")))?;
            let definition = context_rule_definition_from_snapshot(identity.snapshot)
                .map_err(|e| Divergence(format!("snapshot reconstruction failed: {e}")))?;
            let digest = rule_proposal_digest(
                identity.smart_account,
                identity.passphrase,
                identity.chain_id,
                identity.snapshot,
                identity.summary,
            );
            if digest != identity.digest {
                return Err(Divergence(
                    "recomputed digest does not match the entry's own recorded proposal_sha256"
                        .into(),
                ));
            }
            return Ok(RuleCreationOutput::Checked(CheckedProposal {
                digest,
                request: RuleInstallRequest {
                    smart_account,
                    definition,
                    auth_rule_ids: identity
                        .snapshot
                        .auth_rule_ids
                        .iter()
                        .map(|id| ContextRuleId::new(*id))
                        .collect(),
                    request_id: identity.request_id,
                    accept_mutable_verifier: identity.snapshot.accept_mutable_verifier,
                    accept_unknown_verifier: identity.snapshot.accept_unknown_verifier,
                },
            }));
        }
        RuleCreation::Propose {
            manager,
            request,
            source,
            persist,
        } => {
            let simulation = manager
                .simulate_install_rule(
                    request.smart_account,
                    request.definition,
                    source,
                    request.accept_mutable_verifier,
                    request.accept_unknown_verifier,
                    request.request_id,
                )
                .await
                .map_err(Manager)?;
            return Ok(RuleCreationOutput::Proposed(
                simulation,
                Box::new(persist().map_err(Storage)?),
            ));
        }
        RuleCreation::Operator {
            manager,
            request,
            signer,
        } => (manager, request, signer),
        RuleCreation::Commit {
            manager,
            checked,
            signer,
            acquire,
        } => {
            let request = &checked.request;
            manager
                .check_install_rule_local(
                    &request.smart_account,
                    &request.definition,
                    &request.auth_rule_ids,
                    &request.request_id,
                )
                .map_err(Manager)?;
            let mut store = acquire().map_err(Storage)?;
            store.record(&checked.digest).map_err(Storage)?;
            if !store.consume(&checked.digest).map_err(Storage)? {
                return Err(NotConsumed);
            }
            let spent = SpentProposal {
                request: checked.request,
            };
            drop(store);
            (manager, spent.request, signer)
        }
    };
    #[cfg(any(test, feature = "test-helpers"))]
    INSTALL_OBSERVER.with(|observer| {
        if let Some(observer) = observer.borrow().as_ref() {
            observer(&request);
        }
    });
    manager
        .install_rule(
            request.smart_account,
            request.definition,
            request.auth_rule_ids,
            signer,
            None,
            request.request_id,
            request.accept_mutable_verifier,
            request.accept_unknown_verifier,
        )
        .await
        .map(RuleCreationOutput::Installed)
        .map_err(Manager)
}

#[cfg(any(test, feature = "test-helpers"))]
type InstallObserver = Box<dyn Fn(&RuleInstallRequest)>;

#[cfg(any(test, feature = "test-helpers"))]
thread_local! {
    static INSTALL_OBSERVER: std::cell::RefCell<Option<InstallObserver>> = const { std::cell::RefCell::new(None) };
}

/// Observes the next engine handoffs on the current test thread without
/// changing admission, validation, storage or engine execution.
#[cfg(any(test, feature = "test-helpers"))]
#[doc(hidden)]
pub fn observe_rule_install_for_test(observer: Option<InstallObserver>) {
    INSTALL_OBSERVER.with(|slot| *slot.borrow_mut() = observer);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use std::sync::{Arc, Mutex};
    use stellar_agent_core::approval::{RuleProposalContextType, RuleProposalSigner};

    const ACCOUNT: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
    const SIGNER: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    const PASSPHRASE: &str = "Test SDF Network ; September 2015";

    fn snapshot() -> ContextRuleProposalSnapshot {
        ContextRuleProposalSnapshot::new(
            RuleProposalContextType::Default,
            "daily".into(),
            Some(1234),
            vec![RuleProposalSigner::delegated(SIGNER.into(), true)],
            vec![],
            vec![0, 7],
            true,
            false,
        )
    }

    fn identity(snapshot: &ContextRuleProposalSnapshot) -> RuleProposalIdentity<'_> {
        RuleProposalIdentity {
            smart_account: ACCOUNT,
            passphrase: PASSPHRASE,
            chain_id: "stellar:testnet",
            expected_chain_id: "stellar:testnet",
            snapshot,
            summary: "resolved rule",
            digest: rule_proposal_digest(
                ACCOUNT,
                PASSPHRASE,
                "stellar:testnet",
                snapshot,
                "resolved rule",
            ),
            request_id: "request-correlation".into(),
        }
    }

    async fn checked(snapshot: &ContextRuleProposalSnapshot) -> CheckedProposal {
        match coordinate_rule_creation::<&str>(RuleCreation::Check(identity(snapshot))).await {
            Ok(RuleCreationOutput::Checked(checked)) => checked,
            _ => panic!("valid stored proposal must reconstruct"),
        }
    }

    #[tokio::test]
    async fn rule_proposal_round_trip_binds_install_request() {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use stellar_agent_core::approval::RuleProposalPolicy;
        use stellar_xdr::{Limits, ScVal, WriteXdr};

        for context in [
            RuleProposalContextType::Default,
            RuleProposalContextType::CallContract {
                contract: ACCOUNT.into(),
            },
            RuleProposalContextType::CreateContract {
                wasm_hash_hex: "42".repeat(32),
            },
        ] {
            for mutable in [false, true] {
                for unknown in [false, true] {
                    for (valid_until, policies) in [
                        (Some(1234), vec![]),
                        (None, vec![]),
                        (
                            Some(1234),
                            vec![RuleProposalPolicy::new(
                                ACCOUNT.into(),
                                URL_SAFE_NO_PAD
                                    .encode(ScVal::U32(7).to_xdr(Limits::none()).unwrap()),
                            )],
                        ),
                        (
                            None,
                            vec![RuleProposalPolicy::new(
                                ACCOUNT.into(),
                                URL_SAFE_NO_PAD
                                    .encode(ScVal::U32(9).to_xdr(Limits::none()).unwrap()),
                            )],
                        ),
                    ] {
                        let mut snapshot = snapshot();
                        snapshot.valid_until = valid_until;
                        snapshot.policies = policies;
                        snapshot.context_type = context.clone();
                        snapshot.accept_mutable_verifier = mutable;
                        snapshot.accept_unknown_verifier = unknown;
                        snapshot
                            .signers
                            .push(RuleProposalSigner::delegated(ACCOUNT.into(), false));
                        snapshot.signers.push(RuleProposalSigner::external(
                            ACCOUNT.into(),
                            vec![4; 81],
                            false,
                        ));
                        let checked = checked(&snapshot).await;
                        let expected = context_rule_definition_from_snapshot(&snapshot).unwrap();
                        assert_eq!(checked.digest(), &identity(&snapshot).digest);
                        assert_eq!(
                            checked.request.smart_account,
                            parse_c_strkey_to_smart_account(ACCOUNT).unwrap()
                        );
                        assert_eq!(
                            super::super::rules::build_add_context_rule_args_for_test(
                                &checked.request.definition
                            )
                            .unwrap(),
                            super::super::rules::build_add_context_rule_args_for_test(&expected)
                                .unwrap()
                        );
                        assert_eq!(
                            checked.request.auth_rule_ids,
                            vec![ContextRuleId::new(0), ContextRuleId::new(7)]
                        );
                        assert_eq!(checked.request.request_id, "request-correlation");
                        assert_eq!(checked.request.accept_mutable_verifier, mutable);
                        assert_eq!(checked.request.accept_unknown_verifier, unknown);
                        assert_eq!(checked.request.definition.valid_until, valid_until);
                        assert_eq!(
                            checked.request.definition.policies.len(),
                            snapshot.policies.len()
                        );
                        if let Some(policy) = checked.request.definition.policies.first() {
                            assert_eq!(
                                policy.policy_address,
                                parse_c_strkey_to_smart_account(ACCOUNT).unwrap()
                            );
                            assert_eq!(
                                policy.params,
                                ScVal::U32(if valid_until.is_some() { 7 } else { 9 })
                            );
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn rule_proposal_chain_divergence() {
        let snapshot = snapshot();
        let mut identity = identity(&snapshot);
        identity.expected_chain_id = "stellar:mainnet";
        assert!(
            matches!(coordinate_rule_creation::<&str>(RuleCreation::Check(identity)).await,
            Err(RuleCreationError::Divergence(message)) if message == "pending approval was proposed for a different chain_id")
        );
    }

    #[tokio::test]
    async fn rule_proposal_failure_creates_no_authority() {
        let manager = ContextRuleManager::new(super::super::rules::ContextRuleManagerConfig::new(
            "http://127.0.0.1:1".into(),
            stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE.into(),
            std::time::Duration::from_millis(10),
            "stellar:mainnet".into(),
        ))
        .unwrap();
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let result = coordinate_rule_creation(RuleCreation::Propose {
            manager: &manager,
            source: SIGNER,
            request: RuleInstallRequest {
                smart_account: parse_c_strkey_to_smart_account(ACCOUNT).unwrap(),
                definition: context_rule_definition_from_snapshot(&snapshot()).unwrap(),
                auth_rule_ids: vec![ContextRuleId::new(0)],
                request_id: "proposal".into(),
                accept_mutable_verifier: false,
                accept_unknown_verifier: false,
            },
            persist: Box::new(|| {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err("unexpected persistence")
            }),
        })
        .await;
        assert!(matches!(
            result,
            Err(RuleCreationError::Manager(SaError::MainnetWriteForbidden))
        ));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn checked_proposal_preserves_target() {
        assert_eq!(
            checked(&snapshot()).await.request.smart_account,
            parse_c_strkey_to_smart_account(ACCOUNT).unwrap()
        );
    }
    #[tokio::test]
    async fn checked_proposal_preserves_definition() {
        let snapshot = snapshot();
        let actual = checked(&snapshot).await;
        assert_eq!(
            super::super::rules::build_add_context_rule_args_for_test(&actual.request.definition)
                .unwrap(),
            super::super::rules::build_add_context_rule_args_for_test(
                &context_rule_definition_from_snapshot(&snapshot).unwrap()
            )
            .unwrap()
        );
    }
    #[tokio::test]
    async fn checked_proposal_preserves_digest() {
        let snapshot = snapshot();
        assert_eq!(
            checked(&snapshot).await.digest(),
            &identity(&snapshot).digest
        );
    }
    #[tokio::test]
    async fn checked_proposal_preserves_authorization_ids() {
        assert_eq!(
            checked(&snapshot()).await.request.auth_rule_ids,
            vec![ContextRuleId::new(0), ContextRuleId::new(7)]
        );
    }
    #[tokio::test]
    async fn checked_proposal_preserves_correlation() {
        assert_eq!(
            checked(&snapshot()).await.request.request_id,
            "request-correlation"
        );
    }
    #[tokio::test]
    async fn checked_proposal_preserves_mutable_override() {
        assert!(checked(&snapshot()).await.request.accept_mutable_verifier);
    }
    #[tokio::test]
    async fn checked_proposal_preserves_unknown_override() {
        assert!(!checked(&snapshot()).await.request.accept_unknown_verifier);
    }

    #[tokio::test]
    async fn rule_proposal_address_divergence() {
        let snapshot = snapshot();
        let mut identity = identity(&snapshot);
        identity.smart_account = "invalid";
        assert!(
            matches!(coordinate_rule_creation::<&str>(RuleCreation::Check(identity)).await,
            Err(RuleCreationError::Divergence(message)) if message.starts_with("stored smart_account invalid:"))
        );
    }

    #[tokio::test]
    async fn rule_proposal_definition_divergence() {
        let mut snapshot = snapshot();
        snapshot.signers.push(snapshot.signers[0].clone());
        assert!(
            matches!(coordinate_rule_creation::<&str>(RuleCreation::Check(identity(&snapshot))).await,
            Err(RuleCreationError::Divergence(message)) if message.starts_with("snapshot reconstruction failed:"))
        );
    }

    #[tokio::test]
    async fn rule_proposal_digest_divergence() {
        let snapshot = snapshot();
        let mut identity = identity(&snapshot);
        identity.digest = [0; 32];
        assert!(
            matches!(coordinate_rule_creation::<&str>(RuleCreation::Check(identity)).await,
            Err(RuleCreationError::Divergence(message)) if message.starts_with("recomputed digest does not match"))
        );
    }

    fn manager(dir: &std::path::Path) -> ContextRuleManager {
        let path = dir.join("audit.jsonl");
        let writer = Arc::new(Mutex::new(
            stellar_agent_core::audit_log::writer::AuditWriter::open(path.clone(), None).unwrap(),
        ));
        let timeout = std::time::Duration::from_millis(10);
        let signers = crate::test_helpers::signers_manager_for_tests(
            "http://127.0.0.1:1",
            "http://127.0.0.2:1",
            writer.clone(),
            path,
            timeout,
        );
        crate::test_helpers::rule_manager_for_tests(
            "http://127.0.0.1:1",
            Some("http://127.0.0.2:1"),
            signers,
            writer,
            timeout,
        )
    }

    struct Spend {
        trace: Arc<Mutex<Vec<&'static str>>>,
        digest: [u8; 32],
        record: Result<(), &'static str>,
        consume: Result<bool, &'static str>,
    }
    impl RuleProposalSpend for Spend {
        type Error = &'static str;
        fn record(&mut self, digest: &[u8; 32]) -> Result<(), Self::Error> {
            assert_eq!(digest, &self.digest);
            self.trace.lock().unwrap().push("record");
            self.record
        }
        fn consume(&mut self, digest: &[u8; 32]) -> Result<bool, Self::Error> {
            assert_eq!(digest, &self.digest);
            self.trace.lock().unwrap().push("consume");
            self.consume
        }
    }
    impl Drop for Spend {
        fn drop(&mut self) {
            self.trace.lock().unwrap().push("release");
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn rule_creation_workflow_preserves_surface_trace() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let manager = manager(sandbox.path());
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x71; 32]);
        for (record, consume, expected) in [
            (Err("marker"), Ok(true), vec!["record", "release"]),
            (
                Ok(()),
                Err("tombstone"),
                vec!["record", "consume", "release"],
            ),
            (Ok(()), Ok(false), vec!["record", "consume", "release"]),
        ] {
            let mut snapshot = snapshot();
            snapshot.auth_rule_ids = vec![0];
            let checked = checked(&snapshot).await;
            let trace = Arc::new(Mutex::new(Vec::new()));
            let store = Box::new(Spend {
                trace: trace.clone(),
                digest: *checked.digest(),
                record,
                consume,
            });
            let result = coordinate_rule_creation(RuleCreation::Commit {
                manager: &manager,
                checked,
                signer: &signer,
                acquire: Box::new(move || Ok(store)),
            })
            .await;
            match (record, consume, result) {
                (Err(expected), _, Err(RuleCreationError::Storage(actual)))
                | (Ok(()), Err(expected), Err(RuleCreationError::Storage(actual))) => {
                    assert_eq!(actual, expected)
                }
                (Ok(()), Ok(false), Err(RuleCreationError::NotConsumed)) => {}
                _ => panic!("storage refusal must prevent installation"),
            }
            assert_eq!(*trace.lock().unwrap(), expected);
            assert_eq!(signer.key_accesses(), 0);
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn rule_creation_preflight_precedes_spend() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let manager = manager(sandbox.path());
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x71; 32]);
        let mut snapshot = snapshot();
        snapshot.auth_rule_ids = vec![7];
        let checked = checked(&snapshot).await;
        let trace = Arc::new(Mutex::new(Vec::new()));
        let store = Box::new(Spend {
            trace: trace.clone(),
            digest: *checked.digest(),
            record: Ok(()),
            consume: Ok(true),
        });
        let acquisitions = trace.clone();
        let result = coordinate_rule_creation(RuleCreation::Commit {
            manager: &manager,
            checked,
            signer: &signer,
            acquire: Box::new(move || {
                acquisitions.lock().unwrap().push("acquire");
                Ok(store)
            }),
        })
        .await;
        assert!(matches!(
            result,
            Err(RuleCreationError::Manager(
                SaError::SignerSetMissingBaseline { .. }
            ))
        ));
        assert_eq!(*trace.lock().unwrap(), vec!["release"]);
        assert_eq!(signer.key_accesses(), 0);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn rule_creation_acquisition_failure_prevents_install() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let manager = manager(sandbox.path());
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x71; 32]);
        let mut snapshot = snapshot();
        snapshot.auth_rule_ids = vec![0];
        let checked = checked(&snapshot).await;
        let result = coordinate_rule_creation(RuleCreation::Commit {
            manager: &manager,
            checked,
            signer: &signer,
            acquire: Box::new(|| Err("current approval refused")),
        })
        .await;
        assert!(matches!(
            result,
            Err(RuleCreationError::Storage("current approval refused"))
        ));
        assert_eq!(signer.key_accesses(), 0);
    }

    struct PausedSigner {
        trace: Arc<Mutex<Vec<&'static str>>>,
        expected: Vec<&'static str>,
    }

    #[async_trait::async_trait]
    impl Signer for PausedSigner {
        async fn public_key(
            &self,
        ) -> Result<stellar_strkey::ed25519::PublicKey, stellar_agent_core::WalletError> {
            {
                let mut trace = self.trace.lock().unwrap();
                assert_eq!(
                    *trace, self.expected,
                    "installation starts only after authority and lock release"
                );
                trace.push("install");
            }
            std::future::pending().await
        }
        async fn sign_tx_payload(
            &self,
            _: &stellar_agent_network::signing::TxSigningPayload,
        ) -> Result<[u8; 64], stellar_agent_core::WalletError> {
            panic!("handoff must pause before signing")
        }
        async fn sign_auth_digest(
            &self,
            _: &stellar_agent_network::signing::SmartAccountAuthDigest,
        ) -> Result<[u8; 64], stellar_agent_core::WalletError> {
            panic!("handoff must pause before signing")
        }
        async fn sign_soroban_address_auth_payload(
            &self,
            _: &stellar_agent_network::signing::SorobanAuthPayload,
        ) -> Result<[u8; 64], stellar_agent_core::WalletError> {
            panic!("handoff must pause before signing")
        }
        async fn sign_message(
            &self,
            _: &stellar_agent_network::signing::MessagePayload,
        ) -> Result<[u8; 64], stellar_agent_core::WalletError> {
            panic!("handoff must pause before signing")
        }
        async fn sign_webauthn_assertion(
            &self,
            _: &stellar_agent_network::signing::SmartAccountAuthDigest,
            _: &[u8],
        ) -> Result<
            stellar_agent_network::signing::WebAuthnAssertion,
            stellar_agent_core::WalletError,
        > {
            panic!("handoff must pause before signing")
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn rule_creation_authority_is_surface_specific() {
        use std::future::Future as _;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let manager = manager(sandbox.path());
        for proposal in [false, true] {
            let trace = Arc::new(Mutex::new(Vec::new()));
            let expected = if proposal {
                vec!["record", "consume", "release"]
            } else {
                vec![]
            };
            let signer = PausedSigner {
                trace: trace.clone(),
                expected: expected.clone(),
            };
            let mut snapshot = snapshot();
            snapshot.auth_rule_ids = vec![0];
            let checked = checked(&snapshot).await;
            let step = if proposal {
                let store = Box::new(Spend {
                    trace: trace.clone(),
                    digest: *checked.digest(),
                    record: Ok(()),
                    consume: Ok(true),
                });
                RuleCreation::Commit {
                    manager: &manager,
                    checked,
                    signer: &signer,
                    acquire: Box::new(move || Ok(store)),
                }
            } else {
                RuleCreation::Operator {
                    manager: &manager,
                    request: checked.request,
                    signer: &signer,
                }
            };
            let mut future = Box::pin(coordinate_rule_creation(step));
            std::future::poll_fn(|cx| {
                assert!(future.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            let mut expected = expected;
            expected.push("install");
            assert_eq!(*trace.lock().unwrap(), expected);
            drop(future);
            assert_eq!(
                *trace.lock().unwrap(),
                expected,
                "cancellation does not refund spending"
            );
        }
    }
}
