use stellar_agent_approval_ui::decision::{ConsentRecording, ConsentRowSource, VerifiedConsent};
use stellar_agent_core::approval::{PendingApproval, witness::ApprovedKind};
use stellar_agent_core::error::{ApprovalFailure, WalletError};
use stellar_agent_core::profile::Profile;
use stellar_agent_network::operation_entry::operation_refusal;
use stellar_agent_network::policy_state::{ApprovalState, ApprovalStatus, PersistedWindowStore};

/// Reads durable origin and revocation as the CLI's consent recorder does.
/// These ordinary testnet fixtures never record protected consent.
pub struct TestConsents {
    store: PersistedWindowStore,
    profile: Profile,
}

impl TestConsents {
    pub fn new(name: &str, profile: &Profile) -> Self {
        Self {
            store: PersistedWindowStore::for_profile(name),
            profile: profile.clone(),
        }
    }
}

impl ConsentRecording for TestConsents {
    fn mark_inbox(
        &self,
        views: &mut [stellar_agent_core::approval::PendingApprovalView],
    ) -> Result<(), WalletError> {
        stellar_agent_network::policy_state::ApprovalStatus::new(&self.store, &self.profile)
            .inbox_states(views)
            .map(drop)
            .map_err(stellar_agent_network::operation_entry::operation_refusal)
    }

    fn has_protected_origin(&self, nonce: &str) -> Result<bool, WalletError> {
        ApprovalStatus::new(&self.store, &self.profile)
            .states_by_nonce()
            .map(|states| states.contains_key(nonce))
            .map_err(operation_refusal)
    }

    fn check_revocation(&self, nonce: &str) -> Result<(), WalletError> {
        let view = ApprovalStatus::new(&self.store, &self.profile)
            .find_by_nonce(nonce)
            .map_err(operation_refusal)?;
        if view.is_some_and(|view| view.record.state == ApprovalState::Revoked) {
            return Err(WalletError::Approval(ApprovalFailure::revoked()));
        }
        Ok(())
    }

    fn precheck(
        &self,
        _: &PendingApproval,
    ) -> Result<Option<stellar_agent_core::audit_log::EvidenceReservation>, WalletError> {
        panic!("ordinary testnet consent does not precheck protected records")
    }

    fn publishes(&self, _: ApprovedKind) -> bool {
        false
    }

    fn complete(&self, _: VerifiedConsent, _: ConsentRowSource) -> Result<(), WalletError> {
        panic!("ordinary testnet consent does not complete protected records")
    }
}
