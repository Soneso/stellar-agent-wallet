//! Shared binding and operator-visible context for approvals.

use super::AttestationBinding;
use crate::profile::schema::Profile;

/// The profile identity rendered and bound by an approving process.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ApprovalContext {
    requirements: crate::profile::ProtectionRequirements,
    /// Approval store file stem.
    pub profile_name: String,
    /// CAIP-2 chain id of the environment-merged profile.
    pub chain_id: String,
    /// RPC authority with credentials and URL paths redacted.
    pub endpoint_host: String,
    /// Enrolled signer account, absent for the enrollment placeholder.
    pub signer_account: Option<String>,
}

impl ApprovalContext {
    /// Builds the rendering context and binding from the selected profile.
    #[must_use]
    pub fn from_profile(profile_name: &str, profile: &Profile) -> Self {
        Self {
            requirements: profile.protection_requirements(),
            profile_name: profile_name.to_owned(),
            chain_id: profile.chain_id.caip2_str().to_owned(),
            endpoint_host: crate::redact::redact_url_authority(&profile.rpc_url),
            signer_account: (!profile.mcp_signer_default.is_signer_placeholder())
                .then(|| profile.mcp_signer_default.account.clone()),
        }
    }

    /// Effective requirements of the selected profile, independent of display fields.
    #[must_use]
    pub fn requirements(&self) -> crate::profile::ProtectionRequirements {
        self.requirements
    }

    /// Checks mutable display identity before using it for consent.
    ///
    /// # Errors
    /// Returns `approval.binding_mismatch` if the displayed chain changed.
    pub fn check_binding(&self) -> Result<(), crate::WalletError> {
        if self.chain_id != self.requirements.chain().caip2_str() {
            return Err(crate::WalletError::Approval(
                crate::ApprovalFailure::BindingMismatch {
                    detail: "the approval context differs from its profile chain".to_owned(),
                },
            ));
        }
        Ok(())
    }

    /// Checks current protected authority against the selected profile scope.
    ///
    /// # Errors
    /// Returns binding or policy-unavailable refusals before consent effects.
    pub fn check_policy(
        &self,
        current: &super::CurrentPresencePolicy,
    ) -> Result<(), crate::WalletError> {
        self.check_binding()?;
        if !self.requirements.is_protected()
            || current.profile().protection_requirements() != self.requirements
            || current.policy().checked_requirements() != Some(self.requirements)
            || current
                .policy()
                .protections()
                .is_none_or(|body| body.profile != self.profile_name)
        {
            return Err(crate::WalletError::Approval(
                crate::ApprovalFailure::PresencePolicyUnavailable,
            ));
        }
        Ok(())
    }

    /// The binding of the attestation preimage, with the chain of the
    /// requirements rather than the displayed one.
    #[must_use]
    pub fn binding(&self) -> AttestationBinding<'_> {
        AttestationBinding::for_requirements(&self.profile_name, self.requirements)
    }
}

/// What the owner reads after an approval whose attestation nobody passes on.
/// The wallet reads its own record, so the agent only repeats its call.
pub const APPROVED_MESSAGE: &str = "Approved. Repeat the request, or tell your agent to go on.";

/// Builds an approve command with the store profile name.
///
/// Quoting is POSIX. PowerShell reads the same single-quoted word literally
/// except for an embedded apostrophe.
#[must_use]
pub fn approve_hint(approval_nonce: &str, profile_name: &str) -> String {
    format!(
        "stellar-agent approve --id {approval_nonce} --profile {}",
        crate::profile::name::shell_word(profile_name)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approve_hint_quotes_profile_name() {
        assert_eq!(
            approve_hint("nonce", "two words"),
            "stellar-agent approve --id nonce --profile 'two words'"
        );
    }

    #[test]
    #[serial_test::serial]
    fn context_uses_profile_and_redacts_endpoint() {
        #[allow(clippy::expect_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut profile = Profile::builder_testnet("svc", "default", "nonce", "default").build();
        profile.rpc_url = "https://user:secret@rpc.example:8443/private?token=secret".to_owned();
        let context = ApprovalContext::from_profile("selected", &profile);
        assert_eq!(context.profile_name, "selected");
        assert_eq!(context.chain_id, "stellar:testnet");
        assert_eq!(context.requirements(), profile.protection_requirements());
        assert!(context.check_binding().is_ok());
        let mut changed = context.clone();
        changed.chain_id = "stellar:mainnet".to_owned();
        assert!(matches!(
            changed.check_binding(),
            Err(error) if error.code() == "approval.binding_mismatch"
        ));
        assert!(!context.endpoint_host.contains("secret"));
        assert!(!context.endpoint_host.contains("private"));
        assert!(context.endpoint_host.contains("rpc.example"));
        assert!(context.signer_account.is_none());
        profile.mcp_signer_default.account = "GSIGNER".to_owned();
        assert_eq!(
            ApprovalContext::from_profile("selected", &profile)
                .signer_account
                .as_deref(),
            Some("GSIGNER")
        );
    }
}
