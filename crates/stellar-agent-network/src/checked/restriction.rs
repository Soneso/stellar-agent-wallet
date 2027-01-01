//! Limits a classic payment to what a toolset grant permits.

use super::refusal::require;
use super::{CheckedAuthorizationError, CheckedPrecondition as P};
use stellar_agent_core::protected::toolset_grant::{ToolsetGrantEvidence, ToolsetGrantFacts};

/// The toolset grant that restricts one classic payment.
///
/// It owns the locks of the grant's evidence, so no wallet process can revoke or
/// change the grant while it lives. On a checked chain it moves into the
/// authorization. The submission takes it out before the consumption and keeps
/// it until the outcome is reported. On unprotected testnet the caller must keep
/// it until the submission returns.
///
/// The locks do not stop the clock. A step that relies on the grant must call
/// [`Self::check_unexpired`].
pub struct ToolsetRestriction {
    evidence: Box<dyn ToolsetGrantEvidence>,
}

impl std::fmt::Debug for ToolsetRestriction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolsetRestriction")
            .field("grant_id", &self.facts().grant_id)
            .finish_non_exhaustive()
    }
}

impl ToolsetRestriction {
    /// Takes over checked evidence.
    #[must_use]
    pub fn new(evidence: Box<dyn ToolsetGrantEvidence>) -> Self {
        Self { evidence }
    }

    /// The grant's terms.
    #[must_use]
    pub fn facts(&self) -> ToolsetGrantFacts<'_> {
        self.evidence.facts()
    }

    /// Requires the grant to end after `now_ms`.
    ///
    /// # Errors
    ///
    /// [`CheckedPrecondition::ToolsetGrantExpired`](P::ToolsetGrantExpired) at
    /// its end or later.
    pub fn check_unexpired(&self, now_ms: u64) -> Result<(), CheckedAuthorizationError> {
        require(
            now_ms < self.facts().expires_at_unix_ms,
            P::ToolsetGrantExpired,
        )
    }

    /// Requires the payment `args` to be the one the grant permits, and returns
    /// the binding for the authorization.
    ///
    /// Only the MCP payment commit can use a grant. Profile, chain, protection
    /// requirements, destination, asset and amount must be equal, and the grant
    /// must not have ended.
    ///
    /// `args` must be decoded from the envelope, not taken from the caller.
    /// `detail` receives the escaped names of the toolset and the action for
    /// the log, also when the check refuses.
    pub(in crate::checked) fn bind<C: crate::CheckedChain>(
        &self,
        context: &crate::CheckedWriteContext<C>,
        consumer: super::CheckedConsumer,
        args: &serde_json::Value,
        now_ms: u64,
        detail: &mut Option<String>,
    ) -> Result<RestrictionBinding, CheckedAuthorizationError> {
        use stellar_agent_core::asset_id::CanonicalAsset;
        use stellar_agent_core::profile::caip2::Caip2;
        let facts = self.facts();
        *detail = Some(format!(
            "toolset \"{}\" action \"{}\"",
            facts.toolset_name.escape_debug(),
            facts.action.escape_debug()
        ));
        require(
            consumer == super::CheckedConsumer::McpPay && facts.action == "stellar_pay_commit",
            P::ToolsetRestrictionConsumer,
        )?;
        let asset = facts
            .canonical_asset()
            .map_err(|_| CheckedAuthorizationError::Refused(P::ToolsetRestrictionMismatch))?;
        require(
            facts.profile_name == context.profile_name()
                && facts.chain_id.parse::<Caip2>().ok() == Some(context.chain())
                && self.evidence.requirements() == context.profile().protection_requirements()
                && args["destination"].as_str() == Some(facts.destination)
                && args["asset"]
                    .as_str()
                    .and_then(|text| CanonicalAsset::parse_payment_asset(text).ok())
                    .as_ref()
                    == Some(&asset)
                && args["amount_stroops"]
                    .as_str()
                    .and_then(|amount| amount.parse::<i64>().ok())
                    == Some(facts.amount_stroops),
            P::ToolsetRestrictionMismatch,
        )?;
        self.check_unexpired(now_ms)?;
        Ok(RestrictionBinding {
            fact_digest: facts.fact_digest(&asset),
            end_ms: facts.expires_at_unix_ms,
            profile: context.profile_name().to_owned(),
            chain: context.chain(),
        })
    }
}

#[cfg(all(test, feature = "mainnet-write"))]
#[path = "restriction_tests.rs"]
pub(crate) mod tests;

/// The restriction as an authorization records it.
///
/// The protection requirements are compared at the bind and are not part of the
/// digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RestrictionBinding {
    fact_digest: [u8; 32],
    /// The end of the grant, which also ends the authorization.
    end_ms: u64,
    profile: String,
    chain: stellar_agent_core::profile::caip2::Caip2,
}

impl RestrictionBinding {
    pub(crate) fn fact_digest(&self) -> [u8; 32] {
        self.fact_digest
    }

    pub(crate) fn end_ms(&self) -> u64 {
        self.end_ms
    }

    pub(crate) fn profile_name(&self) -> &str {
        &self.profile
    }

    pub(crate) fn chain(&self) -> stellar_agent_core::profile::caip2::Caip2 {
        self.chain
    }
}
