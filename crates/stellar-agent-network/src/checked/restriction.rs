//! Checked-chain toolset restriction binding for classic payment resolution.

use super::refusal::require;
use super::{CheckedAuthorizationError, CheckedPrecondition as P};
use stellar_agent_core::protected::toolset_grant::{ToolsetGrantEvidence, ToolsetGrantFacts};

/// Live toolset grant evidence restricting one classic payment.
///
/// The restriction owns its evidence, so the evidence's locks live as long
/// as the restriction does, through nonce verification and resolution. On
/// Mainnet and protected Testnet it moves into the minted authorization, and
/// the submit workflow detaches it before the consumption and holds it
/// through the send, the confirmation, any oracle reads and the awaited
/// outcome report. An unprotected Testnet submission leaves it with its
/// caller until the submission returns. The locks do not stop the clock: the
/// grant's original end is checked where a step relies on it.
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
    /// Takes ownership of checked grant evidence.
    #[must_use]
    pub fn new(evidence: Box<dyn ToolsetGrantEvidence>) -> Self {
        Self { evidence }
    }

    /// The facts the evidence was checked for.
    #[must_use]
    pub fn facts(&self) -> ToolsetGrantFacts<'_> {
        self.evidence.facts()
    }

    /// Requires the grant's original end to lie after `now_ms`.
    ///
    /// # Errors
    /// [`CheckedPrecondition::ToolsetGrantExpired`](P::ToolsetGrantExpired)
    /// at or after the end.
    pub fn check_unexpired(&self, now_ms: u64) -> Result<(), CheckedAuthorizationError> {
        require(
            now_ms < self.facts().expires_at_unix_ms,
            P::ToolsetGrantExpired,
        )
    }

    /// Binds the restriction to the resolution's context, consumer, and
    /// authoritative payment arguments at `now_ms`.
    ///
    /// The consumer must be the MCP payment commit and the action
    /// `stellar_pay_commit`. Profile, chain and protection requirements equal the context. The
    /// destination equals the decoded destination exactly, the asset equals
    /// it canonically, and the amount equals it. The grant must not have
    /// expired. `detail` receives the escaped raw toolset and action.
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

/// Authenticated scope and original lifetime of a checked restriction.
/// Requirements govern admission without changing the grant's digest bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RestrictionBinding {
    /// The restriction's fact digest, for the bindings digest.
    fact_digest: [u8; 32],
    /// The grant's original end, which bounds the authorization.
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
