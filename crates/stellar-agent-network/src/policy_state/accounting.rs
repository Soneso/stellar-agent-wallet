//! Unlisted-recipient and native balance-floor accounting: canonical buckets,
//! checked sums, allowance admission and the native exposure a floor counts.
//!
//! Stored rows keep the bucket text the writing build gave them. Readers map that
//! text to the bucket the evaluation uses, so no stored byte changes.

use std::borrow::Cow;

use stellar_agent_core::WalletError;
use stellar_agent_core::policy::v1::asset_equivalence::total_budget_identity;
use stellar_agent_core::policy::v1::criteria::balance_floor::BalanceFloorCriterion;
use stellar_agent_core::policy::v1::{
    AccountObservation, AccountReservesView, FloorInput, ObservedAccount, PolicyEngineV1,
    PolicyRule,
};
use stellar_agent_core::policy::{DenyReason, ToolDescriptor, ToolValueKind};
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_core::protected::decision::{ProtectedDecision, ProtectedRefusal};
use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
use stellar_agent_core::protocol_consts::ESTIMATED_LEDGER_CLOSE_SECONDS;

use super::WindowStoreError;
use super::store::ChainScope;
use super::{ledger, operations};
use crate::account::AccountView;
use crate::checked::restriction::RestrictionBinding;
use crate::cross_check::WitnessedSource;
use crate::{CheckedChain, CheckedWriteContext};

fn unread() -> WindowStoreError {
    WindowStoreError::PolicyDenied {
        reason: Box::new(DenyReason::AccountUnread),
    }
}

/// Whether this authorization still holds a native obligation at the
/// observation.
pub(super) fn native_counts(
    auth: &ledger::WireAuthorization,
    observation: Option<&operations::WindowObservation>,
) -> bool {
    auth.domain.hold_owner() != crate::checked::HoldOwner::NoHolds
        && !auth
            .native_release
            .is_some_and(|row| operations::row_releases(&row, observation))
}

/// Adds one authorization's native amounts without changing the sum on error.
pub(super) fn add_native(
    sum: &mut i128,
    amounts: ledger::NativeReservation,
) -> Result<(), WindowStoreError> {
    *sum = sum
        .checked_add(amounts.total_stroops())
        .ok_or(WindowStoreError::AccountingOverflow)?;
    Ok(())
}

/// Adds call counts. An overflow refuses, because a wrapped or saturated count
/// would admit calls past their limit.
pub(super) fn add_count(count: u32, additional: u32) -> Result<u32, WindowStoreError> {
    count
        .checked_add(additional)
        .ok_or(WindowStoreError::AccountingOverflow)
}

/// Seconds added to the shown wait of `AccountCoveragePending`: one ledger for
/// the next close, and one for the age of the provider's answer.
const COVERAGE_RETRY_CUSHION_SECONDS: u64 = 2 * ESTIMATED_LEDGER_CLOSE_SECONDS as u64;

/// The native exposure a balance floor counts at the balance read's observation.
///
/// A file without the native coverage marker, or an observation below an
/// admissible floor, may miss an obligation and refuses. The refusal is
/// `AccountCoveragePending`, which asks the caller to repeat the operation, only
/// when the marker's own close-time floor is the sole cause. Its wait is an
/// estimate: the clock of the host and the close times can differ, and the
/// repeat can still be refused for another reason.
pub(super) fn floor_reserved(
    wire: &super::store::WireFile,
    observation: &operations::WindowObservation,
) -> Result<u64, WindowStoreError> {
    let marker = wire.native_coverage.ok_or_else(unread)?;
    let ledger_met = wire
        .admissible_floor_ledger
        .is_none_or(|floor| observation.ledger >= floor);
    let unmet_close_time = wire
        .admissible_floor_close_time_ms
        .filter(|floor| observation.close_time_floor_ms < *floor);
    let marker_floor = marker
        .since_ms
        .saturating_add(super::store::ESTABLISHMENT_ALLOWANCE_MS);
    match (
        ledger_met,
        unmet_close_time,
        retained_native(wire, observation),
    ) {
        (true, None, reserved) => reserved,
        (true, Some(floor), Ok(_)) if floor == marker_floor => {
            Err(WindowStoreError::PolicyDenied {
                reason: Box::new(DenyReason::AccountCoveragePending {
                    // `unmet_close_time` holds only a floor above the close time.
                    retry_after_seconds: (floor - observation.close_time_floor_ms).div_ceil(1_000)
                        + COVERAGE_RETRY_CUSHION_SECONDS,
                }),
            })
        }
        _ => Err(unread()),
    }
}

/// Sums the native obligations still held at the balance read's observation. A
/// used authorization stays in the sum until its release row applies, because the
/// balance read may precede its debit.
fn retained_native(
    wire: &super::store::WireFile,
    observation: &operations::WindowObservation,
) -> Result<u64, WindowStoreError> {
    let mut sum = 0_i128;
    for auth in &wire.authorizations {
        if !native_counts(auth, Some(observation)) {
            continue;
        }
        let amounts = auth.native_reservation.ok_or_else(unread)?;
        if amounts.debit_stroops < 0 || amounts.fee_stroops < 0 {
            return Err(WindowStoreError::AccountingInvalid);
        }
        if auth.domain == crate::checked::AuthorizationDomain::Soroban
            && amounts.debit_stroops == 0
            && !proved_non_native(wire, auth)
        {
            return Err(unread());
        }
        add_native(&mut sum, amounts)?;
    }
    u64::try_from(sum).map_err(|_| WindowStoreError::AccountingOverflow)
}

/// Whether a Soroban record with a zero debit pays a non-native asset. An older
/// producer could also write zero for a native transfer, so the bound payment
/// facts must prove it.
fn proved_non_native(wire: &super::store::WireFile, auth: &ledger::WireAuthorization) -> bool {
    let Some(link) = auth.operation else {
        return false;
    };
    operations::records(wire).iter().any(|record| {
        let operations::IntentSlot::X402 {
            intent_digest,
            intent,
        } = &record.intent
        else {
            return false;
        };
        record.id == link.operation_id
            && record.chain_id == auth.chain
            && intent.network
                == if auth.chain.is_mainnet() {
                    "stellar:pubnet"
                } else {
                    "stellar:testnet"
                }
            && auth.binding
                == ledger::DomainBinding::Soroban {
                    intent_digest: *intent_digest,
                }
            && stellar_strkey::ed25519::PublicKey::from_string(&intent.payer).is_ok()
            && intent
                .amount
                .parse::<i128>()
                .is_ok_and(|amount| amount >= 0)
            && stellar_strkey::Contract::from_string(&intent.asset).is_ok()
            && total_budget_identity(&intent.asset, auth.chain.network_passphrase()) != "native"
    })
}

/// The strongest signed balance floor of the participating rules, bound to one
/// observed account read and one action.
///
/// The locked mint checks it again against its own image. An approval does not
/// bypass it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedFloor {
    minimum: i128,
    balance: i64,
    observation: operations::WindowObservation,
    chain: stellar_agent_core::profile::caip2::Caip2,
    consumer: crate::checked::CheckedConsumer,
    profile: String,
    policy_digest: [u8; 32],
    policy_sequence: i64,
    signer: [u8; 32],
    content: [u8; 32],
    amounts: ledger::NativeReservation,
    restriction: Option<RestrictionBinding>,
}

impl CheckedFloor {
    #[cfg(test)]
    #[allow(
        clippy::unwrap_used,
        reason = "test fixture requires explicit native amounts"
    )]
    pub(super) fn for_test(
        request: &ledger::MintRequest,
        profile: &str,
        now: u64,
        balance: i64,
    ) -> Self {
        Self {
            minimum: 20,
            balance,
            observation: operations::WindowObservation {
                ledger: 100,
                close_time_floor_ms: now - 5_000,
                observed_at_ms: now,
            },
            chain: request.chain,
            consumer: request.consumer,
            profile: profile.to_owned(),
            policy_digest: request.policy_digest,
            policy_sequence: request.policy_sequence,
            signer: request.bindings.signer,
            content: request.binding.content_digest(),
            amounts: request.native_reservation.unwrap(),
            restriction: None,
        }
    }

    /// Binds the first matching verified rule's strongest floor to this mint.
    ///
    /// The observed account must be the enrolled operating signer. Its read must be
    /// at least as fresh as the readiness check of the same endpoint. A `confirmed`
    /// source caps the balance and the ledger that releases open debits, even when
    /// `observed` was read without it. `request.native_reservation` must come from
    /// authenticated action facts.
    ///
    /// An unrestricted rule without a floor returns `None`. A restricted payment
    /// refuses here, because its floor also depends on the outer rule
    /// ([`Self::for_restricted_mint`]).
    ///
    /// # Errors
    ///
    /// `account.unread` for mismatched policy, source, rule, chain or coverage,
    /// absent amounts or an unreadable balance. Invalid amounts refuse with
    /// `policy.accounting_invalid`.
    #[allow(
        clippy::too_many_arguments,
        reason = "binds independent checked proofs"
    )]
    pub(crate) fn for_mint<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        policy: &stellar_agent_core::protected::verified_policy::VerifiedPolicy,
        tool: &stellar_agent_core::policy::ToolDescriptor,
        evaluation: &stellar_agent_core::policy::Evaluation,
        signer: &crate::keyring::EnrolledSigner,
        observed: &stellar_agent_core::policy::v1::ObservedAccount<crate::account::AccountView>,
        confirmed: Option<&WitnessedSource>,
        readiness: &crate::operational::OperationalReport,
        request: &ledger::MintRequest,
    ) -> Result<Option<Self>, WindowStoreError> {
        Self::bind(
            context,
            policy,
            &[(tool, evaluation)],
            None,
            signer,
            observed,
            confirmed,
            readiness,
            request,
        )
    }

    /// Binds the stronger floor of the routed and the outer toolset rule, for the
    /// payment that `restriction` was checked for.
    #[allow(
        clippy::too_many_arguments,
        reason = "binds the shared observation and both evaluations"
    )]
    pub(crate) fn for_restricted_mint<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        policy: &VerifiedPolicy,
        routed: (&ToolDescriptor, &stellar_agent_core::policy::Evaluation),
        outer: (&ToolDescriptor, &stellar_agent_core::policy::Evaluation),
        restriction: &RestrictionBinding,
        signer: &crate::keyring::EnrolledSigner,
        observed: &ObservedAccount<AccountView>,
        confirmed: Option<&WitnessedSource>,
        readiness: &crate::operational::OperationalReport,
        request: &ledger::MintRequest,
    ) -> Result<Option<Self>, WindowStoreError> {
        Self::bind(
            context,
            policy,
            &[routed, outer],
            Some(restriction),
            signer,
            observed,
            confirmed,
            readiness,
            request,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "one owner validates singleton and composed floor proofs"
    )]
    fn bind<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        policy: &VerifiedPolicy,
        evaluations: &[(&ToolDescriptor, &stellar_agent_core::policy::Evaluation)],
        restriction: Option<&RestrictionBinding>,
        signer: &crate::keyring::EnrolledSigner,
        observed: &ObservedAccount<AccountView>,
        confirmed: Option<&WitnessedSource>,
        readiness: &crate::operational::OperationalReport,
        request: &ledger::MintRequest,
    ) -> Result<Option<Self>, WindowStoreError> {
        let expected_tool = crate::checked::resolve::classic_consumer_tools(request.consumer)
            .map(|tools| tools.policy_tool)
            .or(crate::checked::resolve::x402_consumer_tool(
                request.consumer,
            ));
        if let Some(binding) = restriction
            && (request.consumer != crate::checked::CheckedConsumer::McpPay
                || binding.profile_name() != context.profile_name()
                || binding.chain() != context.chain()
                || request.chain != binding.chain()
                || request.bindings.restriction != Some(binding.fact_digest())
                || request.restriction_end_ms != Some(binding.end_ms()))
        {
            return Err(unread());
        }
        let engine = policy.engine();
        let rules = engine.effective_rules();
        let mut minimum = None;
        for (index, (tool, evaluation)) in evaluations.iter().enumerate() {
            let expected = if index == 0 {
                expected_tool
            } else {
                restriction.map(|_| "stellar_toolset_invoke")
            };
            if expected != Some(tool.name.as_str()) || tool.chain_id != context.chain().caip2_str()
            {
                return Err(unread());
            }
            let (ordinal, rule) = rules
                .iter()
                .enumerate()
                .find(|(_, rule)| rule.matches_tool(tool))
                .ok_or_else(unread)?;
            if evaluation.provisional
                || evaluation.rule_ordinal != Some(ordinal)
                || matches!(
                    evaluation.decision,
                    stellar_agent_core::policy::Decision::Deny(_)
                )
            {
                return Err(unread());
            }
            minimum = minimum.max(rule_floor(rule));
        }
        // The outer rule may carry a stronger floor that this binding cannot see.
        if restriction.is_none()
            && (request.bindings.restriction.is_some() || request.restriction_end_ms.is_some())
        {
            return Err(unread());
        }
        let Some(minimum) = minimum else {
            return Ok(None);
        };
        let observation = observed.observation().ok_or_else(unread)?;
        if request.chain != context.chain()
            || request.policy_digest != policy.digest()
            || request.policy_sequence != policy.sequence()
            || request.bindings.signer != signer.fact_digest()
            || observed.view().account_id
                != stellar_strkey::ed25519::PublicKey(signer.public_key())
                    .to_string()
                    .as_str()
            || observation.ledger_sequence < readiness.latest_ledger
            || observation.close_time_floor_ms
                < readiness
                    .close_time_unix
                    .checked_mul(1_000)
                    .ok_or_else(unread)?
        {
            return Err(unread());
        }
        let amounts = request.native_reservation.ok_or_else(unread)?;
        if amounts.debit_stroops < 0 || amounts.fee_stroops < 0 {
            return Err(WindowStoreError::AccountingInvalid);
        }
        let account = match confirmed {
            Some(confirmed) => Cow::Owned(
                confirmed
                    .careful_account(observed.view())
                    .map_err(|_| unread())?,
            ),
            None => Cow::Borrowed(observed.view()),
        };
        Ok(Some(Self {
            minimum,
            balance: account.balance_stroops().map_err(|_| unread())?,
            observation: release_observation(observation, confirmed),
            chain: request.chain,
            consumer: request.consumer,
            profile: context.profile_name().to_owned(),
            policy_digest: policy.digest(),
            policy_sequence: policy.sequence(),
            signer: signer.fact_digest(),
            content: request.binding.content_digest(),
            amounts,
            restriction: restriction.cloned(),
        }))
    }

    /// Checks the floor again inside the locked mint: the bindings, the restriction's
    /// scope and end, the age of the observation, and the balance left after the
    /// exposure `wire` holds and this action.
    pub(super) fn check(
        &self,
        wire: &super::store::WireFile,
        profile: &stellar_agent_core::profile::schema::Profile,
        request: &ledger::MintRequest,
        now: u64,
    ) -> Result<(), WindowStoreError> {
        if self.chain != request.chain
            || self.consumer != request.consumer
            || self.profile != stellar_agent_core::profile::name::profile_name_for_approval(profile)
            || self.policy_digest != request.policy_digest
            || self.policy_sequence != request.policy_sequence
            || self.signer != request.bindings.signer
            || self.content != request.binding.content_digest()
            || Some(self.amounts) != request.native_reservation
            || self
                .restriction
                .as_ref()
                .map(|binding| binding.fact_digest())
                != request.bindings.restriction
            || self.restriction.as_ref().map(|binding| binding.end_ms())
                != request.restriction_end_ms
            // `PersistedWindowStore::mint_prechecks` already refused an ended
            // restriction. This check also binds its scope.
            || self.restriction.as_ref().is_some_and(|binding| {
                binding.chain() != self.chain
                    || binding.profile_name() != self.profile
                    || now >= binding.end_ms()
            })
        {
            return Err(unread());
        }
        let age_ms = now
            .checked_sub(self.observation.observed_at_ms)
            .ok_or_else(unread)?;
        if age_ms > stellar_agent_core::policy::v1::criteria::balance_floor::MAX_OBSERVATION_AGE_MS
        {
            return Err(WindowStoreError::PolicyDenied {
                reason: Box::new(DenyReason::AccountStale { age_ms }),
            });
        }
        let reservations = floor_reserved(wire, &self.observation)?;
        let after = i128::from(self.balance)
            .checked_sub(i128::from(reservations))
            .and_then(|after| after.checked_sub(self.amounts.total_stroops()))
            .ok_or(WindowStoreError::AccountingOverflow)?;
        if after < self.minimum {
            return Err(WindowStoreError::PolicyDenied {
                reason: Box::new(DenyReason::AccountFloorRefused {
                    min_stroops: self.minimum,
                    balance_after_stroops: after,
                }),
            });
        }
        Ok(())
    }
}

/// The observation at which a floor read releases the wallet's open debits.
///
/// Its ledger is the lower of the primary's and the `confirmed` source's. The
/// primary alone could name a later ledger, and so release a debit that the
/// balance does not show yet.
fn release_observation(
    seen: AccountObservation,
    confirmed: Option<&WitnessedSource>,
) -> operations::WindowObservation {
    operations::WindowObservation {
        ledger: confirmed.map_or(seen.ledger_sequence, |source| {
            source.ledger().min(seen.ledger_sequence)
        }),
        close_time_floor_ms: seen.close_time_floor_ms,
        observed_at_ms: seen.observed_at_ms,
    }
}

fn rule_floor(rule: &PolicyRule) -> Option<i128> {
    rule.criteria
        .iter()
        .filter_map(|criterion| {
            (criterion.as_ref() as &dyn std::any::Any)
                .downcast_ref::<BalanceFloorCriterion>()
                .map(BalanceFloorCriterion::min_stroops)
        })
        .max()
}

/// Whether the first effective rule matching `tool` carries a
/// `balance_floor`, so that a strict evaluation of `tool` reads a
/// [`FloorSource`].
#[must_use]
pub fn floor_rule_matches(engine: &PolicyEngineV1, tool: &ToolDescriptor) -> bool {
    floor_rule_minimum(engine, tool).is_some()
}

/// The strongest native `balance_floor` of the first effective rule
/// matching `tool`, in stroops, or `None` when that rule carries none.
#[must_use]
pub fn floor_rule_minimum(engine: &PolicyEngineV1, tool: &ToolDescriptor) -> Option<i128> {
    engine
        .effective_rules()
        .into_iter()
        .find(|rule| rule.matches_tool(tool))
        .and_then(rule_floor)
}

/// Whether the first effective rule matching `tool` carries a
/// `minimum_reserve`, so that a strict evaluation of `tool` needs the
/// operating account's view.
#[must_use]
pub fn reserve_rule_matches(engine: &PolicyEngineV1, tool: &ToolDescriptor) -> bool {
    use stellar_agent_core::policy::v1::criteria::minimum_reserve::MinimumReserveCriterion;
    engine
        .effective_rules()
        .into_iter()
        .find(|rule| rule.matches_tool(tool))
        .is_some_and(|rule| {
            rule.criteria.iter().any(|criterion| {
                (criterion.as_ref() as &dyn std::any::Any)
                    .downcast_ref::<MinimumReserveCriterion>()
                    .is_some()
            })
        })
}

/// The account input of an x402 preparation: a [`FloorSource`] under a
/// `balance_floor`, and a plain read of the payer under a
/// `minimum_reserve` alone.
#[derive(Debug)]
pub enum PayerView {
    /// The observed payer and its retained native exposure.
    Floor(FloorSource),
    /// The payer's account, read within the readiness deadline.
    Plain(AccountView),
}

impl AccountReservesView for PayerView {
    fn unspendable_native_stroops(
        &self,
        base_reserve_stroops: i64,
    ) -> Result<i128, stellar_agent_core::policy::v1::AccountReserveLookupError> {
        match self {
            Self::Floor(floor) => floor.unspendable_native_stroops(base_reserve_stroops),
            Self::Plain(view) => crate::policy_view::AccountViewAdapter::new(view)
                .unspendable_native_stroops(base_reserve_stroops),
        }
    }

    fn balance_stroops(
        &self,
    ) -> Result<i64, stellar_agent_core::policy::v1::AccountReserveLookupError> {
        match self {
            Self::Floor(floor) => floor.balance_stroops(),
            Self::Plain(view) => {
                crate::policy_view::AccountViewAdapter::new(view).balance_stroops()
            }
        }
    }

    fn observation(&self) -> Option<stellar_agent_core::policy::v1::AccountObservation> {
        match self {
            Self::Floor(floor) => floor.observation(),
            Self::Plain(_) => None,
        }
    }

    fn effective_native_reservations_stroops(&self) -> Option<u64> {
        match self {
            Self::Floor(floor) => floor.effective_native_reservations_stroops(),
            Self::Plain(_) => None,
        }
    }

    fn holds_trustline(&self, asset: &str, network_passphrase: &str) -> Option<bool> {
        match self {
            Self::Floor(floor) => floor.holds_trustline(asset, network_passphrase),
            Self::Plain(view) => crate::policy_view::AccountViewAdapter::new(view)
                .holds_trustline(asset, network_passphrase),
        }
    }
}

/// The reason [`refuse_uncovered_floor`] refuses with, for the rule at
/// `rule_ordinal` among the effective rules. `None` when the use is covered or
/// the rule carries no floor.
#[must_use]
pub(crate) fn uncovered_floor_use(
    engine: &PolicyEngineV1,
    rule_ordinal: usize,
    account_view: Option<&dyn AccountReservesView>,
) -> Option<DenyReason> {
    let covered = account_view.is_some_and(|view| {
        view.observation().is_some() && view.effective_native_reservations_stroops().is_some()
    });
    engine
        .effective_rules()
        .get(rule_ordinal)
        .and_then(|rule| rule_floor(rule))
        .filter(|_| !covered)
        .map(|_| DenyReason::AccountUnread)
}

/// Refuses a permitting verified `decision` of `policy` whose deciding rule carries
/// a `balance_floor`, unless `account_view` carries an observation and the native
/// exposure at it.
///
/// Only a [`FloorSource`] carries that exposure, and its projection refuses on a
/// window that may miss an obligation. The mint repeats the projection on its
/// locked image through [`CheckedFloor`].
///
/// # Errors
///
/// [`ProtectedRefusal::Denied`] with `account.unread` and the deciding rule.
pub fn refuse_uncovered_floor(
    policy: &VerifiedPolicy,
    decision: ProtectedDecision,
    account_view: Option<&dyn AccountReservesView>,
) -> Result<ProtectedDecision, ProtectedRefusal> {
    let rule_index = decision.rule_index();
    match usize::try_from(rule_index)
        .ok()
        .and_then(|ordinal| super::uncovered_floor_use(&policy.engine(), ordinal, account_view))
    {
        Some(reason) => Err(ProtectedRefusal::Denied {
            rule_index: Some(rule_index),
            reason,
        }),
        None => Ok(decision),
    }
}

/// Inputs to the classic balance floor read.
pub struct FloorRequest<'a> {
    /// Primary account reader.
    pub client: &'a crate::StellarRpcClient,
    /// Policy and balance settings.
    pub profile: &'a Profile,
    /// Reservation store namespace.
    pub profile_name: &'a str,
    /// Tool chain identifier.
    pub chain_id: &'a str,
    /// Tool being evaluated.
    pub tool_name: &'static str,
    /// Account whose balance constrains the write.
    pub source: &'a str,
    /// Additional trustlines to observe in the same read.
    pub trustline_assets: &'a [crate::Asset],
    /// Whether the caller may write, as [`FloorSource::read`] states.
    pub write_admitted: bool,
}

/// Reads the balance floor of `request.tool_name` for an active V1 policy. `None`
/// without an engine or without a floor.
///
/// # Errors
///
/// Returns the account, reservation or policy failure that prevented the read.
pub async fn read_floor_source(
    engine: Option<&PolicyEngineV1>,
    request: FloorRequest<'_>,
) -> Result<Option<FloorSource>, WalletError> {
    let Some(engine) = engine else {
        return Ok(None);
    };
    let tool = crate::policy_view::tool_descriptor(
        request.tool_name,
        ToolValueKind::MovesValue,
        request.chain_id,
    );
    let store = super::PersistedWindowStore::for_profile(request.profile_name);
    read_classic_floor(ClassicFloorRequest {
        client: request.client,
        source: request.source,
        trustline_assets: request.trustline_assets,
        store: &store,
        profile: request.profile,
        engine,
        tools: &[tool],
        deadline: crate::operational::readiness_deadline(),
        write_admitted: request.write_admitted,
        confirmed: None,
    })
    .await
    .map_err(WalletError::from)
}

/// Inputs for selecting and reading a classic operation's observed source floor.
pub struct ClassicFloorRequest<'a> {
    /// The client for the profile's actual network.
    pub client: &'a crate::StellarRpcClient,
    /// The loaded source profile.
    pub profile: &'a Profile,
    /// The source profile's authenticated accounting store.
    pub store: &'a super::PersistedWindowStore,
    /// The policy engine whose effective rules select the floor.
    pub engine: &'a PolicyEngineV1,
    /// The descriptors selected by the surface's prepare or commit route.
    pub tools: &'a [ToolDescriptor],
    /// The operating source account to observe.
    pub source: &'a str,
    /// Credit trustlines requested by this operation.
    pub trustline_assets: &'a [crate::Asset],
    /// The shared readiness and account-read deadline.
    pub deadline: tokio::time::Instant,
    /// Whether the caller may write, as [`FloorSource::read`] states.
    pub write_admitted: bool,
    /// The source that the operation's witness confirmed. `None` for a read
    /// before the witness, and for an operation without one.
    pub confirmed: Option<&'a WitnessedSource>,
}

/// Reads the observed source and its native exposure when one of the tools needs a
/// floor. Only a descriptor's first matching rule selects a floor. Without one,
/// nothing is read and `None` is returned.
///
/// # Errors
///
/// The readiness, observed read, and exposure errors of `FloorSource::read_requesting`.
pub async fn read_classic_floor(
    request: ClassicFloorRequest<'_>,
) -> Result<Option<FloorSource>, FloorSourceError> {
    if !request
        .tools
        .iter()
        .any(|tool| floor_rule_matches(request.engine, tool))
    {
        return Ok(None);
    }
    FloorSource::read_requesting(
        request.client,
        request.source,
        request.trustline_assets,
        request.store,
        request.profile,
        request.deadline,
        request.write_admitted,
        request.confirmed,
    )
    .await
    .map(Some)
}

/// The observed operating account and the retained native exposure at that
/// read: the account input of a strict evaluation under a `balance_floor`.
///
/// Where a witness confirmed the account, `observed` is the more careful of
/// both reads and `reserved_stroops` counts at the lower of both ledgers.
#[derive(Debug)]
pub struct FloorSource {
    observed: ObservedAccount<AccountView>,
    confirmed: Option<Box<WitnessedSource>>,
    reserved_stroops: u64,
    readiness: crate::operational::OperationalReport,
}

/// Why a [`FloorSource`] could not be read.
#[derive(Debug)]
pub enum FloorSourceError {
    /// The readiness check or the account read failed.
    Read(WalletError),
    /// The verified window could not project its native exposure.
    Store(WindowStoreError),
}

impl From<FloorSourceError> for WalletError {
    fn from(error: FloorSourceError) -> Self {
        match error {
            FloorSourceError::Read(error) => error,
            FloorSourceError::Store(error) => crate::operation_entry::operation_refusal(error),
        }
    }
}

impl FloorSource {
    /// Checks the readiness of `client`'s endpoint, reads `account_id` after it, and
    /// projects the verified window of `profile` at that read's observation. Every
    /// request ends by `deadline`.
    ///
    /// `write_admitted` says that the caller passed its halt check and may write. A
    /// window without the native coverage marker then gets it here. It refuses
    /// balance reads whose ledger closes less than 300 seconds after that write, the
    /// time in which a transaction signed before it can still apply. A caller that
    /// may not write refuses on such a window.
    ///
    /// # Errors
    ///
    /// [`FloorSourceError::Read`] with the readiness, deadline and account
    /// read errors, and [`FloorSourceError::Store`] with the projection's
    /// refusals: `account.unread` for an unquantifiable retained obligation
    /// or deficient release coverage, the accounting refusals, and every
    /// verified read error.
    pub async fn read(
        client: &crate::StellarRpcClient,
        account_id: &str,
        store: &super::PersistedWindowStore,
        profile: &Profile,
        deadline: tokio::time::Instant,
        write_admitted: bool,
    ) -> Result<Self, FloorSourceError> {
        Self::read_requesting(
            client,
            account_id,
            &[],
            store,
            profile,
            deadline,
            write_admitted,
            None,
        )
        .await
    }

    /// [`FloorSource::read`] whose account read also requests the trustlines
    /// of `trustline_assets`, so the source tells whether each exists. A
    /// `confirmed` source bounds the account and the projection's ledger.
    ///
    /// # Errors
    ///
    /// The errors of [`FloorSource::read`].
    #[allow(
        clippy::too_many_arguments,
        reason = "the inputs of `read`, the requested trustlines and the witness"
    )]
    async fn read_requesting(
        client: &crate::StellarRpcClient,
        account_id: &str,
        trustline_assets: &[crate::Asset],
        store: &super::PersistedWindowStore,
        profile: &Profile,
        deadline: tokio::time::Instant,
        write_admitted: bool,
        confirmed: Option<&WitnessedSource>,
    ) -> Result<Self, FloorSourceError> {
        let report = crate::operational::operational_check_single(client, deadline)
            .await
            .map_err(FloorSourceError::Read)?;
        let observed = crate::operational::read_within_readiness_deadline(
            deadline,
            crate::account::fetch_account_observed_requesting(
                client,
                account_id,
                trustline_assets,
                &report,
                confirmed,
            ),
        )
        .await
        .map_err(FloorSourceError::Read)?;
        let observation = observed
            .observation()
            .map(|seen| release_observation(seen, confirmed));
        let verified = write_admitted
            .then(|| store.ensure_native_coverage(profile))
            .transpose()
            .map_err(FloorSourceError::Store)?;
        let reserved_stroops = operations::OperationStatus::new(store, profile)
            .floor_reserved_stroops(observation, verified)
            .map_err(FloorSourceError::Store)?;
        Ok(Self {
            observed,
            confirmed: confirmed.cloned().map(Box::new),
            reserved_stroops,
            readiness: report,
        })
    }

    /// The [`CheckedFloor`] that binds this read to `request` at its locked
    /// mint, as [`CheckedFloor::for_mint`] states.
    ///
    /// # Errors
    ///
    /// The refusals of [`CheckedFloor::for_mint`].
    #[allow(
        clippy::too_many_arguments,
        reason = "forwards the independent checked proofs"
    )]
    pub(crate) fn checked_floor<C: CheckedChain>(
        &self,
        context: &CheckedWriteContext<C>,
        policy: &VerifiedPolicy,
        tool: &ToolDescriptor,
        evaluation: &stellar_agent_core::policy::Evaluation,
        signer: &crate::keyring::EnrolledSigner,
        request: &ledger::MintRequest,
    ) -> Result<Option<CheckedFloor>, WindowStoreError> {
        CheckedFloor::for_mint(
            context,
            policy,
            tool,
            evaluation,
            signer,
            &self.observed,
            self.confirmed.as_deref(),
            &self.readiness,
            request,
        )
    }

    /// The [`CheckedFloor`] that binds this read to a restricted payment's two
    /// evaluations.
    #[allow(
        clippy::too_many_arguments,
        reason = "forwards both evaluated rules and their checked scope"
    )]
    pub(crate) fn checked_composed_floor<C: CheckedChain>(
        &self,
        context: &CheckedWriteContext<C>,
        policy: &VerifiedPolicy,
        routed: (&ToolDescriptor, &stellar_agent_core::policy::Evaluation),
        outer: (&ToolDescriptor, &stellar_agent_core::policy::Evaluation),
        restriction: &RestrictionBinding,
        signer: &crate::keyring::EnrolledSigner,
        request: &ledger::MintRequest,
    ) -> Result<Option<CheckedFloor>, WindowStoreError> {
        CheckedFloor::for_restricted_mint(
            context,
            policy,
            routed,
            outer,
            restriction,
            signer,
            &self.observed,
            self.confirmed.as_deref(),
            &self.readiness,
            request,
        )
    }

    /// The view an evaluation uses: `floor` when one was read, otherwise `plain`.
    #[must_use]
    pub fn view_or<'a>(
        floor: Option<&'a Self>,
        plain: &'a dyn AccountReservesView,
    ) -> &'a dyn AccountReservesView {
        match floor {
            Some(floor) => floor,
            None => plain,
        }
    }

    fn input(&self) -> FloorInput<'_, AccountView> {
        FloorInput {
            observed: &self.observed,
            effective_reservations_stroops: self.reserved_stroops,
        }
    }
}

impl AccountReservesView for FloorSource {
    fn unspendable_native_stroops(
        &self,
        base_reserve_stroops: i64,
    ) -> Result<i128, stellar_agent_core::policy::v1::AccountReserveLookupError> {
        self.input()
            .unspendable_native_stroops(base_reserve_stroops)
    }

    fn balance_stroops(
        &self,
    ) -> Result<i64, stellar_agent_core::policy::v1::AccountReserveLookupError> {
        self.input().balance_stroops()
    }

    fn observation(&self) -> Option<stellar_agent_core::policy::v1::AccountObservation> {
        self.input().observation()
    }

    fn effective_native_reservations_stroops(&self) -> Option<u64> {
        self.input().effective_native_reservations_stroops()
    }

    fn holds_trustline(&self, asset: &str, network_passphrase: &str) -> Option<bool> {
        self.input().holds_trustline(asset, network_passphrase)
    }
}

const UNLISTED: &str = "unlisted:";

/// The bucket a row stored under `bucket` counts in on the network of `scope`.
///
/// An `unlisted:` bucket names its asset by [`total_budget_identity`], so a classic
/// asset and its asset contract share one bucket. Any other bucket, and a file
/// without a scope, keeps its text.
pub(super) fn counted_bucket(bucket: &str, scope: Option<ChainScope>) -> Cow<'_, str> {
    match (bucket.strip_prefix(UNLISTED), scope) {
        (Some(asset), Some(scope)) => Cow::Owned(format!(
            "{UNLISTED}{}",
            total_budget_identity(asset, scope.chain().network_passphrase())
        )),
        _ => Cow::Borrowed(bucket),
    }
}

fn is_unlisted(bucket: &str) -> bool {
    bucket.starts_with(UNLISTED)
}

/// A window sum and call count. A refused addition changes neither.
///
/// An overflow refuses with [`WindowStoreError::AccountingOverflow`]. An unlisted
/// bucket also refuses a negative amount with
/// [`WindowStoreError::AccountingInvalid`].
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Tally {
    pub(super) sum: i128,
    pub(super) count: u32,
    checked: bool,
}

impl Tally {
    pub(super) fn for_bucket(bucket: &str) -> Self {
        Self {
            checked: is_unlisted(bucket),
            ..Self::default()
        }
    }

    pub(super) fn add(&mut self, amount: i128) -> Result<(), WindowStoreError> {
        self.add_all(amount, 1)
    }

    pub(super) fn add_all(&mut self, amount: i128, count: u32) -> Result<(), WindowStoreError> {
        if self.checked && amount < 0 {
            return Err(WindowStoreError::AccountingInvalid);
        }
        let sum = self
            .sum
            .checked_add(amount)
            .ok_or(WindowStoreError::AccountingOverflow)?;
        let count = add_count(self.count, count)?;
        self.sum = sum;
        self.count = count;
        Ok(())
    }
}

/// How durable admission treats an exceeded unattended allowance of an unlisted
/// entry. Any other limit applies in every mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Admission {
    /// A write outside an authorization mint: an exceeded allowance refuses with
    /// the policy denial.
    Restrictive,
    /// A mint under policy authority: an exceeded allowance refuses with
    /// [`WindowStoreError::UnlistedApprovalRequired`].
    Policy,
    /// A mint whose own authority is a verified per-payment approval: the
    /// allowance admits the full debit, which still counts.
    Approved,
}

#[cfg(all(test, feature = "mainnet-write"))]
#[path = "accounting_floor_tests.rs"]
mod floor_tests;

#[cfg(test)]
mod floor_source_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test assertions"
    )]
    use super::*;
    use crate::account::{AssetView, BalanceView, ThresholdsView};
    use stellar_agent_core::PolicyEngine as _;

    fn floor_engine(floor: bool) -> PolicyEngineV1 {
        floor_engine_with_rules(&[if floor { &[10] } else { &[] }])
    }

    fn floor_engine_with_rules(floors: &[&[i128]]) -> PolicyEngineV1 {
        use stellar_agent_core::policy::v1::{PolicyDocument, RuleMatch, ScopeId};
        PolicyEngineV1::new(
            PolicyDocument {
                version: 2,
                scope: ScopeId::AllProfiles,
                signature: None,
                rules: floors
                    .iter()
                    .map(|floors| PolicyRule {
                        r#match: RuleMatch {
                            tool: "stellar_pay".to_owned(),
                            chain: "*".to_owned(),
                        },
                        criteria: floors
                            .iter()
                            .map(|minimum| {
                                Box::new(BalanceFloorCriterion::new(*minimum))
                                    as Box<dyn stellar_agent_core::policy::v1::Criterion>
                            })
                            .collect(),
                        decision: stellar_agent_core::policy::Decision::Allow,
                        allow_opaque_signing: false,
                    })
                    .collect(),
            },
            "floor-read".to_owned(),
        )
    }

    #[test]
    fn uncovered_floor_export_and_wrapper_agree() {
        use stellar_agent_core::policy::Decision;
        use stellar_agent_core::policy::v1::AccountObservation;
        use stellar_agent_core::protected::decision::AuthorityScope;
        struct View(bool, bool);
        impl AccountReservesView for View {
            fn balance_stroops(
                &self,
            ) -> Result<i64, stellar_agent_core::policy::v1::AccountReserveLookupError>
            {
                Ok(100)
            }
            fn unspendable_native_stroops(
                &self,
                _: i64,
            ) -> Result<i128, stellar_agent_core::policy::v1::AccountReserveLookupError>
            {
                Ok(0)
            }
            fn observation(&self) -> Option<AccountObservation> {
                self.0.then_some(AccountObservation {
                    ledger_sequence: 100,
                    observed_at_ms: 1000,
                    close_time_floor_ms: 900,
                })
            }
            fn effective_native_reservations_stroops(&self) -> Option<u64> {
                self.1.then_some(0)
            }
        }
        for floor in [false, true] {
            let policy =
                VerifiedPolicy::for_test([5; 32], std::sync::Arc::new(floor_engine(floor)));
            for view in [
                None,
                Some(View(false, false)),
                Some(View(true, false)),
                Some(View(false, true)),
                Some(View(true, true)),
            ] {
                let expected = floor && !view.as_ref().is_some_and(|view| view.0 && view.1);
                let account = view.as_ref().map(|view| view as &dyn AccountReservesView);
                assert_eq!(
                    crate::policy_state::uncovered_floor_use(&policy.engine(), 0, account),
                    expected.then_some(DenyReason::AccountUnread)
                );
                let decision = ProtectedDecision::for_test(
                    Decision::Allow,
                    None,
                    [5; 32],
                    1,
                    0,
                    "floor-read",
                    "stellar:testnet",
                    1000,
                    1000,
                    AuthorityScope::Classic,
                );
                let result =
                    crate::policy_state::refuse_uncovered_floor(&policy, decision, account);
                if expected {
                    assert!(
                        matches!(
                            result,
                            Err(ProtectedRefusal::Denied {
                                rule_index: Some(0),
                                reason: DenyReason::AccountUnread
                            })
                        ),
                        "{result:?}"
                    );
                } else {
                    assert!(result.is_ok(), "{result:?}");
                    let permitted = result.unwrap();
                    assert_eq!(permitted.decision(), &Decision::Allow);
                    assert_eq!(permitted.rule_index(), 0);
                    assert_eq!(permitted.policy_digest(), [5; 32]);
                    assert_eq!(permitted.chain_id(), "stellar:testnet");
                }
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn shared_classic_floor_skips_unselected_reads() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let profile = Profile::builder_testnet_named("floor-read", "s", "a", "n", "a").build();
        let store = super::super::PersistedWindowStore::for_profile("floor-read");
        let client = crate::StellarRpcClient::new("http://127.0.0.1:1").unwrap();
        let mut tool =
            ToolDescriptor::from_registration(&stellar_agent_core::policy::McpToolRegistration {
                name: "stellar_pay",
                destructive_hint: true,
                read_only_hint: false,
                chain_id_required: true,
                value_kind: stellar_agent_core::policy::ToolValueKind::MovesValue,
            });
        tool.chain_id = "stellar:testnet".to_owned();
        for (engine, minimum) in [
            (floor_engine(false), None),
            (floor_engine(true), Some(10)),
            (floor_engine_with_rules(&[&[], &[100]]), None),
            (floor_engine_with_rules(&[&[10, 20, 15], &[100]]), Some(20)),
        ] {
            assert_eq!(floor_rule_minimum(&engine, &tool), minimum);
            for tools in [vec![], vec![tool.clone()]] {
                let result = read_classic_floor(ClassicFloorRequest {
                    client: &client,
                    profile: &profile,
                    store: &store,
                    engine: &engine,
                    tools: &tools,
                    source: "unread-source",
                    trustline_assets: &[],
                    deadline: tokio::time::Instant::now() - std::time::Duration::from_secs(1),
                    write_admitted: true,
                    confirmed: None,
                })
                .await;
                if minimum.is_some() && !tools.is_empty() {
                    assert!(
                        matches!(result, Err(FloorSourceError::Read(_))),
                        "{result:?}"
                    );
                } else {
                    assert!(matches!(result, Ok(None)), "{result:?}");
                }
            }
        }
        assert!(!store.path().exists());
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn shared_classic_floor_reads_requested_source_once() {
        use serde_json::json;
        use stellar_agent_test_support::xdr_fixtures::{
            account_entry_xdr, account_ledger_key_xdr, trustline_ledger_key_xdr,
        };
        use wiremock::{Mock, MockServer, Request, ResponseTemplate, matchers::method};
        const SOURCE: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
        const RECIPIENT: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let now = crate::clock::now_ms().unwrap();
        let clock = crate::clock::set_now_ms_for_test(now - 600_000);
        let profile = Profile::builder_testnet_named("floor-read", "s", "a", "n", "a").build();
        let store = super::super::PersistedWindowStore::for_profile("floor-read");
        store.record_and_persist(&profile, &[]).unwrap();
        let mut wire = store.read_for_inspection(&profile).unwrap().unwrap();
        let binding = ledger::DomainBinding::Soroban {
            intent_digest: [7; 32],
        };
        wire.authorizations.push(ledger::WireAuthorization {
            pair_owned: false,
            intent_digest: None,
            predecessor: None,
            id: crate::checked::AuthorizationId::from_bytes([7; 32]),
            profile: "floor-read".to_owned(),
            chain: stellar_agent_core::profile::caip2::Caip2::Testnet,
            domain: crate::checked::AuthorizationDomain::Soroban,
            consumer: crate::checked::CheckedConsumer::X402Create,
            content_digest: binding.content_digest(),
            binding,
            state: ledger::AuthorizationState::Expired,
            minted_ms: now - 600_000,
            expires_ms: now - 300_000,
            claimed_ms: None,
            settled_ms: Some(now - 300_000),
            policy_sequence: 1,
            policy_digest: [1; 32],
            approval_nonce: Some("retained-floor-exposure".to_owned()),
            approval_expires_ms: Some(now - 300_000),
            policy_authority: None,
            bindings_digest: [2; 32],
            entries_digest: [3; 32],
            reservation: None,
            parent: None,
            consumption: None,
            invalidation: None,
            operation: None,
            disposition: None,
            native_release: None,
            native_reservation: Some(ledger::NativeReservation {
                debit_stroops: 2_999_900,
                fee_stroops: 100,
            }),
        });
        wire.generation += 1;
        store.seal_unchecked_for_test(&profile, &wire);
        clock.set(now);
        assert_eq!(
            operations::OperationStatus::new(&store, &profile)
                .floor_reserved_stroops(
                    Some(operations::WindowObservation {
                        ledger: 2000,
                        close_time_floor_ms: now / 1000 * 1000,
                        observed_at_ms: now,
                    }),
                    None
                )
                .unwrap(),
            3_000_000,
            "expired exposure without release evidence remains reserved"
        );
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(move |request: &Request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let result = match body["method"].as_str().unwrap() {
                    "getHealth" => json!({
                        "status": "healthy", "latestLedger": 2000, "oldestLedger": 1,
                        "ledgerRetentionWindow": 1999, "oldestLedgerCloseTime": 1,
                        "latestLedgerCloseTime": now / 1000
                    }),
                    "getLedgers" => json!({
                        "latestLedger": 2000, "oldestLedger": 1,
                        "latestLedgerCloseTime": (now / 1000).to_string(),
                        "oldestLedgerCloseTime": 1, "cursor": "2000", "ledgers": []
                    }),
                    "getLedgerEntries" => {
                        let source_key = account_ledger_key_xdr(SOURCE);
                        let recipient_key = account_ledger_key_xdr(RECIPIENT);
                        let keys = body["params"]["keys"].as_array().unwrap();
                        let mut entries = vec![];
                        for (key, address, balance) in [
                            (source_key, SOURCE, 40_000_000),
                            (recipient_key, RECIPIENT, 900_000_000),
                        ] {
                            if keys.contains(&json!(key)) {
                                entries.push(json!({"key": key,
                                    "xdr": account_entry_xdr(address, balance, 0),
                                    "lastModifiedLedgerSeq": 1999}));
                            }
                        }
                        json!({"entries": entries, "latestLedger": 2000})
                    }
                    other => panic!("unexpected RPC {other}"),
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": body["id"], "result": result
                }))
            })
            .mount(&server)
            .await;
        let client = crate::StellarRpcClient::new(&server.uri()).unwrap();
        let engine = floor_engine(true);
        let mut tool =
            ToolDescriptor::from_registration(&stellar_agent_core::policy::McpToolRegistration {
                name: "stellar_pay",
                destructive_hint: true,
                read_only_hint: false,
                chain_id_required: true,
                value_kind: stellar_agent_core::policy::ToolValueKind::MovesValue,
            });
        tool.chain_id = "stellar:testnet".to_owned();
        let mut unrelated = tool.clone();
        unrelated.name = "stellar_balance".to_owned();
        let assets = [crate::Asset::parse(&format!("USDC:{RECIPIENT}")).unwrap()];
        let floor = read_classic_floor(ClassicFloorRequest {
            client: &client,
            profile: &profile,
            store: &store,
            engine: &engine,
            tools: &[unrelated, tool.clone(), tool.clone()],
            source: SOURCE,
            trustline_assets: &assets,
            deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            write_admitted: false,
            confirmed: None,
        })
        .await
        .unwrap()
        .unwrap();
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
        assert_eq!(floor.observation().unwrap().observed_at_ms, now);
        for (amount, fee) in [(36_999_990, 0), (36_999_991, 0), (36_999_990, 1)] {
            let decision = engine
                .evaluate(
                    &tool,
                    &json!({"asset": "native", "destination": RECIPIENT,
                    "amount_stroops": amount.to_string(), "total_fee_stroops": fee}),
                    &profile,
                    Some(&floor),
                    None,
                    None,
                    None,
                    None,
                    now,
                )
                .unwrap();
            assert_eq!(
                decision,
                if amount + fee == 36_999_990 {
                    stellar_agent_core::policy::Decision::Allow
                } else {
                    stellar_agent_core::policy::Decision::Deny(DenyReason::AccountFloorRefused {
                        min_stroops: 10,
                        balance_after_stroops: 9,
                    })
                }
            );
        }
        assert_eq!(
            floor.holds_trustline(&format!("USDC:{RECIPIENT}"), &profile.network_passphrase),
            Some(false)
        );
        let reads: Vec<serde_json::Value> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|request| serde_json::from_slice(&request.body).unwrap())
            .filter(|body: &serde_json::Value| body["method"] == "getLedgerEntries")
            .collect();
        assert_eq!(reads.len(), 1);
        let keys = reads[0]["params"]["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 2);
        assert!(keys.contains(&json!(account_ledger_key_xdr(SOURCE))));
        assert!(keys.contains(&json!(trustline_ledger_key_xdr(SOURCE, "USDC", RECIPIENT))));
        assert!(!keys.contains(&json!(account_ledger_key_xdr(RECIPIENT))));
    }

    #[test]
    fn tally_count_overflow_is_atomic() {
        for bucket in ["native", "unlisted:native", "total:native"] {
            let mut tally = Tally::for_bucket(bucket);
            assert!(tally.add_all(7, u32::MAX - 1).is_ok());
            assert!(tally.add(2).is_ok());
            assert_eq!((tally.sum, tally.count), (9, u32::MAX));
            assert!(matches!(
                tally.add(3),
                Err(WindowStoreError::AccountingOverflow)
            ));
            assert_eq!((tally.sum, tally.count), (9, u32::MAX));
            assert!(tally.add_all(0, 0).is_ok());
            assert_eq!((tally.sum, tally.count), (9, u32::MAX));
        }
        assert!(matches!(
            add_count(u32::MAX, 1),
            Err(WindowStoreError::AccountingOverflow)
        ));
        assert!(matches!(add_count(u32::MAX - 2, 2), Ok(u32::MAX)));
    }

    #[test]
    fn tally_amount_overflow_is_atomic() {
        let mut tally = Tally::for_bucket("native");
        assert!(tally.add(i128::MAX).is_ok());
        assert!(matches!(
            tally.add(1),
            Err(WindowStoreError::AccountingOverflow)
        ));
        assert_eq!((tally.sum, tally.count), (i128::MAX, 1));
        assert!(tally.add(-2).is_ok());
        assert_eq!((tally.sum, tally.count), (i128::MAX - 2, 2));
        let mut unlisted = Tally::for_bucket("unlisted:native");
        assert!(unlisted.add(4).is_ok());
        assert!(matches!(
            unlisted.add(-1),
            Err(WindowStoreError::AccountingInvalid)
        ));
        assert_eq!((unlisted.sum, unlisted.count), (4, 1));
        assert!(matches!(
            unlisted.add(i128::MAX),
            Err(WindowStoreError::AccountingOverflow)
        ));
        assert_eq!((unlisted.sum, unlisted.count), (4, 1));
    }

    #[test]
    fn native_accumulation_overflow_is_atomic() {
        let amounts = ledger::NativeReservation {
            debit_stroops: 3,
            fee_stroops: 2,
        };
        let mut sum = i128::MAX - 5;
        assert!(add_native(&mut sum, amounts).is_ok());
        assert_eq!(sum, i128::MAX);
        assert!(matches!(
            add_native(&mut sum, amounts),
            Err(WindowStoreError::AccountingOverflow)
        ));
        assert_eq!(sum, i128::MAX);
    }

    /// Both payer views answer the trustline question of the account they
    /// read, for a held and for an absent trustline.
    #[test]
    fn payer_views_answer_the_observed_trustlines() {
        const ISSUER: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
        let trustline = BalanceView::new(
            AssetView::credit("USDC", ISSUER),
            "0".to_owned(),
            None,
            "0".to_owned(),
            "0".to_owned(),
        );
        let mut view = AccountView::new(
            ISSUER.to_owned(),
            1,
            1,
            vec![trustline],
            ThresholdsView::new(1, 1, 1, 1),
            vec![],
            None,
            None,
        );
        view.requested_trustlines = vec![
            AssetView::credit("USDC", ISSUER),
            AssetView::credit("EURC", ISSUER),
        ];
        let floor = FloorSource {
            observed: ObservedAccount::new(view.clone(), 100, 1_000, 900),
            confirmed: None,
            reserved_stroops: 0,
            readiness: crate::operational::OperationalReport {
                latest_ledger: 100,
                close_time_unix: 1,
                close_lag_seconds: 0,
            },
        };
        let passphrase = stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
        for payer in [PayerView::Floor(floor), PayerView::Plain(view)] {
            for (code, held) in [("USDC", true), ("EURC", false)] {
                assert_eq!(
                    payer.holds_trustline(&format!("{code}:{ISSUER}"), passphrase),
                    Some(held),
                    "{code} of {payer:?}"
                );
            }
        }
    }
}
