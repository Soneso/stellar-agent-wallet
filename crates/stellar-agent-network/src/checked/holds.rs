//! Sizes the window entries that an authorization holds.

use stellar_agent_core::policy::v1::criteria::state_store::{WindowEntry, compose_window_entries};
use stellar_agent_core::policy::v1::{PolicyEngineV1, ValueClass};
use stellar_agent_core::policy::{Evaluation, PolicyError, ToolDescriptor};
use stellar_agent_core::profile::schema::Profile;

/// The value an evaluation permits: its effects, or read-only without effects.
#[must_use]
pub(in crate::checked) fn value_class(evaluation: &Evaluation) -> ValueClass {
    evaluation
        .value_effects
        .clone()
        .map_or(ValueClass::ReadOnly, ValueClass::Value)
}

/// Sizes the evaluation of the called tool and, for a toolset call, the outer
/// one, and composes both into the entries to hold.
///
/// Each evaluation keeps its own recipient classes, so a rule that lists the
/// recipient in one tool does not lower what the other tool holds.
///
/// The caller must check that both evaluations permit the same payment and come
/// from the same engine and policy instant. The result grants no authority.
///
/// # Errors
///
/// The sizing error of a criterion, or an error for entries that cannot be
/// composed.
pub(crate) fn size_evaluated_holds(
    engine: &PolicyEngineV1,
    profile: &Profile,
    routed: (&ToolDescriptor, &Evaluation),
    outer: Option<(&ToolDescriptor, &Evaluation)>,
    now_ms: u64,
) -> Result<Vec<WindowEntry>, PolicyError> {
    let size = |(tool, evaluation): (&ToolDescriptor, &Evaluation)| {
        engine.size_window_entries(tool, profile, &value_class(evaluation), now_ms)
    };
    let routed = size(routed)?;
    let outer = outer.map(size).transpose()?;
    compose_window_entries(&routed, outer.as_deref())
}
