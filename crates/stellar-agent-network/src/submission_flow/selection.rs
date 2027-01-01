//! Decides which settlement steps a status lookup, a dispatch pass or an
//! operator clear may run.
//!
//! The decision uses the protection that authenticated records show for the
//! time when the operation opened. The profile's current protection never
//! replaces it. So a switch of the profile to standard protection does not let
//! the primary endpoint alone settle a protected operation. Current protection
//! only decides whether checked recovery may run now.

use stellar_agent_core::profile::ProtectionRequirements;
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::profile::schema::Profile;

use crate::policy_state::{
    BusinessId, ExposureOrigin, OperationStatus, PersistedWindowStore, StatusSelectors,
    StatusTarget, WindowStoreError,
};

#[derive(Debug, Clone, Copy)]
pub(in crate::submission_flow) enum Subject<'a> {
    /// A status target before its settlement readiness is known.
    Target(&'a StatusTarget),
    /// The transaction of one status lookup.
    Transaction {
        tx_hash: &'a str,
        /// The envelope that the receipt or the authenticated hold names, if
        /// either exists.
        envelope_hash: Option<&'a str>,
    },
    /// The exposure that an operator clear names.
    Exposure {
        tx_hash: &'a str,
        envelope_hash: &'a str,
    },
    /// A dispatch pass for an invocation that names this business id, if any.
    Dispatch(Option<&'a str>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::submission_flow) struct Selection {
    /// The protection the subject opened under, or the chain's default while it
    /// is ambiguous.
    requirements: ProtectionRequirements,
    /// The protection at opening is unknown, so the exposure may be neither
    /// settled on the primary's answer nor cleared.
    ambiguous: bool,
    /// Checked recovery runs. Always `false` while the profile is not
    /// protected.
    pub(in crate::submission_flow) recovery: bool,
    /// Only authenticated records and checked recovery answer for the hash. The
    /// primary endpoint's own status does not count.
    pub(in crate::submission_flow) managed: bool,
    /// The cached recovery results, the progress and the checked receipt repair
    /// apply to the hash.
    pub(in crate::submission_flow) cached: bool,
    /// The hash names a compacted record, which keeps no attempt to recover.
    pub(in crate::submission_flow) tombstone: bool,
}

#[cfg(any(test, feature = "test-hooks"))]
thread_local! {
    static SELECTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The number of security selections this thread has made, for tests that
/// prove both status surfaces and the dispatch pass delegate to one owner.
#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
#[must_use]
pub fn settlement_selections_for_test() -> usize {
    SELECTIONS.get()
}

/// Selects the settlement steps that `subject` admits.
///
/// Recovery also needs a profile that is protected now.
///
/// - On mainnet every transaction hash is recovered. The hash is managed when a
///   receipt, a hold or authenticated wallet material records it.
/// - On testnet a transaction hash is managed and recovered when it opened
///   under protection or its origin is ambiguous.
/// - A dispatch pass recovers when retained obligations need it and its
///   business id is not stored yet. A stored id replays or conflicts, so it
///   builds nothing.
///
/// # Errors
///
/// The refusal of the verified window read. A dispatch pass whose stored-id
/// read fails returns it too, and the caller then runs the legacy stage alone.
pub(in crate::submission_flow) fn settlement_selection(
    profile: &Profile,
    window: &PersistedWindowStore,
    subject: Subject<'_>,
) -> Result<Selection, WindowStoreError> {
    #[cfg(any(test, feature = "test-hooks"))]
    SELECTIONS.set(SELECTIONS.get() + 1);
    let mainnet = profile.chain_id.is_mainnet();
    let chain_default = if mainnet {
        crate::endpoint_identity::MAINNET_REQUIREMENTS
    } else {
        TESTNET_STANDARD
    };
    let mut selection = Selection {
        requirements: chain_default,
        ambiguous: false,
        recovery: false,
        managed: false,
        cached: false,
        tombstone: false,
    };
    match subject {
        Subject::Target(target) => {
            selection.requirements = target_requirements(
                &OperationStatus::new(window, profile),
                target,
                chain_default,
            )?;
        }
        Subject::Transaction {
            tx_hash,
            envelope_hash,
        } => {
            let status = OperationStatus::new(window, profile);
            let target = status
                .select(&StatusSelectors {
                    tx_hash: Some(tx_hash.to_owned()),
                    business_id: None,
                })?
                .ok();
            let requirements = target.as_ref().map_or(Ok(chain_default), |target| {
                target_requirements(&status, target, chain_default)
            })?;
            selection.requirements = requirements;
            let unlinked = target
                .as_ref()
                .is_none_or(|target| target.provenance.is_none());
            if unlinked && let Some(envelope) = envelope_hash {
                match window.exposure_origin(profile, tx_hash, envelope)? {
                    ExposureOrigin::Established(requirements) => {
                        selection.requirements = requirements
                    }
                    ExposureOrigin::Ambiguous => selection.ambiguous = true,
                }
            }
            selection.tombstone = match target.as_ref().and_then(|t| t.operation_id) {
                Some(id) => status.projection(&id)?.is_some_and(|p| p.compacted),
                None => false,
            };
            selection.managed = if mainnet {
                envelope_hash.is_some()
                    || match stellar_agent_core::hex::decode_hex32(tx_hash) {
                        Ok(hash) => status.owns_transaction(&hash)?,
                        Err(_) => false,
                    }
            } else {
                selection.requirements.is_protected() || selection.ambiguous
            };
            selection.cached = mainnet || selection.managed;
            selection.recovery = mainnet || selection.managed;
        }
        Subject::Exposure {
            tx_hash,
            envelope_hash,
        } => match window.exposure_origin(profile, tx_hash, envelope_hash)? {
            ExposureOrigin::Established(requirements) => selection.requirements = requirements,
            ExposureOrigin::Ambiguous => selection.ambiguous = true,
        },
        Subject::Dispatch(business_id) => {
            let stored = match business_id.map(BusinessId::parse) {
                Some(Ok(business_id)) => OperationStatus::new(window, profile)
                    .view(&business_id)?
                    .is_some(),
                Some(Err(_)) | None => false,
            };
            selection.recovery = !stored
                && OperationStatus::new(window, profile)
                    .recovery_requirements(None)?
                    .is_some();
        }
    }
    selection.recovery &= profile.protection_requirements().is_protected();
    Ok(selection)
}

const TESTNET_STANDARD: ProtectionRequirements =
    match ProtectionRequirements::derive(Caip2::Testnet, None) {
        Ok(requirements) => requirements,
        Err(_) => panic!("testnet derives standard requirements"),
    };

/// The protection of a target from its stored provenance, then from detached
/// recovery material, then from the chain's default.
fn target_requirements(
    status: &OperationStatus<'_>,
    target: &StatusTarget,
    chain_default: ProtectionRequirements,
) -> Result<ProtectionRequirements, WindowStoreError> {
    if let Some(provenance) = target.provenance {
        return provenance.requirements();
    }
    match target
        .tx_hash
        .as_deref()
        .and_then(|hash| stellar_agent_core::hex::decode_hex32(hash).ok())
    {
        Some(hash) => Ok(status
            .recovery_requirements(Some(&hash))?
            .unwrap_or(chain_default)),
        None => Ok(chain_default),
    }
}

/// The protection whose settlement readiness a status target needs before its
/// lookup may settle anything.
///
/// A target that opened protected keeps its requirements after the profile is
/// switched to standard. The answer comes from authenticated storage and sends
/// no request. The caller must verify the protected enablement when the
/// requirements are protected.
///
/// # Errors
///
/// Invalid stored provenance, or a refusal of the verified window read.
pub fn status_requirements(
    profile: &Profile,
    window: &PersistedWindowStore,
    target: &StatusTarget,
) -> Result<ProtectionRequirements, WindowStoreError> {
    settlement_selection(profile, window, Subject::Target(target))
        .map(|selection| selection.requirements)
}

/// What authenticated storage establishes about the exposure an operator clear
/// names.
///
/// It grants no authority to sign, submit or release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClearSelection {
    /// The protection the exposure opened under. For an ambiguous exposure this
    /// is the chain's default, standard on testnet, and the caller must check
    /// `ambiguous`.
    pub requirements: ProtectionRequirements,
    /// The protection at opening is unknown. The operator may not clear such an
    /// exposure. Only a clear that the audit history already records may
    /// finish.
    pub ambiguous: bool,
}

/// Classifies the exposure an operator clear names: the receipt or hold of
/// `tx_hash` under `envelope_hash`.
///
/// # Errors
///
/// The integrity, chain-scope, keyring or I/O refusal of the verified window
/// read.
pub fn clear_requirements(
    profile: &Profile,
    window: &PersistedWindowStore,
    tx_hash: &str,
    envelope_hash: &str,
) -> Result<ClearSelection, WindowStoreError> {
    settlement_selection(
        profile,
        window,
        Subject::Exposure {
            tx_hash,
            envelope_hash,
        },
    )
    .map(|selection| ClearSelection {
        requirements: selection.requirements,
        ambiguous: selection.ambiguous,
    })
}
