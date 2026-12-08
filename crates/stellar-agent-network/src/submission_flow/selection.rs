//! The one security selection that the status lookup, the dispatch-time
//! reconciliation pass and the operator clear share.
//!
//! Each caller names its subject. The selection reads the authenticated
//! window: a selected target's normalized opening provenance, and for an
//! exposure the [`ExposureOrigin`] classification. It never reads the current
//! protection setting in place of stored provenance, a receipt field or the
//! build, and it sends no request.

use stellar_agent_core::profile::ProtectionRequirements;
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::profile::schema::Profile;

use crate::policy_state::{
    BusinessId, ExposureOrigin, OperationStatus, PersistedWindowStore, StatusSelectors,
    StatusTarget, WindowStoreError,
};

/// What one selection is asked about.
#[derive(Debug, Clone, Copy)]
pub(in crate::submission_flow) enum Subject<'a> {
    /// A status target the surfaces resolved, before settlement readiness.
    Target(&'a StatusTarget),
    /// One status lookup's transaction hash; `recorded` when a receipt or a
    /// hold records it.
    Transaction {
        /// The validated transaction hash.
        tx_hash: &'a str,
        /// Whether a receipt or an authenticated hold records the hash.
        recorded: bool,
    },
    /// The exposure an operator clear names by envelope.
    Exposure {
        /// The transaction hash of the receipt or hold.
        tx_hash: &'a str,
        /// The envelope hash the clear names.
        envelope_hash: &'a str,
    },
    /// A dispatch pass for an invocation naming `business_id`.
    Dispatch(Option<&'a str>),
}

/// The settlement steps one subject admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::submission_flow) struct Selection {
    /// The opening requirements of the subject, or of the profile's chain
    /// for an ambiguous exposure.
    requirements: ProtectionRequirements,
    /// The exposure's opening setting is unknown: neither settled nor
    /// cleared.
    ambiguous: bool,
    /// The recovery driver runs: on mainnet, and for a dispatch pass only
    /// when it replays no stored business id. The operation expiry edges
    /// follow the profile's chain alone.
    pub(in crate::submission_flow) recovery: bool,
    /// Only authenticated records answer for the hash: the cached recovery
    /// projection runs, and the primary endpoint is never asked.
    pub(in crate::submission_flow) managed: bool,
    /// Whether the cached recovery projection, progress and checked receipt
    /// repair run for the hash.
    pub(in crate::submission_flow) cached: bool,
    /// The hash selects a compacted tombstone.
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

/// Selects the settlement steps `subject` admits under `profile`.
///
/// - A status target takes its normalized stored provenance; a hash no
///   retained operation exposed takes the profile's chain, standard off
///   mainnet.
/// - A status hash on mainnet runs the recovery driver and is managed when a
///   receipt, a hold or authenticated wallet material records it. On testnet
///   it is managed when the operation or tombstone it selects opened under
///   protected provenance; its paired recovery engine does not run, so only the
///   cached projection runs.
/// - An exposure takes its [`ExposureOrigin`]. An ambiguous exposure establishes
///   no opening requirements; the selection keeps the chain's default
///   requirements and sets `ambiguous`.
/// - A dispatch pass runs the recovery stage on mainnet, unless its business
///   id is already stored.
///
/// # Errors
///
/// The verified window's integrity, keyring, clock and I/O error. A
/// dispatch pass whose stored-id read fails returns that error; the caller
/// runs the legacy stage alone.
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
        recovery: mainnet,
        managed: false,
        cached: mainnet,
        tombstone: false,
    };
    match subject {
        Subject::Target(target) => {
            selection.requirements = target_requirements(target, chain_default)?;
        }
        Subject::Transaction { tx_hash, recorded } => {
            let status = OperationStatus::new(window, profile);
            let target = status
                .select(&StatusSelectors {
                    tx_hash: Some(tx_hash.to_owned()),
                    business_id: None,
                })?
                .ok();
            let requirements = target.as_ref().map_or(Ok(chain_default), |target| {
                target_requirements(target, chain_default)
            })?;
            selection.requirements = requirements;
            selection.tombstone = match target.as_ref().and_then(|t| t.operation_id) {
                Some(id) => status.projection(&id)?.is_some_and(|p| p.compacted),
                None => false,
            };
            selection.managed = if mainnet {
                recorded
                    || match stellar_agent_core::hex::decode_hex32(tx_hash) {
                        Ok(hash) => status.owns_transaction(&hash)?,
                        Err(_) => false,
                    }
            } else {
                requirements.is_protected()
            };
            selection.cached = mainnet || selection.managed;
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
            selection.recovery = mainnet && !stored;
        }
    }
    Ok(selection)
}

/// The requirements of a testnet subject that no retained operation names.
const TESTNET_STANDARD: ProtectionRequirements =
    match ProtectionRequirements::derive(Caip2::Testnet, None) {
        Ok(requirements) => requirements,
        Err(_) => panic!("testnet derives standard requirements"),
    };

/// The opening requirements of a selected target: its normalized stored
/// provenance, or `chain_default` for a hash no retained operation exposed.
fn target_requirements(
    target: &StatusTarget,
    chain_default: ProtectionRequirements,
) -> Result<ProtectionRequirements, WindowStoreError> {
    target
        .provenance
        .map_or(Ok(chain_default), |provenance| provenance.requirements())
}

/// The opening requirements whose settlement readiness a selected status
/// target needs before its lookup may settle: its normalized stored
/// provenance, or the profile's chain for a hash no retained operation
/// exposed. Protected requirements need the protected enablement; a target
/// that opened protected keeps them after the profile is switched to
/// standard. The answer reads no storage and sends no request.
///
/// # Errors
///
/// [`WindowStoreError::Invalid`] for invalid stored provenance.
pub fn status_requirements(
    profile: &Profile,
    window: &PersistedWindowStore,
    target: &StatusTarget,
) -> Result<ProtectionRequirements, WindowStoreError> {
    settlement_selection(profile, window, Subject::Target(target))
        .map(|selection| selection.requirements)
}

/// What the shared selection establishes about the exposure an operator
/// clear names. It grants no signing, submission or release authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClearSelection {
    /// The exposure's opening requirements. For an ambiguous exposure these
    /// are the chain's own, standard on testnet, under which only a clear
    /// the audit history already records may finish.
    pub requirements: ProtectionRequirements,
    /// No operation links the testnet exposure, and the profile, its stored
    /// file, the window or the hold's witness anchor shows protection, so
    /// its opening setting is unknown. Such an exposure is not the
    /// operator's to clear.
    pub ambiguous: bool,
}

/// Selects the exposure an operator clear names: the receipt or hold of
/// `tx_hash` under the envelope `envelope_hash`.
///
/// # Errors
///
/// The verified window's integrity, chain-scope, keyring and I/O error.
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
