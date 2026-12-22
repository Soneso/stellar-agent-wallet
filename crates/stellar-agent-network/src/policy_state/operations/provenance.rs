//! Versioned operation protection provenance and profile-scope checks.

use serde::{Deserialize, Serialize};
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::profile::name::profile_name_for_approval;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_core::profile::{ProtectionRequirements, ProtectionSetting};

use super::{OperationHandle, OperationId, invalid, records, tombstones};
use crate::policy_state::WindowStoreError;
use crate::policy_state::store::{ChainScope, WireFile};

const VERSION_EXPLICIT: u32 = 1;
const LEGACY_MAINNET: OperationProvenance = OperationProvenance {
    version: 0,
    chain: Caip2::Mainnet,
    protections: ProtectionSetting::MainnetEquivalent,
};

/// Descriptive chain and protection provenance of one operation; never grants signing authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationProvenance {
    version: u32,
    chain: Caip2,
    protections: ProtectionSetting,
}

impl OperationProvenance {
    /// Builds version-1 provenance from derived profile requirements.
    #[must_use]
    pub const fn for_requirements(req: ProtectionRequirements) -> Self {
        Self {
            version: VERSION_EXPLICIT,
            chain: req.chain(),
            protections: req.setting(),
        }
    }

    /// Actual Stellar chain under which the operation opened.
    #[must_use]
    pub(crate) const fn chain(self) -> Caip2 {
        self.chain
    }

    /// Effective protection setting under which the operation opened.
    #[must_use]
    pub(crate) const fn setting(self) -> ProtectionSetting {
        self.protections
    }

    /// Derives [`ProtectionRequirements`] via [`ProtectionRequirements::derive`].
    ///
    /// # Errors
    /// Returns [`WindowStoreError::Invalid`] when chain and setting are invalid.
    pub(crate) fn requirements(self) -> Result<ProtectionRequirements, WindowStoreError> {
        ProtectionRequirements::derive(self.chain, Some(self.protections))
            .map_err(|_| invalid("invalid operation provenance"))
    }
}

pub(super) fn normalized(explicit: Option<OperationProvenance>) -> OperationProvenance {
    explicit.unwrap_or(LEGACY_MAINNET)
}

pub(super) fn is_protected(explicit: Option<OperationProvenance>) -> bool {
    normalized(explicit)
        .requirements()
        .is_ok_and(|requirements| requirements.is_protected())
}

pub(in crate::policy_state) fn for_id(
    wire: Option<&WireFile>,
    id: OperationId,
) -> Option<OperationProvenance> {
    let w = wire?;
    records(w)
        .iter()
        .find(|r| r.id == id)
        .map(|r| r.provenance)
        .or_else(|| {
            tombstones(w)
                .iter()
                .find(|t| t.id == id)
                .map(|t| t.provenance)
        })
        .map(normalized)
}

pub(in crate::policy_state) fn resolve(
    explicit: Option<OperationProvenance>,
    chain: Option<Caip2>,
    scope: Option<ChainScope>,
) -> Result<OperationProvenance, WindowStoreError> {
    let scope = scope.ok_or(WindowStoreError::ChainUnverifiable)?;
    scope.validate()?;
    match explicit {
        Some(p) if p.version != VERSION_EXPLICIT => Err(invalid("unsupported provenance version")),
        Some(p) => {
            p.requirements()?;
            if p.chain != scope.chain() || chain.is_some_and(|c| c != p.chain) {
                return Err(invalid("provenance disagrees with chain scope"));
            }
            Ok(p)
        }
        None if scope.chain().is_mainnet() && chain.is_none_or(Caip2::is_mainnet) => {
            Ok(LEGACY_MAINNET)
        }
        None => Err(invalid(
            "non-mainnet operation requires explicit provenance",
        )),
    }
}

pub(in crate::policy_state) fn has_explicit_provenance(wire: &WireFile) -> bool {
    records(wire).iter().any(|r| r.provenance.is_some())
        || tombstones(wire).iter().any(|t| t.provenance.is_some())
}

pub(in crate::policy_state) fn check_scope(
    w: &WireFile,
    s: ChainScope,
) -> Result<(), WindowStoreError> {
    for r in records(w) {
        resolve(r.provenance, Some(r.chain_id), Some(s))?;
    }
    for t in tombstones(w) {
        resolve(t.provenance, None, Some(s))?;
    }
    Ok(())
}

pub(in crate::policy_state) fn check_records_profile(
    w: &WireFile,
    profile: &Profile,
) -> Result<(), WindowStoreError> {
    let expected = profile_name_for_approval(profile);
    if records(w).iter().any(|r| r.profile != expected) {
        return Err(invalid("operation record profile disagrees with caller"));
    }
    Ok(())
}

pub(super) fn check_attempt(
    handle: &OperationHandle,
    wire: Option<&WireFile>,
    profile: &Profile,
) -> Result<(), WindowStoreError> {
    if let Some(w) = wire {
        check_records_profile(w, profile)?;
    }
    let current = profile.protection_requirements();
    let scope = wire.and_then(|w| w.chain_scope);
    let rec = wire.and_then(|w| records(w).iter().find(|r| r.id == handle.id()));
    let stored = match rec {
        Some(r) => resolve(r.provenance, Some(r.chain_id), scope)?,
        None => handle.provenance(),
    };
    if stored.chain() != current.chain() || handle.provenance().chain() != stored.chain() {
        return Err(WindowStoreError::ChainMismatch);
    }
    if rec.is_some_and(|r| r.business_id != handle.business_id)
        || stored != handle.provenance()
        || stored.setting() != current.setting()
    {
        return Err(WindowStoreError::BusinessIdConflict);
    }
    Ok(())
}
