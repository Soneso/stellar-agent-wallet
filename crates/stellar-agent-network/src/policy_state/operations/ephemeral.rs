//! Process-local memory storage for standard-testnet no-ID operations.

use stellar_agent_core::profile::ProtectionRequirements;
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::profile::name::profile_name_for_approval;
use stellar_agent_core::profile::schema::Profile;

use super::{NAME_MAX, invalid};
use crate::policy_state::WindowStoreError;
use crate::policy_state::store::{ChainScope, WIRE_VERSION_OPERATION_PROVENANCE, WireFile};

/// Process-local owner for standard-testnet operations without a business id.
///
/// Discards state on drop, and compaction removes finished records without
/// tombstones; never creates files, locks, keyring entries, or counters.
/// Minting and `run_held` refuse with `UnexpectedState`.
#[derive(Debug)]
pub struct EphemeralOperations {
    profile_name: String,
    requirements: ProtectionRequirements,
    chain_scope: ChainScope,
    wire: WireFile,
}

impl EphemeralOperations {
    /// Creates an empty memory store for a standard-testnet `profile`.
    ///
    /// # Errors
    /// Refuses protected or mainnet profiles, bad passphrases, or invalid names.
    pub fn new(profile: &Profile) -> Result<Self, WindowStoreError> {
        let requirements = profile.protection_requirements();
        if requirements.is_protected() || requirements.chain() != Caip2::Testnet {
            return Err(invalid("ephemeral operations require standard testnet"));
        }
        let chain_scope = ChainScope::for_profile(profile)?;
        let profile_name = profile_name_for_approval(profile);
        if profile_name.is_empty() || profile_name.len() > NAME_MAX {
            return Err(invalid("the profile name exceeds its allowance"));
        }
        Ok(Self {
            profile_name,
            requirements,
            chain_scope,
            wire: WireFile {
                version: WIRE_VERSION_OPERATION_PROVENANCE,
                chain_scope: Some(chain_scope),
                ..WireFile::default()
            },
        })
    }

    /// Checked in-memory revision, advanced only on committed steps.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.wire.generation
    }

    pub(super) fn check_profile(&self, profile: &Profile) -> Result<(), WindowStoreError> {
        if ChainScope::for_profile(profile)? != self.chain_scope {
            return Err(WindowStoreError::ChainMismatch);
        }
        if profile.protection_requirements() != self.requirements
            || profile_name_for_approval(profile) != self.profile_name
        {
            return Err(invalid(
                "ephemeral profile identity or requirements changed",
            ));
        }
        Ok(())
    }

    pub(super) fn snapshot(&self) -> &WireFile {
        &self.wire
    }

    pub(super) fn commit(&mut self, next: WireFile) {
        self.wire = next;
    }
}
