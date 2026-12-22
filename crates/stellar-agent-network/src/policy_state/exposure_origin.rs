//! The opening protection of one submission exposure: the hold or receipt
//! that a status lookup, a reconciliation pass or an operator clear selects.
//!
//! A hold stores its chain scope, an optional witness anchor and its
//! submission identity, and no protection setting; a receipt is display data.
//! The classification therefore reads only authenticated facts of one window
//! image and the profile's stored protection, and it is fail-closed: an
//! unlinked testnet exposure is ordinary only when nothing shows protection.

use stellar_agent_core::profile::ProtectionRequirements;
use stellar_agent_core::profile::schema::Profile;

use super::WindowStoreError;
use super::operations::{linked_provenance, retains_protected_provenance};
use super::store::{ChainScope, PersistedWindowStore, WireFile, collect_pending};

/// What authenticated storage establishes about the protection an exposure
/// opened under. It grants no signing, submission or release authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExposureOrigin {
    /// Linked operation provenance establishes the opening requirements
    /// when its exposed attempt names the envelope and matches the chain.
    /// Unlinked mainnet exposure is protected. Unlinked testnet exposure is
    /// standard only without protection evidence.
    Established(ProtectionRequirements),
    /// An unlinked testnet exposure whose profile, stored profile file,
    /// window or witness anchor shows protection.
    /// Invalid linked provenance or a different chain also leaves the opening
    /// setting unknown, preventing legacy settlement and new operator clears.
    /// With `--acknowledge`, receipt clear can finish a clear already recorded
    /// for the envelope in authenticated audit history, subject to untimed-exposure acknowledgements.
    Ambiguous,
}

impl ExposureOrigin {
    /// Whether the exposure is ordinary: established standard testnet.
    #[must_use]
    pub fn is_ordinary(self) -> bool {
        matches!(self, Self::Established(requirements) if !requirements.is_protected())
    }
}

impl PersistedWindowStore {
    /// Classifies the exposure of `tx_hash` under the envelope
    /// `envelope_hash`, from one authenticated read of the window.
    ///
    /// A hold whose reservation the window still holds contributes its
    /// witness anchor. See [`ExposureOrigin`] for the rule.
    ///
    /// # Errors
    ///
    /// Every integrity, chain-scope, keyring and I/O error of the verified
    /// read; an unreadable window classifies nothing.
    pub fn exposure_origin(
        &self,
        profile: &Profile,
        tx_hash: &str,
        envelope_hash: &str,
    ) -> Result<ExposureOrigin, WindowStoreError> {
        self.require_chain_scope(profile, &ChainScope::for_chain(profile.chain_id))?;
        let wire = self.read_for_inspection(profile)?;
        let anchored = match &wire {
            Some(wire) => collect_pending(wire)?
                .iter()
                .any(|hold| hold.id == envelope_hash && hold.submission_anchor.is_some()),
            None => false,
        };
        Ok(self.classify_exposure(wire.as_ref(), profile, tx_hash, envelope_hash, anchored))
    }

    /// The one classification of an exposure's opening protection, over the
    /// verified image `wire` of the profile's window.
    ///
    /// 1. An operation attempt that exposed `tx_hash` and names
    ///    `envelope_hash` gives its stored provenance; one outside the
    ///    window's chain or invalid is ambiguous.
    /// 2. Otherwise a mainnet exposure is protected.
    /// 3. Otherwise testnet exposure requires the absence of protection evidence
    ///    to be ordinary. Current requirements must be standard, and stored
    ///    profile evidence must show no protection; an unreadable file is conservative.
    ///    No retained operation, tombstone or approval may have protected or
    ///    invalid provenance. No authorization may lack an operation link. No stored
    ///    recovery subject may name `tx_hash`; a subject of another transaction is no
    ///    evidence. The exposure must also carry no witness anchor (`anchored`).
    /// 4. Every other exposure is ambiguous.
    pub(super) fn classify_exposure(
        &self,
        wire: Option<&WireFile>,
        profile: &Profile,
        tx_hash: &str,
        envelope_hash: &str,
        anchored: bool,
    ) -> ExposureOrigin {
        ExposureOrigin::classify(
            wire,
            profile,
            self.stored_protection_evidence(profile),
            tx_hash,
            envelope_hash,
            anchored,
        )
    }
}

impl ExposureOrigin {
    /// Classifies authenticated exposure material, including the caller's
    /// stored-profile evidence, for settlement and detached recovery.
    pub(super) fn classify(
        wire: Option<&WireFile>,
        profile: &Profile,
        stored_protection: bool,
        tx_hash: &str,
        envelope_hash: &str,
        anchored: bool,
    ) -> Self {
        let chain = profile.chain_id;
        let hash = stellar_agent_core::hex::decode_hex32(tx_hash).ok();
        let linked = wire
            .zip(hash)
            .and_then(|(wire, hash)| linked_provenance(wire, &hash, envelope_hash));
        if let Some(stored) = linked {
            return match stored.requirements() {
                Ok(requirements) if requirements.chain() == chain => {
                    ExposureOrigin::Established(requirements)
                }
                _ => ExposureOrigin::Ambiguous,
            };
        }
        if chain.is_mainnet() {
            return ExposureOrigin::Established(profile.protection_requirements());
        }
        let evidence = profile.protection_requirements().is_protected()
            || stored_protection
            || wire.is_some_and(|wire| {
                retains_protected_provenance(wire)
                    || wire
                        .authorizations
                        .iter()
                        .any(|authorization| authorization.operation.is_none())
                    || wire
                        .detached_recovery
                        .iter()
                        .any(|subject| Some(subject.tx_hash) == hash)
            })
            || anchored;
        if evidence {
            ExposureOrigin::Ambiguous
        } else {
            ExposureOrigin::Established(profile.protection_requirements())
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]

    use super::*;

    /// A witness anchor alone shows protection: an unlinked testnet hold that
    /// carries one is ambiguous under a standard profile and a window without
    /// records, while the same hold without it is ordinary standard testnet.
    #[test]
    #[serial_test::serial]
    fn an_anchor_alone_makes_an_unlinked_testnet_exposure_ambiguous() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let dir = tempfile::TempDir::new().unwrap();
        let profile =
            Profile::builder_testnet_named("anchor", "s-anchor", "acct", "n-svc", "n-acct").build();
        let store = PersistedWindowStore::at_path(dir.path().join("anchor.window"));
        let tx_hash = "ab".repeat(32);
        let envelope = "cd".repeat(32);
        let ordinary = store.classify_exposure(None, &profile, &tx_hash, &envelope, false);
        assert!(ordinary.is_ordinary(), "{ordinary:?}");
        assert_eq!(
            ordinary,
            ExposureOrigin::Established(profile.protection_requirements())
        );
        assert_eq!(
            store.classify_exposure(None, &profile, &tx_hash, &envelope, true),
            ExposureOrigin::Ambiguous
        );
    }

    /// A protected current profile alone shows protection: with no stored
    /// profile file, no window and no anchor, an unlinked testnet exposure is
    /// ambiguous under it and ordinary under the standard profile.
    #[test]
    #[serial_test::serial]
    fn a_protected_current_profile_alone_makes_an_unlinked_testnet_exposure_ambiguous() {
        use stellar_agent_core::profile::ProtectionSetting;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let dir = tempfile::TempDir::new().unwrap();
        let store = PersistedWindowStore::at_path(dir.path().join("current.window"));
        let build = |setting| {
            Profile::builder_testnet_named("current", "s-current", "acct", "n-svc", "n-acct")
                .protections(setting)
                .build()
        };
        let (tx_hash, envelope) = ("ab".repeat(32), "cd".repeat(32));
        let standard = build(ProtectionSetting::Standard);
        assert!(
            !store.stored_protection_evidence(&standard),
            "no stored file"
        );
        assert!(
            store
                .classify_exposure(None, &standard, &tx_hash, &envelope, false)
                .is_ordinary()
        );
        assert_eq!(
            store.classify_exposure(
                None,
                &build(ProtectionSetting::MainnetEquivalent),
                &tx_hash,
                &envelope,
                false
            ),
            ExposureOrigin::Ambiguous
        );
    }

    /// The stored profile file shows protection when it selects protected
    /// requirements or cannot be read. It shows none when it is standard or
    /// absent, and when its name or directory cannot be determined.
    #[test]
    #[serial_test::serial]
    fn stored_profile_evidence_reads_the_profile_file() {
        use stellar_agent_core::profile::ProtectionSetting;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let dir = tempfile::TempDir::new().unwrap();
        let standard =
            Profile::builder_testnet_named("stored", "s-stored", "acct", "n-svc", "n-acct").build();
        let protected =
            Profile::builder_testnet_named("stored", "s-stored", "acct", "n-svc", "n-acct")
                .protections(ProtectionSetting::MainnetEquivalent)
                .build();
        let store = PersistedWindowStore::at_path(dir.path().join("stored.window"))
            .with_profile_directory("stored", dir.path().to_owned());
        let save = |profile: &Profile| {
            stellar_agent_core::profile::loader::save_to_dir("stored", profile, dir.path())
                .unwrap();
        };

        assert!(!store.stored_protection_evidence(&standard), "absent");
        save(&protected);
        assert!(store.stored_protection_evidence(&standard), "protected");
        save(&standard);
        assert!(!store.stored_protection_evidence(&standard), "standard");
        std::fs::write(dir.path().join("stored.toml"), "version = [").unwrap();
        assert!(store.stored_protection_evidence(&standard), "unreadable");

        // A store without a name, for a profile whose owner coordinate names
        // none, has no stored file to read.
        let unnamed_store = PersistedWindowStore::at_path(dir.path().join("unnamed.window"));
        let mut unnamed = protected.clone();
        unnamed.policy_owner_key_id.service = "not-an-owner-service".to_owned();
        assert!(
            !unnamed_store.stored_protection_evidence(&unnamed),
            "name unknown"
        );
    }
}
