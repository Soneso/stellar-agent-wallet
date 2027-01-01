//! The current owner-signed policy of a protected profile, for consent.
//!
//! [`PresenceApprovalAuthority`] names a persisted profile and reads its owner
//! key, signed policy, pin and enablement from the wallet's own locations. No
//! request, environment overlay or caller supplies a path or a key.
//!
//! # When to read it
//!
//! A consent surface reads the policy before it issues a challenge, and again
//! after its browser, keyring and audit waits. The consumer of the approval
//! reads it once more. A policy that differs from the challenged one needs a
//! fresh consent, also when both list the same credential.
//!
//! The load that precedes a challenge is [`PresenceApprovalAuthority::load_current`],
//! which advances the pin. After that, wallet commands cannot bring back an
//! earlier policy, for example one with a credential that the owner removed.
//!
//! The loads that verify a stored approval in [`super::witness`] only compare, so
//! the use of an approval never moves the pin.
//!
//! # Locks
//!
//! The pin is compared under the policy-state lock of
//! [`crate::policy::state_lock`]. A request that consumes a challenge or writes
//! window state must hold that lock until its result is published, through
//! [`PresenceApprovalAuthority::admit`] or
//! [`PresenceApprovalAuthority::admit_exclusive`]. It takes the lock before the
//! pending approval store and before it consumes the challenge, so a busy lock
//! changes no stored state.

use crate::error::{ApprovalFailure, WalletError};
use crate::policy::PolicyError;
use crate::policy::pin::{self, PinScope, PinState};
use crate::policy::state_lock::{StateLockError, WindowStoreLock, WindowStoreReadLock};
use crate::policy::v1::PolicyStateStore;
use crate::policy::v1::verified::{
    OwnerKeySource, PinMode, PolicyLoad, check_signed_policy, load_verified_policy,
    load_verified_policy_against,
};
use crate::profile::schema::{PolicyEngineKind, Profile};
use crate::protected::verified_policy::{ProtectionsBody, VerifiedPolicy};

/// A protected profile whose signed policy lists the approval credentials.
#[derive(Clone)]
pub struct PresenceApprovalAuthority {
    profile_name: String,
}

impl std::fmt::Debug for PresenceApprovalAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MainnetApprovalAuthority")
            .field("profile_name", &self.profile_name)
            .finish()
    }
}

/// A verified policy with the persisted profile that it was loaded for.
#[derive(Debug, Clone)]
pub struct CurrentPresencePolicy {
    profile: Profile,
    policy: VerifiedPolicy,
}

impl CurrentPresencePolicy {
    /// Returns the persisted profile, without environment overlays.
    #[must_use]
    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    /// Returns the verified policy.
    #[must_use]
    pub fn policy(&self) -> &VerifiedPolicy {
        &self.policy
    }

    /// Returns the verified policy and drops the profile.
    #[must_use]
    pub fn into_policy(self) -> VerifiedPolicy {
        self.policy
    }

    /// Returns whether [`same_policy`] holds for this policy and `other`.
    #[must_use]
    pub fn is(&self, other: &VerifiedPolicy) -> bool {
        same_policy(&self.policy, other)
    }
}

/// A held policy-state lock of one profile. Dropping it releases the lock.
#[derive(Debug)]
pub struct PolicyAdmission {
    guard: AdmissionGuard,
}

#[derive(Debug)]
enum AdmissionGuard {
    Shared(WindowStoreReadLock),
    Exclusive(WindowStoreLock),
}

impl PolicyAdmission {
    /// Returns the exclusive guard that a write of this request runs under, or
    /// `None` for a shared admission.
    #[must_use]
    pub fn exclusive(&self) -> Option<&WindowStoreLock> {
        match &self.guard {
            AdmissionGuard::Exclusive(lock) => Some(lock),
            AdmissionGuard::Shared(_) => None,
        }
    }

    /// A guard for another window-state entry is refused.
    fn read_pin(
        &self,
        window_path: &std::path::Path,
        profile: &Profile,
    ) -> Result<PinState, PolicyError> {
        let scope = PinScope::for_profile(window_path, profile);
        match &self.guard {
            AdmissionGuard::Shared(lock) => pin::read_shared(lock, &scope),
            AdmissionGuard::Exclusive(lock) => pin::read(lock, &scope),
        }
        .map_err(PolicyError::from)
    }
}

/// Whether a load takes the lock itself or reads under a held admission. A second
/// lock in one request would conflict with an exclusive guard it already holds.
#[derive(Clone, Copy)]
enum PinRead<'a> {
    Mode(PinMode),
    Held(&'a PolicyAdmission),
}

/// Returns whether two verified policies have the same sequence, digest, owner and
/// scope.
#[must_use]
pub fn same_policy(a: &VerifiedPolicy, b: &VerifiedPolicy) -> bool {
    a.sequence() == b.sequence()
        && a.digest() == b.digest()
        && a.owner() == b.owner()
        && a.checked_requirements() == b.checked_requirements()
}

/// Returns the protections body of a policy that the loader checked for this
/// profile and chain.
pub(super) fn require_policy_scope<'a>(
    policy: &'a VerifiedPolicy,
    binding: &super::AttestationBinding<'_>,
) -> Result<&'a ProtectionsBody, WalletError> {
    let chain = binding
        .chain_id
        .parse::<crate::profile::caip2::Caip2>()
        .map_err(|_| {
            WalletError::Approval(ApprovalFailure::BindingMismatch {
                detail: "the approval binding names an unsupported chain".to_owned(),
            })
        })?;
    if policy
        .checked_requirements()
        .is_none_or(|scope| !scope.is_protected() || scope.chain() != chain)
    {
        return Err(unavailable("policy.scope"));
    }
    let Some(body) = policy.protections() else {
        return Err(unavailable("policy.scope"));
    };
    if body.profile != binding.profile_name || body.approval_credentials.is_empty() {
        return Err(unavailable("policy.scope"));
    }
    Ok(body)
}

fn unavailable(code: &str) -> WalletError {
    tracing::debug!(code, "protected approval policy unavailable");
    WalletError::Approval(ApprovalFailure::PresencePolicyUnavailable)
}

fn busy() -> WalletError {
    tracing::debug!("protected approval policy-state lock busy");
    WalletError::Approval(ApprovalFailure::PresencePolicyBusy)
}

fn lock_refusal(error: StateLockError) -> WalletError {
    match error {
        StateLockError::WriterLocked => busy(),
        StateLockError::Io { .. } => unavailable("policy.state_lock_io"),
    }
}

impl PresenceApprovalAuthority {
    /// Creates the authority of the persisted profile `name`.
    ///
    /// # Errors
    ///
    /// `approval.presence_policy_unavailable` for a name that is not a safe path
    /// component, and for `default`, which cannot be protected.
    pub fn for_profile(name: &str) -> Result<Self, WalletError> {
        crate::profile::name::validate_path_component_ascii_safe(name)
            .map_err(|_| unavailable("profile.invalid_name"))?;
        if name == "default" {
            return Err(unavailable("profile.default"));
        }
        Ok(Self {
            profile_name: name.to_owned(),
        })
    }

    /// Returns the profile name.
    #[must_use]
    pub fn profile_name(&self) -> &str {
        &self.profile_name
    }

    /// Loads the current policy and advances the pin to it.
    ///
    /// # Errors
    ///
    /// `approval.presence_policy_busy` when a conflicting lock stays held through
    /// the final retry. A held shared lock conflicts only when the pin must move.
    /// The caller may retry.
    ///
    /// `approval.presence_policy_unavailable` for any other failure. The pin may
    /// have advanced by then, because the enablement is checked after it.
    pub fn load_current(&self) -> Result<CurrentPresencePolicy, WalletError> {
        self.load(PinRead::Mode(PinMode::Advance))
    }

    /// Loads the current policy and compares it with the pin, without writing the
    /// pin or creating a lock file.
    ///
    /// # Errors
    ///
    /// `approval.presence_policy_busy` when a writer holds the lock through the
    /// final retry, and `approval.presence_policy_unavailable` for any other
    /// failure.
    pub fn load_current_compare_only(&self) -> Result<CurrentPresencePolicy, WalletError> {
        self.load(PinRead::Mode(PinMode::CompareOnly))
    }

    /// Takes the policy-state lock shared until the returned admission drops.
    ///
    /// A request takes it before it consumes a challenge or records a counter, and
    /// holds it until its result is published. No writer can move the pin in
    /// between. The policy file itself can still change, so each load verifies it
    /// again.
    ///
    /// Under this admission, the request reads the policy through
    /// [`Self::load_admitted`]. A [`Self::load_current`] that must move the pin
    /// would find the lock busy.
    ///
    /// # Errors
    ///
    /// `approval.presence_policy_unavailable` when the profile, the owner key, or
    /// the policy's signature or body is refused, or when the lock file is absent.
    /// [`Self::load_current`] creates that file.
    ///
    /// `approval.presence_policy_busy` when a writer holds the lock through the
    /// final retry. The pin is not compared yet, so a busy lock hides a rollback
    /// until the next attempt.
    pub fn admit(&self) -> Result<PolicyAdmission, WalletError> {
        self.admit_with(false)
    }

    /// Takes the policy-state lock exclusively until the returned admission drops,
    /// for a request that writes window state.
    ///
    /// The request reads the policy only through [`Self::load_admitted`] and writes
    /// only under [`PolicyAdmission::exclusive`]. Any other acquisition would
    /// conflict with its own lock.
    ///
    /// # Errors
    ///
    /// As [`Self::admit`], but a held shared lock is busy too.
    pub fn admit_exclusive(&self) -> Result<PolicyAdmission, WalletError> {
        self.admit_with(true)
    }

    fn admit_with(&self, exclusive: bool) -> Result<PolicyAdmission, WalletError> {
        let inputs = self.load_inputs()?;
        check_signed_policy(&inputs.policy_load(&self.profile_name))
            .map_err(|error| unavailable(error.wire_code()))?;
        let (window, key) = (
            &inputs.window_path,
            &inputs.profile.policy_window_state_key_id,
        );
        let guard = if exclusive {
            WindowStoreLock::acquire_existing_for_with_retry(window, key)
                .map(|guard| guard.map(AdmissionGuard::Exclusive))
        } else {
            WindowStoreReadLock::acquire_existing_for_with_retry(window, key)
                .map(|guard| guard.map(AdmissionGuard::Shared))
        };
        match guard {
            Ok(Some(guard)) => Ok(PolicyAdmission { guard }),
            Ok(None) => Err(unavailable("policy.pin_absent")),
            Err(error) => Err(lock_refusal(error)),
        }
    }

    /// Loads the current policy and compares it with the pin under `admission`.
    ///
    /// # Errors
    ///
    /// `approval.presence_policy_unavailable`, also for an admission of another
    /// window-state entry.
    pub fn load_admitted(
        &self,
        admission: &PolicyAdmission,
    ) -> Result<CurrentPresencePolicy, WalletError> {
        self.load(PinRead::Held(admission))
    }

    fn persisted_profile(&self) -> Result<(Profile, std::path::PathBuf), WalletError> {
        let name = self.profile_name.as_str();
        let profile_dir = crate::profile::schema::default_profile_dir()
            .map_err(|_| unavailable("profile.state_dir"))?;
        let profile =
            crate::profile::loader::load_from_dir_without_overlays(name, &profile_dir, None)
                .map_err(|_| unavailable("profile.load"))?;
        if crate::profile::name::derive_profile_name_from_owner_key(&profile) != Some(name) {
            return Err(unavailable("profile.owner_namespace"));
        }
        if !profile.protection_requirements().is_protected() {
            return Err(unavailable("profile.chain"));
        }
        if profile.policy.engine != PolicyEngineKind::V1 {
            return Err(unavailable("policy.engine"));
        }
        if !crate::protected::enablement::has_enablement_nonce(&profile)
            .map_err(|_| unavailable("protections.enablement_unreadable"))?
        {
            return Err(unavailable("protections.not_enabled"));
        }
        Ok((profile, profile_dir))
    }

    /// Takes no policy-state lock and does not compare the pin.
    pub(super) fn load_inputs(&self) -> Result<LoadInputs, WalletError> {
        let name = self.profile_name.as_str();
        let (profile, profile_dir) = self.persisted_profile()?;
        let owner = read_owner_key(&profile)?;
        let policy_path = crate::profile::schema::default_policy_dir()
            .map_err(|_| unavailable("policy.state_dir"))?
            .join(format!("{name}.toml"));
        let window_path = crate::profile::schema::default_policy_window_state_path_for(name);
        Ok(LoadInputs {
            profile,
            profile_dir,
            owner,
            policy_path,
            window_path,
        })
    }

    fn load(&self, pin: PinRead<'_>) -> Result<CurrentPresencePolicy, WalletError> {
        let name = self.profile_name.as_str();
        let inputs = self.load_inputs()?;
        let load = inputs.policy_load(name);
        let (profile, window_path) = (&inputs.profile, &inputs.window_path);
        let policy = match pin {
            PinRead::Mode(mode) => load_verified_policy(&load, PolicyStateStore::new(), mode),
            PinRead::Held(admission) => {
                admission.read_pin(window_path, profile).and_then(|state| {
                    load_verified_policy_against(&load, PolicyStateStore::new(), &state)
                })
            }
        }
        .map_err(|error| match error {
            PolicyError::StateLockBusy => busy(),
            error => unavailable(error.wire_code()),
        })?;
        crate::protected::enablement::verify_enablement_bindings(
            &policy,
            name,
            profile,
            &inputs.profile_dir,
            &crate::protected::enablement::read_enablement_nonce,
        )
        .map_err(|error| unavailable(error.code()))?;
        // The policy parser already refuses an empty list. This repeats the check,
        // because an empty list would make every assertion fail without a reason.
        if policy
            .protections()
            .is_none_or(|body| body.approval_credentials.is_empty())
        {
            return Err(unavailable("policy.approval_credentials"));
        }
        Ok(CurrentPresencePolicy {
            profile: inputs.profile,
            policy,
        })
    }
}

pub(super) struct LoadInputs {
    pub(super) profile: Profile,
    pub(super) profile_dir: std::path::PathBuf,
    owner: [u8; 32],
    policy_path: std::path::PathBuf,
    window_path: std::path::PathBuf,
}

impl LoadInputs {
    pub(super) fn policy_load<'a>(&'a self, name: &'a str) -> PolicyLoad<'a> {
        PolicyLoad {
            path: &self.policy_path,
            profile: &self.profile,
            profile_name: name,
            owner_pubkey: &self.owner,
            owner_source: OwnerKeySource::Keyring,
            window_path: &self.window_path,
        }
    }
}

/// Reads the owner public key. An entry in an older or undecodable form has its own
/// log code.
fn read_owner_key(profile: &Profile) -> Result<[u8; 32], WalletError> {
    match crate::profile::owner_key::read_enrolled_owner(profile) {
        Ok(Some(key)) => Ok(key),
        Err(WalletError::WalletState(crate::error::WalletStateError::KeyringCorrupted {
            ..
        })) => Err(unavailable("policy.owner_key_form")),
        Ok(None) | Err(_) => Err(unavailable("policy.missing_owner_key")),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use serial_test::serial;
    use stellar_agent_test_support::webauthn::{TestAuthenticator, fixture_authenticator};

    use super::*;
    use crate::approval::fixtures::error_code as refused;
    use crate::approval::protected_fixtures::ProtectedConsentFixture;

    fn delete(entry: &crate::profile::schema::KeyringEntryRef) {
        keyring_core::Entry::new(&entry.service, &entry.account)
            .unwrap()
            .delete_credential()
            .unwrap();
    }

    /// The authority names a persisted profile by a safe name, never
    /// `default`, and renders nothing but the name.
    #[test]
    fn authority_names_a_safe_non_default_profile() {
        for name in ["default", "../main", "", "a/b"] {
            assert_eq!(
                PresenceApprovalAuthority::for_profile(name)
                    .unwrap_err()
                    .code(),
                "approval.presence_policy_unavailable",
                "{name}"
            );
        }
        let authority = PresenceApprovalAuthority::for_profile("main").unwrap();
        assert_eq!(authority.profile_name(), "main");
        assert_eq!(
            format!("{authority:?}"),
            "MainnetApprovalAuthority { profile_name: \"main\" }"
        );
    }

    /// The load needs the enablement nonce, the owner key and a policy that
    /// verifies under it; each missing piece refuses with one code.
    #[test]
    #[serial]
    fn load_requires_an_enabled_profile_and_a_verified_policy() {
        let fixture = ProtectedConsentFixture::new("main");
        let current = fixture.authority().load_current().unwrap();
        assert!(current.is(&fixture.current_policy()));
        assert_eq!(current.profile().chain_id, fixture.profile().chain_id);
        assert_eq!(
            current
                .policy()
                .protections()
                .unwrap()
                .approval_credentials
                .len(),
            1
        );
        assert!(
            PresenceApprovalAuthority::for_profile("other")
                .unwrap()
                .load_current()
                .is_err()
        );

        let policy_path = fixture.policy_path();
        let signed = std::fs::read_to_string(&policy_path).unwrap();
        std::fs::write(&policy_path, signed.replace("sequence = 1", "sequence = 2")).unwrap();
        assert_eq!(
            refused(fixture.authority().load_current_compare_only()),
            "approval.presence_policy_unavailable",
            "an unsigned edit"
        );
        std::fs::write(&policy_path, &signed).unwrap();
        assert!(fixture.authority().load_current_compare_only().is_ok());

        delete(&crate::profile::schema::protections_enablement_entry_ref(
            &fixture.profile().policy_window_state_key_id,
        ));
        assert_eq!(
            refused(fixture.authority().load_current_compare_only()),
            "approval.presence_policy_unavailable",
            "no enablement"
        );
        drop(fixture);
        let fixture = ProtectedConsentFixture::new("main");
        delete(&fixture.profile().policy_owner_key_id);
        assert_eq!(
            refused(fixture.authority().load_current_compare_only()),
            "approval.presence_policy_unavailable",
            "no owner key"
        );
    }

    /// A policy-state writer that holds the lock through the final retry
    /// refuses both loads as busy, never as an unavailable policy, and a
    /// load after its release succeeds. An unsigned edit under a held lock
    /// stays unavailable.
    #[test]
    #[serial]
    fn a_held_policy_lock_answers_policy_busy() {
        let fixture = ProtectedConsentFixture::new("main");
        let window = crate::profile::schema::default_policy_window_state_path_for("main");
        let key = &fixture.profile().policy_window_state_key_id;
        let writer = crate::policy::state_lock::WindowStoreLock::acquire_for(&window, key).unwrap();
        for load in [
            PresenceApprovalAuthority::load_current_compare_only,
            PresenceApprovalAuthority::load_current,
        ] {
            assert_eq!(
                refused(load(&fixture.authority())),
                "approval.presence_policy_busy"
            );
        }
        let policy_path = fixture.policy_path();
        let signed = std::fs::read_to_string(&policy_path).unwrap();
        std::fs::write(&policy_path, signed.replace("sequence = 1", "sequence = 2")).unwrap();
        assert_eq!(
            refused(fixture.authority().load_current_compare_only()),
            "approval.presence_policy_unavailable",
            "an unsigned edit under a held lock"
        );
        drop(writer);
        std::fs::write(&policy_path, &signed).unwrap();
        assert!(fixture.authority().load_current_compare_only().is_ok());
        assert!(fixture.authority().load_current().is_ok());
    }

    /// The issuing load advances the pin, so a credential removal observed
    /// at a higher sequence cannot be rolled back; the compare-only load
    /// never advances it.
    #[test]
    #[serial]
    fn issuing_load_advances_the_pin_and_compare_only_does_not() {
        let mut fixture = ProtectedConsentFixture::new("main");
        let first = fixture.policy_body(1, &[&fixture_authenticator()]);
        let other = TestAuthenticator::from_seed([0x33; 32], vec![0x44; 16]);

        fixture.sign_policy(&[&other]);
        assert_eq!(
            fixture
                .authority()
                .load_current_compare_only()
                .unwrap()
                .policy()
                .sequence(),
            2
        );
        fixture.write_signed(&first);
        assert!(
            fixture.authority().load_current_compare_only().is_ok(),
            "the compare-only load left the pin at sequence 1"
        );

        let second = fixture.policy_body(2, &[&other]);
        fixture.write_signed(&second);
        assert_eq!(
            fixture
                .authority()
                .load_current()
                .unwrap()
                .policy()
                .sequence(),
            2
        );
        fixture.write_signed(&first);
        for load in [
            PresenceApprovalAuthority::load_current_compare_only,
            PresenceApprovalAuthority::load_current,
        ] {
            assert_eq!(
                refused(load(&fixture.authority())),
                "approval.presence_policy_unavailable",
                "the removal at sequence 2 is pinned"
            );
        }
    }
}
