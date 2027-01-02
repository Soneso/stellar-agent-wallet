//! Store access and error mapping that the `approve` subcommands share.

use std::path::PathBuf;

use stellar_agent_core::approval::error::ApprovalError;
use stellar_agent_core::approval::{
    ApproverIdentity, AttestationBinding, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF,
    PendingApproval, PendingApprovalStore, approval_view_digest, open_with_retry,
    reload_shown_entry,
};
use stellar_agent_core::error::{ApprovalFailure, ValidationError, WalletError};
use stellar_agent_core::profile::loader::list_profiles;
use stellar_agent_core::profile::schema::default_approval_dir;

use crate::common::{
    ResolvedProfileName, resolve_profile_name, validate_path_component_ascii_safe,
};

/// The use window belongs to a committed consent and can differ from the request lifetime.
#[derive(Debug, serde::Serialize)]
pub(super) struct ExecutionExpiry {
    execution_expires_at_ms: u64,
    execution_expires_at_utc: String,
}

impl ExecutionExpiry {
    pub(super) fn new(execution_expires_at_ms: u64) -> Self {
        Self {
            execution_expires_at_ms,
            execution_expires_at_utc: stellar_agent_core::timefmt::unix_ms_to_rfc3339(
                execution_expires_at_ms,
            ),
        }
    }
}

pub(crate) fn approval_store_dir() -> Result<PathBuf, WalletError> {
    default_approval_dir().map_err(|_| {
        WalletError::Approval(ApprovalFailure::StoreDirError {
            detail: "could not determine approval store directory".to_owned(),
        })
    })
}

pub(super) fn approval_store_path(profile_name: &str) -> Result<PathBuf, WalletError> {
    Ok(approval_store_dir()?.join(format!("{profile_name}.toml")))
}

/// Refuses unsafe path components and explicit names known to have neither a saved
/// profile nor an approval store. `approve gc` and `approve list` put the name into
/// a path without the profile loader, which checks its form elsewhere.
pub(super) fn store_profile_name(flag: Option<&str>) -> Result<String, WalletError> {
    let ResolvedProfileName { name, source } = resolve_profile_name(flag);
    validate_path_component_ascii_safe(&name).map_err(|reason| {
        WalletError::Validation(ValidationError::ConfigInvalid {
            component: "profile",
            reason: format!("the profile name is not a valid profile name: {reason}"),
        })
    })?;
    if source.is_explicit()
        && list_profiles().is_ok_and(|saved| !saved.contains(&name))
        && approval_store_path(&name)?
            .try_exists()
            .is_ok_and(|exists| !exists)
    {
        return Err(WalletError::Validation(ValidationError::ProfileNotFound));
    }
    Ok(name)
}

pub(super) fn open_profile_store(profile_name: &str) -> Result<PendingApprovalStore, WalletError> {
    open_with_retry(
        &approval_store_path(profile_name)?,
        DEFAULT_RETRY_ATTEMPTS,
        DEFAULT_RETRY_BACKOFF,
    )
    .map_err(|e| approval_store_open_error(&e))
}

/// Collection can still use independent evidence if only the window read fails.
pub(super) struct ApprovalStates {
    pub profile: stellar_agent_core::profile::schema::Profile,
    pub states: Result<
        std::collections::BTreeMap<String, stellar_agent_network::policy_state::ApprovalState>,
        WalletError,
    >,
}

pub(super) fn approval_states(
    name: &str,
    inbox: Option<&mut [stellar_agent_core::approval::PendingApprovalView]>,
) -> Result<ApprovalStates, WalletError> {
    use stellar_agent_network::policy_state::{ApprovalStatus, PersistedWindowStore};

    let profile =
        crate::common::profile_access::load_profile_reconciled(&resolve_profile_name(Some(name)))
            .map_err(|error| error.to_wallet_error())?;
    let states = if inbox.is_none() || profile.protection_requirements().is_protected() {
        stellar_agent_network::keyring::init_platform_keyring_store()?;
        let store = PersistedWindowStore::for_profile(name);
        let status = ApprovalStatus::new(&store, &profile);
        match inbox {
            Some(views) => status.inbox_states(views),
            None => status.states_by_nonce(),
        }
        .map_err(stellar_agent_network::operation_entry::operation_refusal)
    } else {
        Ok(Default::default())
    };
    Ok(ApprovalStates { profile, states })
}

pub(super) fn approval_now_unix_ms() -> Result<u64, WalletError> {
    stellar_agent_core::timefmt::now_unix_ms().map_err(|e| {
        WalletError::Approval(ApprovalFailure::ClockError {
            detail: format!("system clock error: {e}"),
        })
    })
}

/// Returns `name` only when a profile of that name is stored.
///
/// A name that came from the caller and names nothing does not go into a report. An unreadable
/// profile directory drops the name too.
pub(super) fn saved_profile_name(name: String) -> Option<String> {
    list_profiles()
        .is_ok_and(|saved| saved.contains(&name))
        .then_some(name)
}

/// Maps a failed store open to an approval error, with its own wire code for a permission problem,
/// a wrong nonce length and a lock held by another writer. A caller that also writes the store can
/// get an unconfirmed write, which is `approval.record_failed`.
pub(crate) fn approval_store_open_error(e: &ApprovalError) -> WalletError {
    let detail = e.to_string();
    WalletError::Approval(match e {
        ApprovalError::Permission { .. } => ApprovalFailure::PermissionDenied { detail },
        ApprovalError::InvalidNonceLength { .. } => ApprovalFailure::InvalidNonceLength { detail },
        ApprovalError::WriterLocked => ApprovalFailure::WriterLocked {
            detail: "approval store is locked by another writer".to_owned(),
        },
        ApprovalError::UnconfirmedWrite { .. } => ApprovalFailure::RecordFailed { detail },
        _ => ApprovalFailure::StoreOpenFailed { detail },
    })
}

/// Opens the pending store again after a wait without its lock, and loads the entry previously
/// shown.
///
/// The caller must record the consent with the returned entry, because another process can change
/// the stored one during the wait.
///
/// # Errors
///
/// The refusals of [`approval_store_open_error`] and of [`reload_shown_entry`]. An entry whose
/// terms are no longer the shown ones refuses with `approval.presence_changed`.
pub(crate) fn reopen_shown_entry(
    store_path: &std::path::Path,
    binding: &AttestationBinding<'_>,
    shown: &PendingApproval,
) -> Result<(PendingApprovalStore, PendingApproval), WalletError> {
    let digest = approval_view_digest(shown, binding)?;
    let store = open_with_retry(store_path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
        .map_err(|error| approval_store_open_error(&error))?;
    // `shown` was validated against this process's user, which cannot change.
    let entry = reload_shown_entry(
        &store,
        &shown.approval_nonce,
        &ApproverIdentity::OsUid(shown.process_uid.clone()),
        &[],
        binding,
        Some(digest),
    )?;
    Ok((store, entry))
}

/// Both explicit sources must fail before the store creates its directory or lock.
#[cfg(test)]
#[allow(clippy::expect_used, reason = "test-only")]
pub(super) async fn assert_unknown_profile_refused(run: impl AsyncFn(Option<String>) -> i32) {
    let fixture = crate::common::refusal_fixture::RefusalFixture::new();
    let dir = default_approval_dir().expect("approval directory");
    let env_name = "missing_env_profile";
    for profile in [Some("missing_flag_profile".to_owned()), None] {
        let _scoped = profile.is_none().then(|| {
            stellar_agent_test_support::env_guard::ScopedEnvVar::new(
                stellar_agent_core::profile::PROFILE_ENV_VAR,
                Some(std::ffi::OsStr::new(env_name)),
            )
        });
        assert_eq!(run(profile).await, 1);
        fixture.assert_refusal(Some("validation.profile_not_found"), &[]);
        assert!(!dir.try_exists().expect("inspect approval directory"));
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    #[test]
    fn permission_error_uses_distinct_code() {
        let err = approval_store_open_error(&ApprovalError::Permission {
            detail: "approval dir mode is too permissive".to_owned(),
        });
        assert_eq!(err.code(), "approval.permission_denied");
    }

    #[test]
    fn invalid_nonce_length_error_uses_distinct_code() {
        let err = approval_store_open_error(&ApprovalError::InvalidNonceLength {
            expected: 22,
            actual: 10,
        });
        assert_eq!(err.code(), "approval.invalid_nonce_length");
    }

    #[test]
    fn writer_locked_error_uses_distinct_code() {
        let err = approval_store_open_error(&ApprovalError::WriterLocked);
        assert_eq!(err.code(), "approval.writer_locked");
        assert_eq!(err.message(), "approval store is locked by another writer");
    }

    #[test]
    fn an_unconfirmed_write_is_a_record_failure() {
        let err = approval_store_open_error(&ApprovalError::UnconfirmedWrite { source: None });
        assert_eq!(err.code(), "approval.record_failed");
        assert!(
            err.message().contains(
                "the store was written but not confirmed; run the command again. A refusal \
                 because the change is already there means that it took effect"
            ),
            "{err}"
        );
    }

    /// `approve gc` and `approve list` report an unreadable clock as
    /// `approval.clock_error`.
    #[test]
    fn an_unreadable_clock_is_the_approval_clock_error() {
        use stellar_agent_core::timefmt::{MockClock, test_clock};
        let _clock = test_clock::install(std::sync::Arc::new(MockClock::new(|| {
            Err(
                stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                    detail: "system clock is before UNIX_EPOCH".to_owned(),
                    source: None,
                },
            )
        })));
        let err = approval_now_unix_ms().unwrap_err();
        assert_eq!(err.code(), "approval.clock_error");
    }

    #[test]
    fn other_errors_use_generic_code() {
        let err = approval_store_open_error(&ApprovalError::NotFound);
        assert_eq!(err.code(), "approval.store_open_failed");
    }
}
