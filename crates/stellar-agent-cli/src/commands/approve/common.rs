//! Shared helpers for the `approve` subcommand group.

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

use crate::common::{resolve_profile_name, validate_path_component_ascii_safe};

/// Resolves the approval directory or returns its approval-specific refusal.
pub(crate) fn approval_store_dir() -> Result<PathBuf, WalletError> {
    default_approval_dir().map_err(|_| {
        WalletError::Approval(ApprovalFailure::StoreDirError {
            detail: "could not determine approval store directory".to_owned(),
        })
    })
}

/// The pending-approval store file of `profile_name`:
/// `<approval_dir>/<profile_name>.toml`.
pub(super) fn approval_store_path(profile_name: &str) -> Result<PathBuf, WalletError> {
    Ok(approval_store_dir()?.join(format!("{profile_name}.toml")))
}

/// Resolves the profile name of `approve gc` and `approve list`.
///
/// Both commands join the name into the store path without the profile
/// loader, which validates names on the other paths, so it is validated
/// here and a name that would leave the data root is refused.
pub(super) fn store_profile_name(flag: Option<&str>) -> Result<String, WalletError> {
    let name = resolve_profile_name(flag).name;
    validate_path_component_ascii_safe(&name).map_err(|reason| {
        WalletError::Validation(ValidationError::ConfigInvalid {
            component: "profile",
            reason: format!("the profile name is not a valid profile name: {reason}"),
        })
    })?;
    Ok(name)
}

/// Opens the pending-approval store of `profile_name` with the default retry.
pub(super) fn open_profile_store(profile_name: &str) -> Result<PendingApprovalStore, WalletError> {
    open_with_retry(
        &approval_store_path(profile_name)?,
        DEFAULT_RETRY_ATTEMPTS,
        DEFAULT_RETRY_BACKOFF,
    )
    .map_err(|e| approval_store_open_error(&e))
}

/// The current Unix time in milliseconds, or `approval.clock_error`.
pub(super) fn approval_now_unix_ms() -> Result<u64, WalletError> {
    stellar_agent_core::timefmt::now_unix_ms().map_err(|e| {
        WalletError::Approval(ApprovalFailure::ClockError {
            detail: format!("system clock error: {e}"),
        })
    })
}

/// Reports include a profile name only when it appears in the saved-profile
/// directory. If that directory cannot be read, the name is omitted.
pub(super) fn saved_profile_name(name: String) -> Option<String> {
    list_profiles()
        .is_ok_and(|saved| saved.contains(&name))
        .then_some(name)
}

/// Maps an [`ApprovalError`] from opening the pending-approval store onto a
/// [`WalletError::Approval`] carrying a distinct wire code per failure class.
///
/// The `approve`, `approve gc`, and `approve list` paths
/// share this mapping for store-open failures from `open_with_retry`. A caller
/// that also writes the store can get an unconfirmed write, which is
/// `approval.record_failed` because the store opened.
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

/// Opens the pending store again after a wait that held no store lock, and
/// loads the entry whose terms the command `shown` to the owner.
///
/// The caller records its consent with the entry this returns: another process
/// can change the stored entry while a question, a passkey ceremony or a keyring
/// waits.
///
/// # Errors
///
/// The refusals of [`approval_store_open_error`], and those of
/// [`reload_shown_entry`], among them `approval.presence_changed` for an entry
/// whose terms are no longer the shown ones.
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
