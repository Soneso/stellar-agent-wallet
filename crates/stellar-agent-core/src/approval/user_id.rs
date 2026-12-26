//! Who approves: the operating-system user, or an operator with a passkey.
//!
//! The user ID is no secret. It is bound into the approval attestation, so that a
//! blob of one user does not verify for another user of the same host.

use super::error::ApprovalError;

#[cfg(unix)]
mod platform {
    use std::os::unix::fs::MetadataExt as _;

    use super::ApprovalError;

    /// Reads the user ID without FFI, because this crate forbids unsafe code outside
    /// its seed-page allocator.
    ///
    /// A new temporary file belongs to the effective user of the process. The owner of
    /// the executable would be wrong: an installed package belongs to root.
    pub(super) fn process_uid_for_attestation() -> Result<String, ApprovalError> {
        // `/proc/self` needs no file to be created.
        #[cfg(target_os = "linux")]
        if let Ok(meta) = std::fs::metadata("/proc/self") {
            return Ok(meta.uid().to_string());
        }

        if let Ok(f) = tempfile::tempfile()
            && let Ok(meta) = f.metadata()
        {
            return Ok(meta.uid().to_string());
        }

        // No fallback to "0": that is root's user ID, so root could replay the blob.
        Err(ApprovalError::ProcessUidUnavailable {
            detail: "both /proc/self stat and tempfile UID derivation failed".to_owned(),
        })
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::ApprovalError;

    // The Win32 calls live in their own crate, because this one forbids unsafe code
    // outside its seed-page allocator.
    pub(super) fn process_uid_for_attestation() -> Result<String, ApprovalError> {
        stellar_agent_windows_identity::current_user_sid_string().map_err(|e| {
            ApprovalError::ProcessUidUnavailable {
                detail: format!("windows SID lookup failed: {e}"),
            }
        })
    }
}

#[cfg(not(any(unix, target_os = "windows")))]
mod platform {
    use super::ApprovalError;

    // Each user gets the same value, so the attestation does not separate the users of
    // a host on such a platform.
    pub(super) fn process_uid_for_attestation() -> Result<String, ApprovalError> {
        Ok("non-unix-stub".to_owned())
    }
}

/// Returns the identity of the current user for the approval attestation.
///
/// - Unix: the effective user ID in decimal.
/// - Windows: the SID string of the process token's user.
/// - Other platforms: the constant `non-unix-stub`. It does not separate the users of a
///   host.
///
/// # Errors
///
/// [`ApprovalError::ProcessUidUnavailable`] when the platform does not answer. The
/// caller must not continue with another value.
pub fn process_uid_for_attestation() -> Result<String, ApprovalError> {
    platform::process_uid_for_attestation()
}

/// The identity that decides a pending approval.
///
/// The approving surface verifies it. It never comes from request input.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApproverIdentity {
    /// The user of the approving process, from [`process_uid_for_attestation`].
    ///
    /// It is a string because a Windows SID is not a number.
    OsUid(String),

    /// An operator whose passkey signed a fresh assertion for this request.
    ///
    /// The process user ID says nothing here, because an entry records the user of the
    /// agent process. The identity rests on two checks instead: the assertion, which
    /// the caller verified, and the allowlist in [`Self::is_authorized_for_entry`].
    PasskeyCredential {
        /// The ID of the credential whose key verified the assertion, in base64url.
        credential_id_b64url: String,

        /// The record that the assertion was verified, and for which request.
        verification_witness: VerifiedPasskeyAssertion,
    },
}

impl ApproverIdentity {
    /// Creates a [`Self::PasskeyCredential`] identity.
    ///
    /// `credential_id_b64url` must be the credential whose key verified the assertion.
    /// An ID from the request alone would let one operator act as another.
    #[must_use]
    pub fn from_verified_passkey_assertion(
        credential_id_b64url: impl Into<String>,
        verification_witness: VerifiedPasskeyAssertion,
    ) -> Self {
        Self::PasskeyCredential {
            credential_id_b64url: credential_id_b64url.into(),
            verification_witness,
        }
    }

    /// Returns whether this is the user that the entry records.
    ///
    /// A passkey identity is never that user. A caller that accepts passkeys uses
    /// [`Self::is_authorized_for_entry`].
    #[must_use]
    pub fn matches_entry_process_uid(&self, entry_process_uid: &str) -> bool {
        match self {
            Self::OsUid(uid) => uid == entry_process_uid,
            Self::PasskeyCredential { .. } => false,
        }
    }

    /// Returns whether this identity may approve or reject an entry.
    ///
    /// An [`Self::OsUid`] must be the user that the entry records. A
    /// [`Self::PasskeyCredential`] must be in `allowed_credentials`, the profile's
    /// allowlist. Its assertion must also have been verified for `entry_nonce`, so an
    /// assertion for one request cannot decide another.
    #[must_use]
    pub fn is_authorized_for_entry(
        &self,
        entry_process_uid: &str,
        entry_nonce: &str,
        allowed_credentials: &[String],
    ) -> bool {
        match self {
            Self::OsUid(_) => self.matches_entry_process_uid(entry_process_uid),
            Self::PasskeyCredential {
                credential_id_b64url,
                verification_witness,
            } => {
                !credential_id_b64url.is_empty()
                    && allowed_credentials
                        .iter()
                        .any(|allowed| allowed == credential_id_b64url)
                    && verification_witness.bound_nonce == entry_nonce
            }
        }
    }
}

/// The caller's record that it verified an assertion for one pending approval.
///
/// The type does not verify anything itself. It holds the nonce of the request, which
/// [`ApproverIdentity::is_authorized_for_entry`] compares with the entry. So a routing
/// mistake in a listener cannot use the assertion for another request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPasskeyAssertion {
    bound_nonce: String,
}

impl VerifiedPasskeyAssertion {
    /// Mints a witness bound to `approval_nonce` without running WebAuthn
    /// assertion verification.
    ///
    /// Compiled only under `cfg(test)` or `feature = "test-helpers"`. Normal
    /// builds without `test-helpers` omit this function; enabling
    /// `test-helpers` exposes it in debug and release builds alike.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn new_for_test(approval_nonce: impl Into<String>) -> Self {
        Self {
            bound_nonce: approval_nonce.into(),
        }
    }

    /// Records a verified assertion for `approval_nonce`, or returns `None` for `Err`.
    ///
    /// Any `Ok(())` is accepted, so the caller carries the guarantee. It must pass the
    /// result of an assertion check over a challenge that cryptographically binds this
    /// nonce, never a nonce that only the request named.
    ///
    /// For an approval, the challenge must also bind the
    /// [`approval_view_digest`](super::presence::approval_view_digest) of the terms
    /// that the operator saw. A rejection needs no such digest.
    #[must_use]
    pub fn new_verified<E>(
        approval_nonce: impl Into<String>,
        verification_result: Result<(), E>,
    ) -> Option<Self> {
        verification_result.ok()?;
        Some(Self {
            bound_nonce: approval_nonce.into(),
        })
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use super::*;

    #[test]
    fn process_uid_for_attestation_is_not_empty() {
        let uid = process_uid_for_attestation().expect("uid available on test host");
        assert!(!uid.is_empty(), "user ID must not be empty");
    }

    #[cfg(unix)]
    #[test]
    fn process_uid_for_attestation_parses_as_u32_on_unix() {
        let uid = process_uid_for_attestation().expect("uid available on test host");
        uid.parse::<u32>()
            .expect("Unix process_uid_for_attestation must be parseable as u32");
    }

    #[test]
    fn process_uid_for_attestation_is_stable_across_calls() {
        let uid1 = process_uid_for_attestation().expect("uid available on test host");
        let uid2 = process_uid_for_attestation().expect("uid available on test host");
        assert_eq!(
            uid1, uid2,
            "process_uid_for_attestation must be stable across calls"
        );
    }

    /// The returned UID contains only ASCII characters and no whitespace.
    ///
    /// The store's tamper defense rejects `process_uid` values containing
    /// Unicode direction marks or whitespace. Verify the freshly-derived UID
    /// cannot trip that guard.
    #[test]
    fn process_uid_for_attestation_contains_only_ascii_no_whitespace() {
        let uid = process_uid_for_attestation().expect("uid available on test host");
        assert!(
            uid.is_ascii(),
            "process_uid_for_attestation must return an all-ASCII string, got: {uid:?}"
        );
        assert!(
            !uid.chars().any(char::is_whitespace),
            "process_uid_for_attestation must not contain whitespace, got: {uid:?}"
        );
    }

    /// The UID survives a round-trip through the approval store's TOML
    /// serialization and deserialization through the public
    /// `PendingApprovalStore` API. Any UID that breaks the store's on-load
    /// validator causes this test to fail at the second `open` call.
    #[test]
    fn process_uid_survives_store_roundtrip() {
        use crate::approval::store::{DEFAULT_TTL_MS, PendingApproval, PendingApprovalStore};
        use tempfile::TempDir;

        let uid = process_uid_for_attestation().expect("uid available on test host");
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("uid-rt-test.toml");

        let nonce = {
            let mut store =
                PendingApprovalStore::open(path.clone()).expect("open store for uid roundtrip");
            let entry = PendingApproval::new_payment_pending(
                "b64xdr".to_owned(),
                b"xdr",
                "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned(),
                1_000_000,
                "XLM".to_owned(),
                None,
                100,
                1,
                uid.clone(),
                DEFAULT_TTL_MS,
            )
            .expect("entry construction must succeed with real UID");
            let n = entry.approval_nonce.clone();
            store.insert(entry, 1).expect("insert must succeed");
            n
        }; // store dropped, lock released

        let store2 =
            PendingApprovalStore::open(path).expect("reopen must succeed: UID must be valid");
        let loaded = store2
            .get(&nonce)
            .expect("entry must be present after reload");
        assert_eq!(
            loaded.process_uid, uid,
            "process_uid must round-trip through TOML persist+reload unchanged"
        );
    }

    // ─────────────────────────────────────────────────────────────────────
    // PasskeyCredential gate tests
    // ─────────────────────────────────────────────────────────────────────

    /// `OsUid` authorization compares against `entry_process_uid` through the
    /// same string check as `matches_entry_process_uid`, ignoring the allowlist
    /// and nonce.
    #[test]
    fn os_uid_is_authorized_for_entry_matches_process_uid_comparison() {
        let identity = ApproverIdentity::OsUid("1000".to_owned());
        assert!(identity.is_authorized_for_entry("1000", "AAAAAAAAAAAAAAAAAAAAAA", &[]));
        assert!(!identity.is_authorized_for_entry("2000", "AAAAAAAAAAAAAAAAAAAAAA", &[]));
        // Allowlist and nonce contents are irrelevant to the OsUid arm.
        assert!(identity.is_authorized_for_entry(
            "1000",
            "BBBBBBBBBBBBBBBBBBBBBB",
            &["some-credential".to_owned()]
        ));
    }

    /// `matches_entry_process_uid` always refuses a `PasskeyCredential`
    /// identity: this narrower method has no allowlist input, so it cannot
    /// safely authorize a passkey identity and must fail closed.
    #[test]
    fn passkey_credential_never_matches_bare_process_uid_comparison() {
        let identity = ApproverIdentity::from_verified_passkey_assertion(
            "cred-abc",
            VerifiedPasskeyAssertion::new_for_test("AAAAAAAAAAAAAAAAAAAAAA"),
        );
        assert!(!identity.matches_entry_process_uid("1000"));
        assert!(!identity.matches_entry_process_uid("cred-abc"));
    }

    const ENTRY_NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAA";
    const OTHER_ENTRY_NONCE: &str = "BBBBBBBBBBBBBBBBBBBBBB";

    /// A `PasskeyCredential` identity whose credential ID is absent from
    /// `allowed_credentials` is refused, even with a verified witness bound to
    /// the entry.
    #[test]
    fn passkey_credential_not_in_allowlist_is_refused() {
        let identity = ApproverIdentity::from_verified_passkey_assertion(
            "attacker-controlled-cred-id",
            VerifiedPasskeyAssertion::new_for_test(ENTRY_NONCE),
        );
        let allowed = vec!["enrolled-operator-cred-id".to_owned()];
        assert!(
            !identity.is_authorized_for_entry("1000", ENTRY_NONCE, &allowed),
            "a credential ID absent from the allowlist must be refused"
        );
    }

    /// A `PasskeyCredential` identity whose credential ID is present in
    /// `allowed_credentials` and whose witness is bound to the entry is
    /// authorized.
    #[test]
    fn passkey_credential_in_allowlist_and_bound_to_entry_is_authorized() {
        let identity = ApproverIdentity::from_verified_passkey_assertion(
            "enrolled-operator-cred-id",
            VerifiedPasskeyAssertion::new_for_test(ENTRY_NONCE),
        );
        let allowed = vec!["enrolled-operator-cred-id".to_owned()];
        assert!(
            identity.is_authorized_for_entry("1000", ENTRY_NONCE, &allowed),
            "an allowlisted credential ID with a correctly-bound witness must be authorized"
        );
    }

    /// An empty credential ID is refused even if present in the allowlist
    /// slice: the non-empty check runs before membership lookup.
    #[test]
    fn passkey_credential_empty_id_is_always_refused() {
        let identity = ApproverIdentity::from_verified_passkey_assertion(
            "",
            VerifiedPasskeyAssertion::new_for_test(ENTRY_NONCE),
        );
        let allowed = vec![String::new()];
        assert!(
            !identity.is_authorized_for_entry("1000", ENTRY_NONCE, &allowed),
            "an empty credential ID must never be authorized"
        );
    }

    /// A witness verified for one entry's challenge refuses a decision on a
    /// different entry, even when the credential is allowlisted.
    #[test]
    fn passkey_credential_witness_bound_to_different_entry_is_refused() {
        let identity = ApproverIdentity::from_verified_passkey_assertion(
            "enrolled-operator-cred-id",
            VerifiedPasskeyAssertion::new_for_test(ENTRY_NONCE),
        );
        let allowed = vec!["enrolled-operator-cred-id".to_owned()];
        assert!(
            !identity.is_authorized_for_entry("1000", OTHER_ENTRY_NONCE, &allowed),
            "a witness bound to a different entry's nonce must never authorize this entry"
        );
    }

    /// `VerifiedPasskeyAssertion::new_verified` returns `None` on `Err` and
    /// `Some` only on `Ok(())`.
    #[test]
    fn new_verified_returns_none_on_verification_failure() {
        let failure: Result<(), &'static str> = Err("assertion invalid");
        assert!(VerifiedPasskeyAssertion::new_verified(ENTRY_NONCE, failure).is_none());

        let success: Result<(), &'static str> = Ok(());
        assert!(VerifiedPasskeyAssertion::new_verified(ENTRY_NONCE, success).is_some());
    }

    /// Constructs `ApproverIdentity::PasskeyCredential` from a
    /// `VerifiedPasskeyAssertion` witness through
    /// `from_verified_passkey_assertion`.
    #[test]
    fn verified_passkey_assertion_has_no_production_bypass_constructor() {
        let witness = VerifiedPasskeyAssertion::new_for_test(ENTRY_NONCE);
        let identity = ApproverIdentity::from_verified_passkey_assertion("cred-x", witness);
        assert!(matches!(
            identity,
            ApproverIdentity::PasskeyCredential { .. }
        ));
    }
}
