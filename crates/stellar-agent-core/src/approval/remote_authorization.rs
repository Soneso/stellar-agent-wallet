//! Current remote-approval authorization, read from disk at every check.
//!
//! On standard testnet an operator credential may consent over the listener only
//! while two independent records both admit it: the profile's
//! `[remote_approval] allowed_credentials` list names its ID, and the
//! operator-credential store holds its enrolled record. Either record can be
//! edited while a listener runs, so a listener keeps no copy of them.
//! [`RemoteApprovalAuthority`] names where the two records live, and each
//! [`RemoteApprovalAuthority::require_credential`] call reads both again.
//!
//! # Fail closed
//!
//! A profile that is missing, unreadable or malformed, a `[remote_approval]`
//! block that is absent or disabled, a chain or relying-party ID that differs
//! from the one the caller serves, and an unreadable credential store each
//! refuse with `approval.remote_authorization_unavailable`. An ID absent
//! from the list or from the store refuses with
//! `approval.operator_credential_revoked`. An empty list admits nobody. No
//! failure ever falls back to an earlier successful read.
//! Protected profiles refuse this ordinary authorization before allowlist or
//! enrollment lookup; their consent requires the verified signed policy.
//!
//! # What a check establishes
//!
//! A successful check establishes that the credential was authorized on a
//! standard testnet profile when the two files were read. Protected profiles
//! refuse this check. Editing either file afterwards takes effect at the
//! next check in the remote listener (at login and authenticated requests) or
//! in the approval decision path. A check is not a transaction with the
//! action that follows it.

use std::path::{Path, PathBuf};

use crate::error::{ApprovalFailure, WalletError};
use crate::profile::caip2::Caip2;
use crate::profile::name::validate_path_component_ascii_safe;

use super::operator_credentials::{
    OperatorApprovalCredentialStore, default_operator_approval_credentials_path,
};

#[cfg(test)]
thread_local! {
    static CREDENTIAL_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Where a profile's remote-approval authorization lives on disk.
///
/// Holds the validated profile name, the profile directory pinned when the
/// authority was constructed, and the operator-credential store path. It
/// holds no allowlist: every check reads the current one.
#[derive(Debug, Clone)]
pub struct RemoteApprovalAuthority {
    profile_name: String,
    profile_dir: PathBuf,
    credentials_path: PathBuf,
}

/// A stored profile and its remote settings at one read.
///
/// Produced only by [`RemoteApprovalAuthority::load_current`] and
/// [`RemoteApprovalAuthority::require_credential`], which also checks enrollment.
/// The snapshot is never refreshed and grants no protected consent.
#[derive(Clone)]
pub struct RemoteApprovalAuthorization {
    profile: crate::profile::schema::Profile,
    chain: Caip2,
    remote: crate::profile::schema::RemoteApprovalConfig,
}

impl std::fmt::Debug for RemoteApprovalAuthorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteApprovalAuthorization")
            .field("chain", &self.chain.caip2_str())
            .field("rp_id", &self.remote.rp_id)
            .field(
                "allowed_credentials",
                &self.remote.allowed_credentials.len(),
            )
            .finish()
    }
}

impl RemoteApprovalAuthorization {
    /// The stored profile read without environment overlays in this snapshot.
    #[must_use]
    pub fn profile(&self) -> &crate::profile::schema::Profile {
        &self.profile
    }

    /// Actual requirements derived from this snapshot's stored profile.
    #[must_use]
    pub fn requirements(&self) -> crate::profile::ProtectionRequirements {
        self.profile.protection_requirements()
    }

    /// The chain of the stored profile in this snapshot.
    #[must_use]
    pub fn chain(&self) -> Caip2 {
        self.chain
    }

    /// The enabled remote configuration read with this profile snapshot.
    #[must_use]
    pub fn remote_config(&self) -> &crate::profile::schema::RemoteApprovalConfig {
        &self.remote
    }

    /// The relying-party ID the profile's `[remote_approval]` block names.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.remote.rp_id
    }

    /// The profile's `allowed_credentials` list as read.
    #[must_use]
    pub fn allowed_credentials(&self) -> &[String] {
        &self.remote.allowed_credentials
    }

    /// Whether the list as read names `credential_id_b64url`.
    #[must_use]
    pub fn allows(&self, credential_id_b64url: &str) -> bool {
        !credential_id_b64url.is_empty()
            && self
                .remote
                .allowed_credentials
                .iter()
                .any(|allowed| allowed == credential_id_b64url)
    }
}

fn unavailable(detail: impl Into<String>) -> WalletError {
    WalletError::Approval(ApprovalFailure::RemoteAuthorizationUnavailable {
        detail: detail.into(),
    })
}

fn revoked(detail: &str) -> WalletError {
    WalletError::Approval(ApprovalFailure::OperatorCredentialRevoked {
        detail: detail.to_owned(),
    })
}

impl RemoteApprovalAuthority {
    /// The authority for `profile_name` at the wallet's own locations: the
    /// default profile directory and the profile's default
    /// operator-credential store.
    ///
    /// # Errors
    ///
    /// `approval.remote_authorization_unavailable` when the name is not a
    /// valid profile name or either location cannot be resolved.
    pub fn for_profile(profile_name: &str) -> Result<Self, WalletError> {
        let profile_dir = crate::profile::schema::default_profile_dir()
            .map_err(|e| unavailable(format!("the profile directory is unavailable: {e}")))?;
        let credentials_path =
            default_operator_approval_credentials_path(profile_name).map_err(|e| {
                unavailable(format!("the operator-credential store is unavailable: {e}"))
            })?;
        Self::from_paths(profile_name.to_owned(), profile_dir, credentials_path)
    }

    /// The authority for `profile_name` read from `profile_dir` and the
    /// operator-credential store at `credentials_path`.
    ///
    /// # Errors
    ///
    /// `approval.remote_authorization_unavailable` when `profile_name` is not
    /// a valid profile name.
    pub fn from_paths(
        profile_name: String,
        profile_dir: PathBuf,
        credentials_path: PathBuf,
    ) -> Result<Self, WalletError> {
        validate_path_component_ascii_safe(&profile_name)
            .map_err(|reason| unavailable(format!("invalid profile name: {reason}")))?;
        Ok(Self {
            profile_name,
            profile_dir,
            credentials_path,
        })
    }

    /// The validated profile name.
    #[must_use]
    pub fn profile_name(&self) -> &str {
        &self.profile_name
    }

    /// The profile directory pinned when this authority was constructed.
    #[must_use]
    pub fn profile_dir(&self) -> &Path {
        &self.profile_dir
    }

    /// The operator-credential store this authority reads.
    #[must_use]
    pub fn credentials_path(&self) -> &Path {
        &self.credentials_path
    }

    /// Reads the profile now and returns its remote-approval authorization.
    ///
    /// Reads the stored profile file without environment overlays, so no
    /// process environment can widen the list.
    /// This describes either protection setting; it grants no protected consent.
    ///
    /// # Errors
    ///
    /// `approval.remote_authorization_unavailable` when the profile is
    /// missing, unreadable or malformed, or its `[remote_approval]` block is
    /// absent or disabled.
    pub fn load_current(&self) -> Result<RemoteApprovalAuthorization, WalletError> {
        let profile = crate::profile::loader::load_from_dir_without_overlays(
            &self.profile_name,
            &self.profile_dir,
            None,
        )
        .map_err(|e| unavailable(format!("the profile cannot be read: {e}")))?;
        let Some(remote) = profile.remote_approval.as_ref() else {
            return Err(unavailable("the profile has no [remote_approval] block"));
        };
        if !remote.enabled {
            return Err(unavailable("remote approval is disabled in the profile"));
        }
        Ok(RemoteApprovalAuthorization {
            chain: profile.chain_id,
            remote: remote.clone(),
            profile,
        })
    }

    /// Reads both records now and returns the authorization only when it
    /// admits `credential_id_b64url` for `expected_chain` and, when given,
    /// the listener's relying-party ID `expected_rp_id`.
    ///
    /// # Errors
    ///
    /// - `approval.remote_authorization_unavailable` for any
    ///   [`Self::load_current`] refusal, a profile chain other than
    ///   `expected_chain`, a relying-party ID other than `expected_rp_id`,
    ///   protected requirements, or an operator-credential store that cannot be read.
    /// - `approval.operator_credential_revoked` when the current list does
    ///   not name `credential_id_b64url` or the store holds no record for it.
    pub fn require_credential(
        &self,
        credential_id_b64url: &str,
        expected_chain: Caip2,
        expected_rp_id: Option<&str>,
    ) -> Result<RemoteApprovalAuthorization, WalletError> {
        let authorization = self.load_current()?;
        if authorization.requirements().is_protected() {
            return Err(unavailable("protected consent requires the signed policy"));
        }
        if authorization.chain != expected_chain {
            return Err(unavailable(
                "the profile's chain differs from the approval's chain",
            ));
        }
        if let Some(expected) = expected_rp_id
            && authorization.rp_id() != expected
        {
            return Err(unavailable(
                "the profile's remote-approval rp_id differs from the listener's",
            ));
        }
        if !authorization.allows(credential_id_b64url) {
            return Err(revoked(
                "the operator credential is not in the profile's allowed_credentials list",
            ));
        }
        #[cfg(test)]
        CREDENTIAL_READS.with(|reads| reads.set(reads.get() + 1));
        let enrolled = OperatorApprovalCredentialStore::new(self.credentials_path.clone())
            .find_by_credential_id(credential_id_b64url)
            .map_err(|e| {
                unavailable(format!("the operator-credential store cannot be read: {e}"))
            })?;
        if enrolled.is_none() {
            return Err(revoked("the operator credential is not enrolled"));
        }
        Ok(authorization)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use crate::approval::operator_credentials::{
        test_credential_id_b64 as credential_id, test_enrolled_credential,
    };
    use crate::profile::schema::{Profile, RemoteApprovalConfig};

    const RP_ID: &str = "wallet.test.internal";

    struct Fixture {
        _dir: tempfile::TempDir,
        authority: RemoteApprovalAuthority,
    }

    impl Fixture {
        fn profile_dir(&self) -> PathBuf {
            self.authority.profile_dir().to_path_buf()
        }

        fn credentials_path(&self) -> PathBuf {
            self.authority.credentials_path().to_path_buf()
        }

        fn write_profile(&self, edit: impl FnOnce(&mut Profile)) {
            let mut profile =
                Profile::builder_testnet("svc", "default", "nonce", "default").build();
            edit(&mut profile);
            crate::profile::loader::save_to_dir("remote", &profile, &self.profile_dir()).unwrap();
        }

        fn allow(&self, ids: &[String]) {
            let ids = ids.to_vec();
            self.write_profile(move |profile| {
                profile.remote_approval = Some(remote_config(true, RP_ID, ids));
            });
        }

        fn enroll(&self, seed: u8) {
            OperatorApprovalCredentialStore::new(self.credentials_path())
                .enroll(test_enrolled_credential(seed, RP_ID, "device", 1, seed))
                .unwrap();
        }
    }

    fn remote_config(enabled: bool, rp_id: &str, ids: Vec<String>) -> RemoteApprovalConfig {
        let mut config: RemoteApprovalConfig = toml::from_str(&format!(
            "enabled = {enabled}\nbind = \"127.0.0.1:8443\"\nrp_id = \"{rp_id}\"\n"
        ))
        .unwrap();
        config.allowed_credentials = ids;
        config
    }

    fn fixture() -> Fixture {
        let dir = tempfile::TempDir::new().unwrap();
        let authority = RemoteApprovalAuthority::from_paths(
            "remote".to_owned(),
            dir.path().join("profiles"),
            dir.path().join("credentials").join("remote.toml"),
        )
        .unwrap();
        Fixture {
            _dir: dir,
            authority,
        }
    }

    fn code(result: Result<RemoteApprovalAuthorization, WalletError>) -> &'static str {
        result.unwrap_err().code()
    }

    #[test]
    #[serial_test::serial]
    fn current_list_and_enrollment_admit_a_credential() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = fixture();
        f.allow(&[credential_id(1)]);
        f.enroll(1);
        let authorization = f
            .authority
            .require_credential(&credential_id(1), Caip2::Testnet, Some(RP_ID))
            .unwrap();
        assert_eq!(authorization.rp_id(), RP_ID);
        assert_eq!(authorization.allowed_credentials(), &[credential_id(1)]);
        assert_eq!(
            authorization.remote_config(),
            &remote_config(true, RP_ID, vec![credential_id(1)])
        );
        assert_eq!(
            authorization.profile().remote_approval.as_ref(),
            Some(authorization.remote_config())
        );
        assert!(format!("{authorization:?}").contains(RP_ID));
        assert!(authorization.allows(&credential_id(1)));
    }

    /// Removing one ID from the list refuses that credential at the next
    /// check and leaves a credential still listed admitted.
    #[test]
    #[serial_test::serial]
    fn unaffected_credential_survives_allowlist_edit() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = fixture();
        f.allow(&[credential_id(1), credential_id(2)]);
        f.enroll(1);
        f.enroll(2);
        for seed in [1, 2] {
            f.authority
                .require_credential(&credential_id(seed), Caip2::Testnet, Some(RP_ID))
                .unwrap();
        }
        f.allow(&[credential_id(2)]);
        assert_eq!(
            code(
                f.authority
                    .require_credential(&credential_id(1), Caip2::Testnet, Some(RP_ID))
            ),
            "approval.operator_credential_revoked"
        );
        f.authority
            .require_credential(&credential_id(2), Caip2::Testnet, Some(RP_ID))
            .unwrap();
    }

    /// An allowlisted ID whose enrollment was removed refuses.
    #[test]
    #[serial_test::serial]
    fn removed_enrollment_refuses_an_allowlisted_credential() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = fixture();
        f.allow(&[credential_id(1)]);
        f.enroll(1);
        assert!(
            OperatorApprovalCredentialStore::new(f.credentials_path())
                .remove(&credential_id(1))
                .unwrap()
        );
        assert_eq!(
            code(
                f.authority
                    .require_credential(&credential_id(1), Caip2::Testnet, Some(RP_ID))
            ),
            "approval.operator_credential_revoked"
        );
    }

    /// A registry the wallet may not read is unavailable. It does not look
    /// empty, which would report an enrolled credential as revoked.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_registry_in_an_unsearchable_directory_is_unavailable() {
        use crate::approval::ApprovalError;
        use std::os::unix::fs::PermissionsExt as _;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = fixture();
        f.allow(&[credential_id(1)]);
        f.enroll(1);
        let path = f.credentials_path();
        let set_mode = |mode| {
            std::fs::set_permissions(
                path.parent().unwrap(),
                std::fs::Permissions::from_mode(mode),
            )
            .unwrap();
        };
        set_mode(0o600);
        let listed = OperatorApprovalCredentialStore::new(path.clone()).list();
        let refused =
            f.authority
                .require_credential(&credential_id(1), Caip2::Testnet, Some(RP_ID));
        set_mode(0o700);
        assert!(
            matches!(listed, Err(ApprovalError::Io { .. })),
            "{listed:?}"
        );
        assert_eq!(code(refused), "approval.remote_authorization_unavailable");
    }

    /// Every read failure and every configuration change refuses after a
    /// successful read; none returns the earlier authorization.
    #[test]
    #[serial_test::serial]
    fn authorization_read_failure_never_uses_startup_copy() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let id = credential_id(1);
        let check = |f: &Fixture, chain: Caip2| {
            code(f.authority.require_credential(&id, chain, Some(RP_ID)))
        };

        // Missing profile.
        let f = fixture();
        f.enroll(1);
        assert_eq!(
            check(&f, Caip2::Testnet),
            "approval.remote_authorization_unavailable"
        );

        #[derive(Debug, Clone, Copy)]
        enum FailureKind {
            Malformed,
            Unreadable,
            Disabled,
            Absent,
            RpId,
            Chain,
            Empty,
            Store,
        }

        for change in [
            FailureKind::Malformed,
            FailureKind::Unreadable,
            FailureKind::Disabled,
            FailureKind::Absent,
            FailureKind::RpId,
            FailureKind::Chain,
            FailureKind::Empty,
            FailureKind::Store,
        ] {
            let f = fixture();
            f.allow(std::slice::from_ref(&id));
            f.enroll(1);
            f.authority
                .require_credential(&id, Caip2::Testnet, Some(RP_ID))
                .unwrap();
            let profile_path = f.profile_dir().join("remote.toml");
            let (chain, expected) = match change {
                FailureKind::Malformed => {
                    std::fs::write(&profile_path, "version = 1\n[remote_approval\n").unwrap();
                    (Caip2::Testnet, "approval.remote_authorization_unavailable")
                }
                FailureKind::Unreadable => {
                    std::fs::remove_file(&profile_path).unwrap();
                    std::fs::create_dir(&profile_path).unwrap();
                    (Caip2::Testnet, "approval.remote_authorization_unavailable")
                }
                FailureKind::Disabled => {
                    f.write_profile(|p| {
                        p.remote_approval = Some(remote_config(false, RP_ID, vec![id.clone()]));
                    });
                    (Caip2::Testnet, "approval.remote_authorization_unavailable")
                }
                FailureKind::Absent => {
                    f.write_profile(|p| p.remote_approval = None);
                    (Caip2::Testnet, "approval.remote_authorization_unavailable")
                }
                FailureKind::RpId => {
                    f.write_profile(|p| {
                        p.remote_approval =
                            Some(remote_config(true, "other.test.internal", vec![id.clone()]));
                    });
                    (Caip2::Testnet, "approval.remote_authorization_unavailable")
                }
                FailureKind::Chain => (Caip2::Mainnet, "approval.remote_authorization_unavailable"),
                FailureKind::Empty => {
                    f.allow(&[]);
                    (Caip2::Testnet, "approval.operator_credential_revoked")
                }
                FailureKind::Store => {
                    std::fs::write(f.credentials_path(), "credentials = 7\n").unwrap();
                    (Caip2::Testnet, "approval.remote_authorization_unavailable")
                }
            };
            assert_eq!(check(&f, chain), expected, "{change:?}");
        }
    }

    #[test]
    fn invalid_profile_name_is_refused_at_construction() {
        let err = RemoteApprovalAuthority::from_paths(
            "../escape".to_owned(),
            PathBuf::from("profiles"),
            PathBuf::from("credentials.toml"),
        )
        .unwrap_err();
        assert_eq!(err.code(), "approval.remote_authorization_unavailable");
    }

    #[test]
    #[serial_test::serial]
    fn remote_authority_refuses_protected_allowlist_fallback() {
        use crate::profile::ProtectionSetting;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for default_paths in [false, true] {
            let f = fixture();
            f.allow(&[credential_id(1)]);
            f.enroll(1);
            let authority = if default_paths {
                RemoteApprovalAuthority::for_profile("remote").unwrap()
            } else {
                f.authority.clone()
            };
            let mut profile = f.authority.load_current().unwrap().profile().clone();
            let save = |profile: &Profile| {
                crate::profile::loader::save_to_dir("remote", profile, authority.profile_dir())
                    .unwrap();
            };
            save(&profile);
            if default_paths {
                let record = OperatorApprovalCredentialStore::new(f.credentials_path())
                    .find_by_credential_id(&credential_id(1))
                    .unwrap()
                    .unwrap();
                OperatorApprovalCredentialStore::new(authority.credentials_path().to_path_buf())
                    .enroll(record)
                    .unwrap();
            }
            let standard = authority
                .require_credential(&credential_id(1), Caip2::Testnet, Some(RP_ID))
                .unwrap();
            assert!(!standard.requirements().is_protected());
            assert_eq!(standard.profile().chain_id, Caip2::Testnet);
            assert_eq!(
                code(authority.require_credential(&credential_id(2), Caip2::Testnet, Some(RP_ID))),
                "approval.operator_credential_revoked"
            );
            profile.protections = Some(ProtectionSetting::MainnetEquivalent);
            for chain in [Caip2::Testnet, Caip2::Mainnet] {
                profile.chain_id = chain;
                profile.network_passphrase = chain.network_passphrase().to_owned();
                profile.version = profile.protection_requirements().schema_version();
                for empty in [false, true] {
                    profile
                        .remote_approval
                        .as_mut()
                        .unwrap()
                        .allowed_credentials = if empty {
                        vec![]
                    } else {
                        vec![credential_id(1)]
                    };
                    save(&profile);
                    let current = authority.load_current().unwrap();
                    assert_eq!(current.requirements(), profile.protection_requirements());
                    assert_eq!(
                        current.profile().policy_owner_key_id,
                        profile.policy_owner_key_id
                    );
                    CREDENTIAL_READS.with(|reads| reads.set(0));
                    assert_eq!(
                        code(authority.require_credential(&credential_id(1), chain, Some(RP_ID))),
                        "approval.remote_authorization_unavailable"
                    );
                    assert_eq!(CREDENTIAL_READS.with(std::cell::Cell::get), 0);
                }
            }
        }
    }
}
