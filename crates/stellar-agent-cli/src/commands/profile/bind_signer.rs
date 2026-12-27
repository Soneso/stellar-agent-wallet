//! `profile bind-signer`: the owner signs the identity record of the agent's
//! signer on a protected profile.
//!
//! The record then proves which key the owner accepted for this profile and
//! chain. The agent's secret key is never read.

#[cfg(test)]
use super::owner_seed::with_owner_seed;
use super::{audit_emit::emit_signer_identity_enrolled, owner_seed::OwnerSeedError};
use crate::common::help;
use crate::common::seed::with_seed_text;
use crate::common::{
    profile_access::{injected_profile_load, profile_access_envelope, reconcile_loaded_profile},
    render,
};
use clap::Args;
use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};
use stellar_agent_core::{
    envelope::Envelope,
    error::{AuthError, InternalError, WalletError},
    observability::RedactedStrkey,
    policy::{
        pin::{self, PinScope, PinState},
        state_lock::WindowStoreLock,
    },
    profile::{
        ResolvedProfileName, loader,
        owner_key::decode_owner_public_key,
        schema::{
            KeyringEntryRef, Profile, default_policy_window_state_path_for,
            signer_identity_entry_ref,
        },
        signer_identity::SignerIdentityRecord,
    },
};
use stellar_agent_network::keyring::{
    init_platform_keyring_store, read_keyring_string, write_keyring_string,
};
use zeroize::Zeroizing;

#[derive(Debug, Args)]
pub(crate) struct BindSignerArgs {
    #[arg(long, value_name = "NAME", help = help::PROFILE_REQUIRED)]
    pub(super) profile: String,
    #[arg(long, value_name = "VAR", help = help::OWNER_SECRET_ENV)]
    owner_secret_env: String,
}

/// Why the command refused. A wallet error keeps its own code.
#[derive(Debug)]
enum Failure {
    Refused(&'static str, String),
    Wallet(WalletError),
}
impl From<OwnerSeedError> for Failure {
    fn from(error: OwnerSeedError) -> Self {
        let detail = match error {
            // The value of the flag is not repeated. An operator can put the
            // secret key there by mistake.
            OwnerSeedError::NotSet => {
                "--owner-secret-env names an environment variable that is not set".to_owned()
            }
            OwnerSeedError::Invalid => {
                "--owner-secret-env names an environment variable that does not hold a valid \
                 secret key (S...)"
                    .to_owned()
            }
            OwnerSeedError::Unlock(detail) => detail,
        };
        Self::Refused("profile.bind_signer_owner_seed", detail)
    }
}
impl From<WalletError> for Failure {
    fn from(error: WalletError) -> Self {
        Self::Wallet(error)
    }
}
fn conflict() -> Failure {
    Failure::Refused(
        "profile.bind_signer_record_conflict",
        "the identity record does not name this profile, chain and pinned agent key".into(),
    )
}
/// Builds the refusal for a lock, a pin or an owner entry that cannot be used.
fn storage(error: impl std::fmt::Display) -> Failure {
    Failure::Refused("profile.bind_signer_storage", error.to_string())
}

/// The text of the owner entry, which can be a seed from an older version.
/// Clearing covers the spare capacity of the string as well.
struct OwnerEntryText(String);

impl OwnerEntryText {
    fn as_str(&self) -> &str {
        &self.0
    }
}

impl zeroize::Zeroize for OwnerEntryText {
    fn zeroize(&mut self) {
        zeroize::Zeroize::zeroize(self.0.as_mut_str());
        #[cfg(test)]
        OWNER_ENTRY_ZEROIZED.with(|seen| {
            seen.set(Some((self.0.len(), self.0.bytes().all(|byte| byte == 0))));
        });
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

#[cfg(test)]
thread_local! {
    static OWNER_ENTRY_ZEROIZED: std::cell::Cell<Option<(usize, bool)>> =
        const { std::cell::Cell::new(None) };
}

/// The checked input of a binding. The checks read nothing but the profile, so
/// a refusal comes before the keyring opens and the owner's secret key is read.
struct ValidatedBindInput<'a> {
    name: &'a str,
    profile: &'a Profile,
    agent: [u8; 32],
    identity: KeyringEntryRef,
}

impl<'a> ValidatedBindInput<'a> {
    fn validate(name: &'a str, profile: &'a Profile) -> Result<Self, Failure> {
        if !profile.protection_requirements().is_protected() {
            return Err(Failure::Refused(
                "profile.bind_signer_protected_required",
                "binding requires a profile with mainnet protections".into(),
            ));
        }
        if profile.mcp_signer_default.service != KeyringEntryRef::default_signer(name).service {
            return Err(Failure::Refused(
                "profile.bind_signer_coordinate_not_canonical",
                "binding requires the profile's canonical signer service".into(),
            ));
        }
        let agent =
            stellar_strkey::ed25519::PublicKey::from_string(&profile.mcp_signer_default.account)
                .map_err(|_| conflict())?
                .0;
        let identity = signer_identity_entry_ref(&profile.mcp_signer_default);
        Ok(Self {
            name,
            profile,
            agent,
            identity,
        })
    }
}

fn enrolled_owner_key(coordinate: &KeyringEntryRef) -> Result<[u8; 32], Failure> {
    let raw = read_keyring_string(coordinate)?
        .map(OwnerEntryText)
        .map(Zeroizing::new)
        .ok_or_else(|| {
            WalletError::from(AuthError::KeyringNotFound {
                cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
            })
        })?;
    decode_owner_public_key(raw.as_str()).map_err(|_| {
        storage("the enrolled owner key is not a G-strkey; enroll the owner key again")
    })
}

pub(crate) async fn run(args: &BindSignerArgs) -> i32 {
    run_with_dependencies(
        args,
        injected_profile_load,
        default_policy_window_state_path_for,
        init_platform_keyring_store,
        |var| std::env::var(var),
        read_keyring_string,
        write_keyring_string,
        &mut std::io::stdout(),
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "each injected dependency is a seam the tests drive on its own"
)]
async fn run_with_dependencies<
    LoadProfile,
    WindowPath,
    InitKeyring,
    ReadOwnerSeed,
    ReadIdentity,
    WriteIdentity,
>(
    args: &BindSignerArgs,
    load_profile: LoadProfile,
    window_path: WindowPath,
    init_keyring: InitKeyring,
    read_owner_seed: ReadOwnerSeed,
    read_identity: ReadIdentity,
    write_identity: WriteIdentity,
    out: &mut dyn std::io::Write,
) -> i32
where
    LoadProfile: Fn(&str) -> Result<Profile, loader::ProfileLoadError>,
    WindowPath: Fn(&str) -> PathBuf,
    InitKeyring: Fn() -> Result<(), WalletError>,
    ReadOwnerSeed: Fn(&str) -> Result<String, std::env::VarError>,
    ReadIdentity: Fn(&KeyringEntryRef) -> Result<Option<String>, WalletError>,
    WriteIdentity: Fn(&KeyringEntryRef, &str) -> Result<(), WalletError>,
{
    let resolved = ResolvedProfileName::from_flag(&args.profile);
    let profile = match reconcile_loaded_profile(load_profile(&resolved.name), &resolved) {
        Ok(profile) => profile,
        Err(error) => {
            return render::write_envelope(out, &profile_access_envelope(&error), 1);
        }
    };
    let result = async {
        let validated = ValidatedBindInput::validate(&resolved.name, &profile)?;
        init_keyring()?;
        let seed = read_owner_seed(&args.owner_secret_env)
            .map(Zeroizing::new)
            .map_err(|_| Failure::from(OwnerSeedError::NotSet))?;
        let window = window_path(&resolved.name);
        with_seed_text(
            seed,
            "profile-bind-signer",
            profile.wallet.mlock_required,
            profile.wallet.unlock_ttl_seconds,
            async |key| {
                bind_validated_with_key(&validated, &window, key, &read_identity, &write_identity)
            },
        )
        .await
        .map_err(OwnerSeedError::from)?
    }
    .await;
    match result {
        Ok(bound) => render::write_envelope(
            out,
            &Envelope::ok(serde_json::json!({"profile": resolved.name, "bound": bound})),
            0,
        ),
        Err(Failure::Refused(code, detail)) => {
            render::write_envelope(out, &Envelope::<()>::err_raw(code, detail), 1)
        }
        Err(Failure::Wallet(error)) => render::write_envelope(out, &Envelope::<()>::err(&error), 1),
    }
}

/// Reads the identity record of the signer and requires it to name the agent
/// key of the profile.
///
/// A record that is bound to another profile or chain is a conflict. The
/// command never overwrites it, because that would move a signer that the owner
/// accepted elsewhere.
fn read_matching_identity(
    input: &ValidatedBindInput<'_>,
    read_identity: &impl Fn(&KeyringEntryRef) -> Result<Option<String>, WalletError>,
) -> Result<SignerIdentityRecord, Failure> {
    let raw = read_identity(&input.identity)?.ok_or_else(conflict)?;
    let record = SignerIdentityRecord::parse(&raw).map_err(|_| conflict())?;
    if record.public_key() != input.agent
        || record.binding.as_ref().is_some_and(|binding| {
            binding.profile != input.name || binding.chain != input.profile.chain_id
        })
    {
        return Err(conflict());
    }
    Ok(record)
}

/// Binds the identity record to the owner `key`. Returns `false` when it
/// already carries a valid signature of this owner.
///
/// The pinned owner decides who may bind. The enrolled owner counts only while
/// no pin exists. A key that is both owner and signer is refused, because an
/// agent could then approve itself.
fn bind_validated_with_key(
    input: &ValidatedBindInput<'_>,
    window: &Path,
    key: &SigningKey,
    read_identity: &impl Fn(&KeyringEntryRef) -> Result<Option<String>, WalletError>,
    write_identity: &impl Fn(&KeyringEntryRef, &str) -> Result<(), WalletError>,
) -> Result<bool, Failure> {
    // A conflict refuses before the directory and the lock file are created.
    let _ = read_matching_identity(input, read_identity)?;
    if let Some(parent) = window.parent() {
        std::fs::create_dir_all(parent).map_err(storage)?;
    }
    let lock =
        WindowStoreLock::acquire_for_with_retry(window, &input.profile.policy_window_state_key_id)
            .map_err(storage)?;
    // Read again under the lock, because another process may have changed the
    // record.
    let record = read_matching_identity(input, read_identity)?;
    let pin = pin::read(&lock, &PinScope::for_profile(window, input.profile)).map_err(storage)?;
    let expected_owner = match pin {
        PinState::Present(pin) => pin.owner(),
        PinState::Absent => enrolled_owner_key(&KeyringEntryRef::default_owner_key(input.name))?,
    };
    let owner = key.verifying_key().to_bytes();
    if owner != expected_owner {
        return Err(Failure::Refused(
            "profile.bind_signer_owner_mismatch",
            "the supplied owner key does not match the established owner".into(),
        ));
    }
    if owner == input.agent {
        return Err(Failure::Refused(
            "profile.bind_signer_owner_is_signer",
            "the agent key cannot prove its owner binding".into(),
        ));
    }
    if record
        .binding
        .as_ref()
        .and_then(|b| b.owner)
        .is_some_and(|(bound_owner, _)| bound_owner == owner)
        && record
            .verify_owner_signature(&input.profile.mcp_signer_default)
            .is_ok()
    {
        return Ok(false);
    }
    let mut record = SignerIdentityRecord::agent(input.agent, input.name, input.profile.chain_id);
    let rendered = record
        .bind_owner(key, &input.profile.mcp_signer_default)
        .and_then(|()| record.render())
        .map_err(|error| {
            WalletError::Internal(InternalError::UnexpectedState {
                detail: format!("the bound signer identity record cannot be rendered: {error}"),
            })
        })?;
    write_identity(&input.identity, &rendered)?;
    // Released before the audit row, so that a payment that waits for this lock
    // does not wait for the audit writer too.
    drop(lock);
    emit_signer_identity_enrolled(
        input.profile,
        input.name,
        "profile_bind_signer",
        &input.identity,
        RedactedStrkey::from_full(&record.public_key_strkey()),
        &uuid::Uuid::new_v4().to_string(),
    );
    Ok(true)
}

#[cfg(test)]
fn bind_with_key(
    name: &str,
    profile: &Profile,
    window: &Path,
    key: &SigningKey,
) -> Result<bool, Failure> {
    let validated = ValidatedBindInput::validate(name, profile)?;
    bind_validated_with_key(
        &validated,
        window,
        key,
        &read_keyring_string,
        &write_keyring_string,
    )
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test fixtures fail loudly"
    )]
    use super::super::sign_policy::tests::enroll_owner_pubkey;
    use super::*;
    use serial_test::serial;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use stellar_agent_core::policy::pin::Pin;
    use stellar_agent_test_support::keyring_mock;

    struct EnvGuard {
        var: String,
    }
    impl EnvGuard {
        #[allow(
            unsafe_code,
            reason = "test-only env mutation; serialised by #[serial]"
        )]
        fn set(var: String, value: &str) -> Self {
            unsafe {
                std::env::set_var(&var, value);
            }
            Self { var }
        }
    }
    impl Drop for EnvGuard {
        #[allow(unsafe_code, reason = "test-only env cleanup")]
        fn drop(&mut self) {
            unsafe {
                std::env::remove_var(&self.var);
            }
        }
    }

    struct Fixture {
        dir: tempfile::TempDir,
        profile: Profile,
        owner: SigningKey,
        reads: Arc<AtomicUsize>,
    }
    impl Fixture {
        fn new() -> Self {
            let agent = SigningKey::from_bytes(&[21; 32]).verifying_key().to_bytes();
            let profile = Profile::builder_mainnet_named(
                "v",
                "https://rpc.example.invalid",
                "stellar-agent-signer-v",
                &stellar_strkey::ed25519::PublicKey(agent).to_string(),
                "stellar-agent-nonce-v",
                "default",
            )
            .build();
            let reads = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&reads);
            keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
                &profile.mcp_signer_default.service,
                &profile.mcp_signer_default.account,
                Arc::new(move || {
                    count.fetch_add(1, Ordering::SeqCst);
                }),
            )])
            .unwrap();
            let owner = SigningKey::from_bytes(&[11; 32]);
            enroll_owner_pubkey("v", &owner.verifying_key().to_bytes());
            let fixture = Self {
                dir: tempfile::tempdir().unwrap(),
                profile,
                owner,
                reads,
            };
            let legacy = format!(
                r#"{{"v":1,"public_key":"{}","role":"agent"}}"#,
                fixture.profile.mcp_signer_default.account
            );
            fixture.put(&legacy);
            fixture.pin(&fixture.owner, 1);
            fixture
        }
        fn window(&self) -> std::path::PathBuf {
            self.dir.path().join("state.window")
        }
        fn pin(&self, key: &SigningKey, sequence: i64) {
            let window = self.window();
            let lock =
                WindowStoreLock::acquire_for(&window, &self.profile.policy_window_state_key_id)
                    .unwrap();
            pin::write_for_test(
                &lock,
                &PinScope::for_profile(&window, &self.profile),
                &Pin::new(
                    sequence,
                    [sequence as u8; 32],
                    key.verifying_key().to_bytes(),
                )
                .unwrap(),
            )
            .unwrap();
        }
        fn put(&self, raw: &str) {
            write_keyring_string(
                &signer_identity_entry_ref(&self.profile.mcp_signer_default),
                raw,
            )
            .unwrap();
        }
        fn raw(&self) -> String {
            read_keyring_string(&signer_identity_entry_ref(&self.profile.mcp_signer_default))
                .unwrap()
                .unwrap()
        }
        fn bind(&self, key: &SigningKey) -> Result<bool, Failure> {
            bind_with_key("v", &self.profile, &self.window(), key)
        }
    }
    impl Failure {
        fn code(&self) -> &str {
            match self {
                Self::Refused(code, _) => code,
                Self::Wallet(error) => error.code(),
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            assert_eq!(
                self.reads.load(Ordering::SeqCst),
                0,
                "the agent seed is never read"
            );
        }
    }

    /// An `--owner-secret-env` value that names no set variable, or a variable
    /// without a valid S-strkey, refuses by the flag, without the variable
    /// name.
    #[tokio::test]
    #[serial]
    async fn owner_seed_variable_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };

        let unset_var = format!("{CREDENTIAL_MARKER}_{}", std::process::id());
        let failure = with_owner_seed(
            &unset_var,
            "profile-bind-signer",
            stellar_agent_core::wallet::MlockRequired::Warn,
            60,
            async |_key| -> Result<bool, Failure> { panic!("an unset variable yields no key") },
        )
        .await
        .unwrap_err();
        let Failure::Refused(code, detail) = failure else {
            panic!("an unset variable is a refusal of the verb");
        };
        assert_eq!(code, "profile.bind_signer_owner_seed");
        assert_eq!(
            detail,
            "--owner-secret-env names an environment variable that is not set"
        );
        assert_no_marker_in_text(&detail, CREDENTIAL_MARKER);

        let invalid_var = format!("{CREDENTIAL_MARKER}_INVALID_{}", std::process::id());
        let _invalid = EnvGuard::set(invalid_var.clone(), CREDENTIAL_MARKER);
        let failure = with_owner_seed(
            &invalid_var,
            "profile-bind-signer",
            stellar_agent_core::wallet::MlockRequired::Warn,
            60,
            async |_key| -> Result<bool, Failure> { panic!("an invalid seed yields no key") },
        )
        .await
        .unwrap_err();
        assert_no_marker_in_text(&format!("{failure:?}"), CREDENTIAL_MARKER);
        let Failure::Refused(code, detail) = failure else {
            panic!("an invalid seed is a refusal of the verb");
        };
        assert_eq!(code, "profile.bind_signer_owner_seed");
        assert_eq!(
            detail,
            "--owner-secret-env names an environment variable that does not hold a valid secret key (S...)"
        );
        assert_no_marker_in_text(&detail, CREDENTIAL_MARKER);
        let error = with_owner_seed(
            &invalid_var,
            "profile-bind-signer",
            stellar_agent_core::wallet::MlockRequired::Warn,
            60,
            async |_key| -> Result<bool, OwnerSeedError> {
                panic!("an invalid seed yields no key")
            },
        )
        .await
        .unwrap_err();
        assert_no_marker_in_text(&format!("{error:?}"), CREDENTIAL_MARKER);
    }

    #[test]
    #[serial]
    fn binding_needs_the_pinned_owner_seed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = Fixture::new();
        let before = f.raw();
        assert_eq!(
            f.bind(&SigningKey::from_bytes(&[12; 32]))
                .unwrap_err()
                .code(),
            "profile.bind_signer_owner_mismatch"
        );
        assert_eq!(f.raw(), before);
        assert!(f.bind(&f.owner).unwrap());
        let record = SignerIdentityRecord::parse(&f.raw()).unwrap();
        assert!(
            record
                .verify_owner_signature(&f.profile.mcp_signer_default)
                .is_ok()
        );
        let before = f.raw();
        assert!(!f.bind(&f.owner).unwrap());
        assert_eq!(f.raw(), before);
    }

    #[test]
    #[serial]
    fn a_binding_writes_the_bind_signer_audit_row() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut f = Fixture::new();
        f.profile.audit_log_path = f.dir.path().join("audit.jsonl");
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("v");
        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &f.profile.audit_log_hash_chain_key_id.service,
            &f.profile.audit_log_hash_chain_key_id.account,
        )
        .unwrap();
        assert!(f.bind(&f.owner).unwrap());
        let log = std::fs::read_to_string(&f.profile.audit_log_path).unwrap();
        let rows: Vec<serde_json::Value> = log
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .filter(|row: &serde_json::Value| row["kind"] == "signer_identity_enrolled")
            .collect();
        assert_eq!(rows.len(), 1, "{log}");
        assert_eq!(rows[0]["tool"], "profile_bind_signer", "{log}");
    }

    /// The row is written without the window lock: the first thing its writer
    /// reads is the audit key, and a payment can take the lock by then.
    #[test]
    #[serial]
    fn the_audit_row_is_written_without_the_window_lock() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut f = Fixture::new();
        f.profile.audit_log_path = f.dir.path().join("audit.jsonl");
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("v");
        let audit_key = &f.profile.audit_log_hash_chain_key_id;
        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &audit_key.service,
            &audit_key.account,
        )
        .unwrap();
        let free = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&free);
        let (window, window_key) = (f.window(), f.profile.policy_window_state_key_id.clone());
        let _hooked = keyring_mock::hook_reads(vec![keyring_mock::ReadHook::new(
            &audit_key.service,
            &audit_key.account,
            Arc::new(move || {
                let lock = WindowStoreLock::acquire_for(&window, &window_key);
                seen.lock().unwrap().push(lock.is_ok());
            }),
        )])
        .unwrap();
        assert!(f.bind(&f.owner).unwrap());
        let free = free.lock().unwrap();
        assert!(!free.is_empty(), "the row reads the audit key");
        assert!(free.iter().all(|free| *free), "{free:?}");
    }

    /// A window lock another command holds for a moment delays the binding
    /// and does not refuse it.
    #[test]
    #[serial]
    fn a_briefly_held_window_lock_delays_the_binding() {
        use stellar_agent_core::policy::state_lock::{lock_requests, window_lock_path};
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = Fixture::new();
        let input = ValidatedBindInput::validate("v", &f.profile).unwrap();
        let window_key = &f.profile.policy_window_state_key_id;
        let lock_file = window_lock_path(&f.window(), window_key);
        let requests = Arc::new(AtomicUsize::new(0));
        let observed = std::cell::RefCell::new(None);
        let read = |entry: &KeyringEntryRef| {
            observed.borrow_mut().get_or_insert_with(|| {
                let lock = WindowStoreLock::acquire_for(&f.window(), window_key).unwrap();
                let held = std::sync::Mutex::new(Some(lock));
                let (lock_file, requests) = (lock_file.clone(), Arc::clone(&requests));
                // A second request means that the first one was refused.
                lock_requests::observe(move |path| {
                    if path == lock_file && requests.fetch_add(1, Ordering::SeqCst) == 1 {
                        held.lock().unwrap().take();
                    }
                })
            });
            read_keyring_string(entry)
        };
        let bound =
            bind_validated_with_key(&input, &f.window(), &f.owner, &read, &write_keyring_string);
        drop(observed);
        assert!(bound.unwrap());
        assert_eq!(requests.load(Ordering::SeqCst), 2);
    }

    #[test]
    #[serial]
    fn a_keyring_failure_keeps_its_wallet_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = Fixture::new();
        let before = f.raw();
        let identity = signer_identity_entry_ref(&f.profile.mcp_signer_default);
        keyring_mock::inject_error(
            &identity.service,
            &identity.account,
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other("planted"))),
        )
        .unwrap();
        let failure = bind_with_key("v", &f.profile, &f.window(), &f.owner).unwrap_err();
        assert!(matches!(failure, Failure::Wallet(_)), "{failure:?}");
        assert_eq!(failure.code(), "auth.keyring_platform_error");
        assert_eq!(f.raw(), before);
    }

    #[test]
    #[serial]
    fn a_foreign_coordinate_cannot_be_bound() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = Fixture::new();
        let before = f.raw();
        let evil = Profile::builder_mainnet_named(
            "evil",
            "https://rpc.example.invalid",
            "stellar-agent-signer-v",
            &f.profile.mcp_signer_default.account,
            "stellar-agent-nonce-evil",
            "default",
        )
        .build();
        let attacker = SigningKey::from_bytes(&[12; 32]);
        let window = f.dir.path().join("evil.window");
        {
            let lock =
                WindowStoreLock::acquire_for(&window, &evil.policy_window_state_key_id).unwrap();
            pin::write_for_test(
                &lock,
                &PinScope::for_profile(&window, &evil),
                &Pin::new(1, [1; 32], attacker.verifying_key().to_bytes()).unwrap(),
            )
            .unwrap();
        }
        assert_eq!(
            bind_with_key("evil", &evil, &window, &attacker)
                .unwrap_err()
                .code(),
            "profile.bind_signer_coordinate_not_canonical"
        );
        assert_eq!(f.raw(), before);
    }

    #[test]
    #[serial]
    fn a_record_of_another_profile_is_never_rebound() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = Fixture::new();
        let key =
            stellar_strkey::ed25519::PublicKey::from_string(&f.profile.mcp_signer_default.account)
                .unwrap()
                .0;
        for (name, chain) in [
            ("elsewhere", f.profile.chain_id),
            ("v", stellar_agent_core::profile::caip2::Caip2::Testnet),
        ] {
            f.put(
                &SignerIdentityRecord::agent(key, name, chain)
                    .render()
                    .unwrap(),
            );
            let before = f.raw();
            assert_eq!(
                f.bind(&f.owner).unwrap_err().code(),
                "profile.bind_signer_record_conflict"
            );
            assert_eq!(f.raw(), before);
        }
    }

    #[test]
    #[serial]
    fn the_agent_key_is_no_owner_proof() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = Fixture::new();
        let agent = SigningKey::from_bytes(&[21; 32]);
        f.pin(&agent, 2);
        let before = f.raw();
        assert_eq!(
            f.bind(&agent).unwrap_err().code(),
            "profile.bind_signer_owner_is_signer"
        );
        assert_eq!(f.raw(), before);
    }

    #[test]
    #[serial]
    fn rebinding_follows_the_rotated_pin() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = Fixture::new();
        assert!(f.bind(&f.owner).unwrap());
        let next = SigningKey::from_bytes(&[12; 32]);
        use stellar_agent_core::policy::v1::{
            PolicyStateStore,
            canonical::canonical_bytes,
            signature::{build_owner_rotation, digest, sign},
            verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
        };
        let mut doc = include_str!("../../../../stellar-agent-core/tests/fixtures/policy-v2.toml")
            .replace("operator", "v")
            .parse::<toml_edit::DocumentMut>()
            .unwrap();
        doc.remove("mainnet");
        doc["sequence"] = toml_edit::value(2);
        let body = doc.to_string();
        doc["owner_rotation"] = toml_edit::Item::Table(
            build_owner_rotation(&body, &f.owner, &next.verifying_key().to_bytes()).unwrap(),
        );
        let body = doc.to_string();
        let signature = sign(&digest(&canonical_bytes(&body).unwrap()), &next);
        let path = f.dir.path().join("policy.toml");
        std::fs::write(
            &path,
            format!(
                "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                stellar_strkey::ed25519::PublicKey(next.verifying_key().to_bytes()),
                stellar_agent_core::hex::encode(&signature)
            ),
        )
        .unwrap();
        let policy = load_verified_policy(
            &PolicyLoad {
                path: &path,
                profile: &f.profile,
                profile_name: "v",
                owner_pubkey: &next.verifying_key().to_bytes(),
                owner_source: OwnerKeySource::Keyring,
                window_path: &f.window(),
            },
            PolicyStateStore::new(),
            PinMode::Advance,
        )
        .unwrap();
        assert_eq!(policy.owner(), next.verifying_key().to_bytes());
        let before = f.raw();
        assert_eq!(
            f.bind(&f.owner).unwrap_err().code(),
            "profile.bind_signer_owner_mismatch"
        );
        assert_eq!(f.raw(), before);
        assert!(f.bind(&next).unwrap());
        let record = SignerIdentityRecord::parse(&f.raw()).unwrap();
        assert_eq!(
            record.binding.as_ref().unwrap().owner.unwrap().0,
            next.verifying_key().to_bytes()
        );
        assert!(
            record
                .verify_owner_signature(&f.profile.mcp_signer_default)
                .is_ok()
        );
    }

    fn protected_profile(name: &str, agent_g: &str, protected_testnet: bool) -> Profile {
        use stellar_agent_core::profile::{ProtectionSetting, schema::PrimaryProviderRecord};

        let signer = KeyringEntryRef::default_signer(name);
        let nonce = KeyringEntryRef::default_nonce(name);
        let mut profile = if protected_testnet {
            Profile::builder_testnet_named(
                name,
                &signer.service,
                agent_g,
                &nonce.service,
                &nonce.account,
            )
            .rpc_url("https://rpc.example.invalid")
            .primary_provider(PrimaryProviderRecord::new(
                "primary-op",
                "rpc.example.invalid",
            ))
            .protections(ProtectionSetting::MainnetEquivalent)
            .build()
        } else {
            Profile::builder_mainnet_named(
                name,
                "https://rpc.example.invalid",
                &signer.service,
                agent_g,
                &nonce.service,
                &nonce.account,
            )
            .build()
        };
        profile.wallet.mlock_required = stellar_agent_core::wallet::MlockRequired::False;
        profile
    }

    fn secret_strkey(key: &SigningKey) -> String {
        stellar_strkey::ed25519::PrivateKey(key.to_bytes())
            .as_unredacted()
            .to_string()
            .to_string()
    }

    /// Computes the v2 signer-binding digest independently from the documented
    /// domain separator and seven length-prefixed UTF-8 fields.
    fn independent_v2_binding_digest(fields: [&str; 7]) -> [u8; 32] {
        use sha2::{Digest as _, Sha256};

        let mut hasher = Sha256::new();
        hasher.update(b"stellar-agent-signer-binding:v2");
        for field in fields {
            hasher.update((field.len() as u32).to_be_bytes());
            hasher.update(field.as_bytes());
        }
        hasher.finalize().into()
    }

    fn audit_bind_row_count(path: &Path) -> usize {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|row| {
                row["kind"] == "signer_identity_enrolled" && row["tool"] == "profile_bind_signer"
            })
            .count()
    }

    #[derive(Debug, clap::Parser)]
    struct BindWrap {
        #[command(flatten)]
        args: BindSignerArgs,
    }

    #[tokio::test]
    #[serial]
    async fn bind_standard_profile_refuses_before_init() {
        use clap::Parser as _;
        use clap::error::ErrorKind;

        // Clap requires both --profile and --owner-secret-env.
        for argv in [
            vec!["prog"],
            vec!["prog", "--profile", "v"],
            vec!["prog", "--owner-secret-env", "OWNER_VAR"],
        ] {
            assert_eq!(
                BindWrap::try_parse_from(argv).unwrap_err().kind(),
                ErrorKind::MissingRequiredArgument
            );
        }

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let agent = SigningKey::from_bytes(&[21; 32]).verifying_key().to_bytes();
        let agent_g = stellar_strkey::ed25519::PublicKey(agent).to_string();
        let mut standard = Profile::builder_testnet_named(
            "v",
            "stellar-agent-signer-v",
            &agent_g,
            "stellar-agent-nonce-v",
            "default",
        )
        .build();
        standard.wallet.mlock_required = stellar_agent_core::wallet::MlockRequired::False;
        loader::save_to_dir("v", &standard, &home.path().join("profiles")).unwrap();

        let window_calls = std::cell::Cell::new(0usize);
        let init_calls = std::cell::Cell::new(0usize);
        let env_reads = std::cell::Cell::new(0usize);
        let id_reads = std::cell::Cell::new(0usize);
        let id_writes = std::cell::Cell::new(0usize);
        let window_dir = home.path().join("never-created-window");
        let args = BindSignerArgs {
            profile: "v".to_owned(),
            owner_secret_env: "NEVER_READ_OWNER_VAR".to_owned(),
        };
        let mut output = Vec::new();
        let status = run_with_dependencies(
            &args,
            |name| loader::load_from_dir(name, &home.path().join("profiles"), None),
            |_| {
                window_calls.set(window_calls.get() + 1);
                window_dir.join("state.window")
            },
            || {
                init_calls.set(init_calls.get() + 1);
                Ok(())
            },
            |_| {
                env_reads.set(env_reads.get() + 1);
                Err(std::env::VarError::NotPresent)
            },
            |_| {
                id_reads.set(id_reads.get() + 1);
                Ok(None)
            },
            |_, _| {
                id_writes.set(id_writes.get() + 1);
                Ok(())
            },
            &mut output,
        )
        .await;
        assert_eq!(status, 1);
        let json = render::single_json_document(&output);
        assert_eq!(
            json["error"]["code"],
            "profile.bind_signer_protected_required"
        );
        assert_eq!(
            json["error"]["message"],
            "binding requires a profile with mainnet protections"
        );
        assert_eq!(window_calls.get(), 0);
        assert_eq!(init_calls.get(), 0);
        assert_eq!(env_reads.get(), 0);
        assert_eq!(id_reads.get(), 0);
        assert_eq!(id_writes.get(), 0);
        assert!(!window_dir.exists());
    }

    #[tokio::test]
    #[serial]
    async fn bind_local_refusals_precede_backend_and_owner_seed() {
        let agent = SigningKey::from_bytes(&[21; 32]).verifying_key().to_bytes();
        let agent_g = stellar_strkey::ed25519::PublicKey(agent).to_string();

        for protected_testnet in [true, false] {
            for case in [
                "scope_overlap",
                "noncanonical",
                "placeholder",
                "malformed_pin",
            ] {
                let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
                let mut profile = protected_profile("v", &agent_g, protected_testnet);
                match case {
                    "scope_overlap" => {
                        // Overlap both a key-scope conflict and a noncanonical signer service:
                        // reconciliation/key-scope runs first.
                        profile.mcp_signer_default.service = "stellar-agent-signer-custom".into();
                        let mut sibling = protected_profile("sibling", &agent_g, protected_testnet);
                        sibling.attestation_key_id = profile.attestation_key_id.clone();
                        loader::save_to_dir("sibling", &sibling, &home.path().join("profiles"))
                            .unwrap();
                    }
                    "noncanonical" => {
                        profile.mcp_signer_default.service = "stellar-agent-signer-custom".into();
                    }
                    "placeholder" => {
                        profile.mcp_signer_default.account = "default".into();
                    }
                    "malformed_pin" => {
                        profile.mcp_signer_default.account = "NOT_A_G_STRKEY".into();
                    }
                    _ => unreachable!(),
                }
                loader::save_to_dir("v", &profile, &home.path().join("profiles")).unwrap();

                let window_calls = std::cell::Cell::new(0usize);
                let init_calls = std::cell::Cell::new(0usize);
                let env_reads = std::cell::Cell::new(0usize);
                let id_reads = std::cell::Cell::new(0usize);
                let id_writes = std::cell::Cell::new(0usize);
                let window_dir = home.path().join("no-window-dir");
                let args = BindSignerArgs {
                    profile: "v".to_owned(),
                    owner_secret_env: "NEVER_READ_OWNER_VAR".to_owned(),
                };
                let mut output = Vec::new();
                let status = run_with_dependencies(
                    &args,
                    |name| loader::load_from_dir(name, &home.path().join("profiles"), None),
                    |_| {
                        window_calls.set(window_calls.get() + 1);
                        window_dir.join("state.window")
                    },
                    || {
                        init_calls.set(init_calls.get() + 1);
                        Ok(())
                    },
                    |_| {
                        env_reads.set(env_reads.get() + 1);
                        Err(std::env::VarError::NotPresent)
                    },
                    |_| {
                        id_reads.set(id_reads.get() + 1);
                        Ok(None)
                    },
                    |_, _| {
                        id_writes.set(id_writes.get() + 1);
                        Ok(())
                    },
                    &mut output,
                )
                .await;
                assert_eq!(
                    status, 1,
                    "protected_testnet={protected_testnet} case={case}"
                );
                let json = render::single_json_document(&output);
                let expected = match case {
                    "scope_overlap" => "profile.key_scope_conflict",
                    "noncanonical" => "profile.bind_signer_coordinate_not_canonical",
                    _ => "profile.bind_signer_record_conflict",
                };
                assert_eq!(
                    json["error"]["code"], expected,
                    "protected_testnet={protected_testnet} case={case}: {json}"
                );
                assert_eq!(window_calls.get(), 0);
                assert_eq!(init_calls.get(), 0);
                assert_eq!(env_reads.get(), 0);
                assert_eq!(id_reads.get(), 0);
                assert_eq!(id_writes.get(), 0);
                assert!(!window_dir.exists());
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn protected_testnet_binding_preserves_owner_chain_and_idempotency() {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use ed25519_dalek::{Signature, VerifyingKey};
        use stellar_agent_core::policy::state_lock::StateLockError;
        use stellar_agent_core::profile::caip2::Caip2;

        let agent_key = SigningKey::from_bytes(&[21; 32]);
        let agent = agent_key.verifying_key().to_bytes();
        let agent_g = stellar_strkey::ed25519::PublicKey(agent).to_string();
        let owner = SigningKey::from_bytes(&[11; 32]);
        let owner_g =
            stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes()).to_string();
        let other_owner = SigningKey::from_bytes(&[12; 32]);
        let other_owner_g =
            stellar_strkey::ed25519::PublicKey(other_owner.verifying_key().to_bytes()).to_string();

        for protected_testnet in [true, false] {
            let expected_chain = if protected_testnet {
                Caip2::Testnet
            } else {
                Caip2::Mainnet
            };
            let foreign_chain = if protected_testnet {
                Caip2::Mainnet
            } else {
                Caip2::Testnet
            };
            for initial_v1 in [true, false] {
                let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
                let mut profile = protected_profile("v", &agent_g, protected_testnet);
                profile.audit_log_path = home.path().join("audit.jsonl");
                assert_eq!(profile.chain_id, expected_chain);
                assert!(profile.protection_requirements().is_protected());
                if protected_testnet {
                    assert_eq!(profile.version, 3);
                }
                loader::save_to_dir("v", &profile, &home.path().join("profiles")).unwrap();

                let agent_reads = Arc::new(AtomicUsize::new(0));
                let owner_reads = Arc::new(AtomicUsize::new(0));
                let a_reads = Arc::clone(&agent_reads);
                let o_reads = Arc::clone(&owner_reads);
                let owner_ref = KeyringEntryRef::default_owner_key("v");
                keyring_mock::install_with_read_hooks(vec![
                    keyring_mock::ReadHook::new(
                        &profile.mcp_signer_default.service,
                        &profile.mcp_signer_default.account,
                        Arc::new(move || {
                            a_reads.fetch_add(1, Ordering::SeqCst);
                        }),
                    ),
                    keyring_mock::ReadHook::new(
                        &owner_ref.service,
                        &owner_ref.account,
                        Arc::new(move || {
                            o_reads.fetch_add(1, Ordering::SeqCst);
                        }),
                    ),
                ])
                .unwrap();
                stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("v");
                stellar_agent_network::keyring::rotate_keyring_secret_32(
                    &profile.audit_log_hash_chain_key_id.service,
                    &profile.audit_log_hash_chain_key_id.account,
                )
                .unwrap();
                enroll_owner_pubkey("v", &owner.verifying_key().to_bytes());

                let identity_ref = signer_identity_entry_ref(&profile.mcp_signer_default);
                let window = home.path().join("window-sub").join("state.window");
                let args = BindSignerArgs {
                    profile: "v".to_owned(),
                    owner_secret_env: "OWNER_VAR".to_owned(),
                };

                // 1. Missing, wrong-role, malformed, wrong-agent, and foreign records refuse
                // before creating the window directory.
                if !initial_v1 {
                    let wrong_agent_g = stellar_strkey::ed25519::PublicKey([99; 32]).to_string();
                    for bad in [
                        None,
                        Some("not-json".to_owned()),
                        Some(format!(
                            r#"{{"v":2,"public_key":"{agent_g}","role":"fee_payer","profile":"v","chain":"{}"}}"#,
                            expected_chain.caip2_str()
                        )),
                        Some(format!(
                            r#"{{"v":2,"public_key":"{wrong_agent_g}","role":"agent","profile":"v","chain":"{}"}}"#,
                            expected_chain.caip2_str()
                        )),
                        Some(
                            SignerIdentityRecord::agent(agent, "other", expected_chain)
                                .render()
                                .unwrap(),
                        ),
                        Some(
                            SignerIdentityRecord::agent(agent, "v", foreign_chain)
                                .render()
                                .unwrap(),
                        ),
                    ] {
                        if let Some(raw) = bad {
                            write_keyring_string(&identity_ref, &raw).unwrap();
                        } else {
                            let _ = keyring_core::Entry::new(
                                &identity_ref.service,
                                &identity_ref.account,
                            )
                            .unwrap()
                            .delete_credential();
                        }
                        let mut out = Vec::new();
                        let status = run_with_dependencies(
                            &args,
                            |name| loader::load_from_dir(name, &home.path().join("profiles"), None),
                            |_| window.clone(),
                            || Ok(()),
                            |_| Ok(secret_strkey(&owner)),
                            read_keyring_string,
                            write_keyring_string,
                            &mut out,
                        )
                        .await;
                        assert_eq!(status, 1);
                        assert_eq!(
                            render::single_json_document(&out)["error"]["code"],
                            "profile.bind_signer_record_conflict"
                        );
                        assert!(!window.parent().unwrap().exists());
                    }
                }

                // 2. Seed an unbound v1 or owner-free v2 identity record. For owner-free v2,
                // verify absent pin + absent owner refuses and a legacy secret stored in the
                // owner entry refuses while zeroizing its initialized bytes on drop.
                let unbound = if initial_v1 {
                    format!(r#"{{"v":1,"public_key":"{agent_g}","role":"agent"}}"#)
                } else {
                    SignerIdentityRecord::agent(agent, "v", expected_chain)
                        .render()
                        .unwrap()
                };
                write_keyring_string(&identity_ref, &unbound).unwrap();
                if !initial_v1 {
                    keyring_core::Entry::new(&owner_ref.service, &owner_ref.account)
                        .unwrap()
                        .delete_credential()
                        .unwrap();
                    let mut out = Vec::new();
                    let status = run_with_dependencies(
                        &args,
                        |name| loader::load_from_dir(name, &home.path().join("profiles"), None),
                        |_| window.clone(),
                        || Ok(()),
                        |_| Ok(secret_strkey(&owner)),
                        read_keyring_string,
                        write_keyring_string,
                        &mut out,
                    )
                    .await;
                    assert_eq!(status, 1);
                    assert_eq!(
                        render::single_json_document(&out)["error"]["code"],
                        "auth.keyring_not_found"
                    );

                    // Legacy S-strkey stored in owner entry refuses and zeroizes its bytes on drop.
                    let legacy_secret = secret_strkey(&owner);
                    keyring_core::Entry::new(&owner_ref.service, &owner_ref.account)
                        .unwrap()
                        .set_password(&legacy_secret)
                        .unwrap();
                    OWNER_ENTRY_ZEROIZED.with(|seen| seen.set(None));
                    let mut out = Vec::new();
                    let status = run_with_dependencies(
                        &args,
                        |name| loader::load_from_dir(name, &home.path().join("profiles"), None),
                        |_| window.clone(),
                        || Ok(()),
                        |_| Ok(secret_strkey(&owner)),
                        read_keyring_string,
                        write_keyring_string,
                        &mut out,
                    )
                    .await;
                    assert_eq!(status, 1);
                    assert_eq!(
                        render::single_json_document(&out)["error"]["code"],
                        "profile.bind_signer_storage"
                    );
                    assert_eq!(
                        OWNER_ENTRY_ZEROIZED.with(std::cell::Cell::get),
                        Some((legacy_secret.len(), true)),
                        "legacy owner entry bytes must be zeroized on drop"
                    );
                }

                // 3. Valid enrolled owner (pin absent) binds v1 and owner-free v2 records while
                // holding WindowStoreLock, zeroizes the owner entry buffer on drop, emits 1 audit
                // row, and passes independent v2 digest and enrolled-signer verification.
                enroll_owner_pubkey("v", &owner.verifying_key().to_bytes());
                OWNER_ENTRY_ZEROIZED.with(|seen| seen.set(None));
                let lock_observed_held = std::cell::Cell::new(false);
                let mut out = Vec::new();
                let status = run_with_dependencies(
                    &args,
                    |name| loader::load_from_dir(name, &home.path().join("profiles"), None),
                    |_| window.clone(),
                    || Ok(()),
                    |_| Ok(secret_strkey(&owner)),
                    read_keyring_string,
                    |entry, value| {
                        let probe = WindowStoreLock::acquire_for(
                            &window,
                            &profile.policy_window_state_key_id,
                        );
                        assert!(
                            matches!(probe, Err(StateLockError::WriterLocked)),
                            "window lock must be held during write_identity"
                        );
                        lock_observed_held.set(true);
                        write_keyring_string(entry, value)
                    },
                    &mut out,
                )
                .await;
                assert_eq!(
                    status,
                    0,
                    "protected_testnet={protected_testnet} initial_v1={initial_v1}: {}",
                    String::from_utf8_lossy(&out)
                );
                let json = render::single_json_document(&out);
                assert_eq!(json["data"]["profile"], "v");
                assert_eq!(json["data"]["bound"], true);
                assert!(lock_observed_held.get());
                assert_eq!(
                    OWNER_ENTRY_ZEROIZED.with(std::cell::Cell::get),
                    Some((owner_g.len(), true)),
                    "enrolled owner entry bytes must be zeroized on drop"
                );
                // Lock is released once binding returns.
                drop(
                    WindowStoreLock::acquire_for(&window, &profile.policy_window_state_key_id)
                        .expect("lock must be released after bind returns"),
                );
                assert_eq!(audit_bind_row_count(&profile.audit_log_path), 1);

                // Independent v2 digest and signature check.
                let stored = read_keyring_string(&identity_ref).unwrap().unwrap();
                let raw_json: serde_json::Value = serde_json::from_str(&stored).unwrap();
                assert_eq!(raw_json["v"], 2);
                assert_eq!(raw_json["public_key"], agent_g.as_str());
                assert_eq!(raw_json["role"], "agent");
                assert_eq!(raw_json["profile"], "v");
                assert_eq!(raw_json["chain"], expected_chain.caip2_str());
                assert_eq!(raw_json["owner"], owner_g.as_str());
                let sig_bytes: [u8; 64] = URL_SAFE_NO_PAD
                    .decode(raw_json["owner_sig"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                let signature = Signature::from_bytes(&sig_bytes);
                let vk = VerifyingKey::from_bytes(&owner.verifying_key().to_bytes()).unwrap();
                let expected_digest = independent_v2_binding_digest([
                    &agent_g,
                    "agent",
                    "v",
                    expected_chain.caip2_str(),
                    &owner_g,
                    &profile.mcp_signer_default.service,
                    &profile.mcp_signer_default.account,
                ]);
                assert!(vk.verify_strict(&expected_digest, &signature).is_ok());
                // Substituting chain, profile, or coordinate invalidates the signature.
                for tampered in [
                    [
                        agent_g.as_str(),
                        "agent",
                        "v",
                        foreign_chain.caip2_str(),
                        owner_g.as_str(),
                        profile.mcp_signer_default.service.as_str(),
                        profile.mcp_signer_default.account.as_str(),
                    ],
                    [
                        agent_g.as_str(),
                        "agent",
                        "other",
                        expected_chain.caip2_str(),
                        owner_g.as_str(),
                        profile.mcp_signer_default.service.as_str(),
                        profile.mcp_signer_default.account.as_str(),
                    ],
                    [
                        agent_g.as_str(),
                        "agent",
                        "v",
                        expected_chain.caip2_str(),
                        owner_g.as_str(),
                        "stellar-agent-signer-other",
                        profile.mcp_signer_default.account.as_str(),
                    ],
                ] {
                    let wrong_digest = independent_v2_binding_digest(tampered);
                    assert!(vk.verify_strict(&wrong_digest, &signature).is_err());
                }

                // The enrolled-signer verifier accepts the bound record in both feature states.
                let enrolled = stellar_agent_network::keyring::enrolled_signer(
                    "v",
                    &home.path().join("profiles"),
                    &profile,
                    stellar_agent_network::keyring::EnrolledRole::Agent,
                    &agent,
                    &owner.verifying_key().to_bytes(),
                )
                .expect("enrolled-signer verifier must accept freshly bound record");
                assert_eq!(enrolled.public_key(), agent);

                // 4. Idempotent repeat returns bound=false, unchanged bytes, no write, no new audit row.
                let writes = std::cell::Cell::new(0usize);
                let mut out = Vec::new();
                let status = run_with_dependencies(
                    &args,
                    |name| loader::load_from_dir(name, &home.path().join("profiles"), None),
                    |_| window.clone(),
                    || Ok(()),
                    |_| Ok(secret_strkey(&owner)),
                    read_keyring_string,
                    |_, _| {
                        writes.set(writes.get() + 1);
                        Ok(())
                    },
                    &mut out,
                )
                .await;
                assert_eq!(status, 0);
                assert_eq!(render::single_json_document(&out)["data"]["bound"], false);
                assert_eq!(writes.get(), 0);
                assert_eq!(read_keyring_string(&identity_ref).unwrap().unwrap(), stored);
                assert_eq!(audit_bind_row_count(&profile.audit_log_path), 1);

                if initial_v1 {
                    assert_eq!(agent_reads.load(Ordering::SeqCst), 0);
                    continue;
                }

                // 5. Invalid-signature repair re-signs and writes (bound=true).
                let mut bad_sig = raw_json.clone();
                bad_sig["owner_sig"] = serde_json::json!(URL_SAFE_NO_PAD.encode([0x55u8; 64]));
                write_keyring_string(&identity_ref, &bad_sig.to_string()).unwrap();
                let mut out = Vec::new();
                let status = run_with_dependencies(
                    &args,
                    |name| loader::load_from_dir(name, &home.path().join("profiles"), None),
                    |_| window.clone(),
                    || Ok(()),
                    |_| Ok(secret_strkey(&owner)),
                    read_keyring_string,
                    write_keyring_string,
                    &mut out,
                )
                .await;
                assert_eq!(status, 0);
                assert_eq!(render::single_json_document(&out)["data"]["bound"], true);
                assert_eq!(audit_bind_row_count(&profile.audit_log_path), 2);

                // 6. Pin precedence over differing enrolled owner key (enrolled owner not even read),
                // wrong owner refused, owner == agent refused.
                {
                    let lock =
                        WindowStoreLock::acquire_for(&window, &profile.policy_window_state_key_id)
                            .unwrap();
                    pin::write_for_test(
                        &lock,
                        &PinScope::for_profile(&window, &profile),
                        &Pin::new(1, [1; 32], other_owner.verifying_key().to_bytes()).unwrap(),
                    )
                    .unwrap();
                }
                // Enrolled owner still says `owner_g`, but pin says `other_owner_g`.
                owner_reads.store(0, Ordering::SeqCst);
                let mut out = Vec::new();
                let status = run_with_dependencies(
                    &args,
                    |name| loader::load_from_dir(name, &home.path().join("profiles"), None),
                    |_| window.clone(),
                    || Ok(()),
                    |_| Ok(secret_strkey(&owner)),
                    read_keyring_string,
                    write_keyring_string,
                    &mut out,
                )
                .await;
                assert_eq!(status, 1);
                assert_eq!(
                    render::single_json_document(&out)["error"]["code"],
                    "profile.bind_signer_owner_mismatch"
                );
                assert_eq!(owner_reads.load(Ordering::SeqCst), 0);

                // Binding with pinned `other_owner` succeeds without reading enrolled owner entry
                // for authority (the post-write audit writer may inspect owner state separately).
                OWNER_ENTRY_ZEROIZED.with(|seen| seen.set(None));
                let mut out = Vec::new();
                let status = run_with_dependencies(
                    &args,
                    |name| loader::load_from_dir(name, &home.path().join("profiles"), None),
                    |_| window.clone(),
                    || Ok(()),
                    |_| Ok(secret_strkey(&other_owner)),
                    read_keyring_string,
                    |entry, value| {
                        assert_eq!(
                            owner_reads.load(Ordering::SeqCst),
                            0,
                            "binding decision must use the pin without reading enrolled owner"
                        );
                        write_keyring_string(entry, value)
                    },
                    &mut out,
                )
                .await;
                assert_eq!(status, 0);
                assert_eq!(render::single_json_document(&out)["data"]["bound"], true);
                assert_eq!(OWNER_ENTRY_ZEROIZED.with(std::cell::Cell::get), None);
                let rotated = SignerIdentityRecord::parse(
                    &read_keyring_string(&identity_ref).unwrap().unwrap(),
                )
                .unwrap();
                assert_eq!(
                    rotated.binding.unwrap().owner.unwrap().0,
                    other_owner.verifying_key().to_bytes()
                );

                // Owner == agent refuses even when pinned.
                {
                    let lock =
                        WindowStoreLock::acquire_for(&window, &profile.policy_window_state_key_id)
                            .unwrap();
                    pin::write_for_test(
                        &lock,
                        &PinScope::for_profile(&window, &profile),
                        &Pin::new(2, [2; 32], agent).unwrap(),
                    )
                    .unwrap();
                }
                let mut out = Vec::new();
                let status = run_with_dependencies(
                    &args,
                    |name| loader::load_from_dir(name, &home.path().join("profiles"), None),
                    |_| window.clone(),
                    || Ok(()),
                    |_| Ok(secret_strkey(&agent_key)),
                    read_keyring_string,
                    write_keyring_string,
                    &mut out,
                )
                .await;
                assert_eq!(status, 1);
                assert_eq!(
                    render::single_json_document(&out)["error"]["code"],
                    "profile.bind_signer_owner_is_signer"
                );

                // 7. Corrupt pin refuses with profile.bind_signer_storage and NEVER falls back to
                // the valid enrolled owner key.
                let pin_entry = PinScope::for_profile(&window, &profile).pin_entry_ref();
                keyring_core::Entry::new(&pin_entry.service, &pin_entry.account)
                    .unwrap()
                    .set_password("corrupt-pin-json")
                    .unwrap();
                owner_reads.store(0, Ordering::SeqCst);
                let mut out = Vec::new();
                let status = run_with_dependencies(
                    &args,
                    |name| loader::load_from_dir(name, &home.path().join("profiles"), None),
                    |_| window.clone(),
                    || Ok(()),
                    |_| Ok(secret_strkey(&owner)),
                    read_keyring_string,
                    write_keyring_string,
                    &mut out,
                )
                .await;
                assert_eq!(status, 1);
                assert_eq!(
                    render::single_json_document(&out)["error"]["code"],
                    "profile.bind_signer_storage"
                );
                assert_eq!(
                    owner_reads.load(Ordering::SeqCst),
                    0,
                    "corrupt pin must never fall back to enrolled owner"
                );

                // 8. Write failure injection surfaces wallet error, emits no extra audit row,
                // and releases lock.
                keyring_core::Entry::new(&pin_entry.service, &pin_entry.account)
                    .unwrap()
                    .delete_credential()
                    .unwrap();
                write_keyring_string(&identity_ref, &unbound).unwrap();
                let rows_before = audit_bind_row_count(&profile.audit_log_path);
                let mut out = Vec::new();
                let status = run_with_dependencies(
                    &args,
                    |name| loader::load_from_dir(name, &home.path().join("profiles"), None),
                    |_| window.clone(),
                    || Ok(()),
                    |_| Ok(secret_strkey(&owner)),
                    read_keyring_string,
                    |_, _| Err(WalletError::Auth(AuthError::KeyringLocked)),
                    &mut out,
                )
                .await;
                assert_eq!(status, 1);
                assert_eq!(
                    render::single_json_document(&out)["error"]["code"],
                    "auth.keyring_locked"
                );
                assert_eq!(audit_bind_row_count(&profile.audit_log_path), rows_before);
                drop(
                    WindowStoreLock::acquire_for(&window, &profile.policy_window_state_key_id)
                        .expect("lock must be released after write failure"),
                );

                // Agent seed was never read in any case.
                assert_eq!(agent_reads.load(Ordering::SeqCst), 0);
                let _ = other_owner_g;
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn binding_rechecks_identity_under_lock() {
        use stellar_agent_core::policy::state_lock::StateLockError;

        let agent = SigningKey::from_bytes(&[21; 32]).verifying_key().to_bytes();
        let agent_g = stellar_strkey::ed25519::PublicKey(agent).to_string();
        let owner = SigningKey::from_bytes(&[11; 32]);

        for protected_testnet in [true, false] {
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let mut profile = protected_profile("v", &agent_g, protected_testnet);
            profile.audit_log_path = home.path().join("audit.jsonl");
            loader::save_to_dir("v", &profile, &home.path().join("profiles")).unwrap();
            keyring_mock::install().unwrap();
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("v");
            stellar_agent_network::keyring::rotate_keyring_secret_32(
                &profile.audit_log_hash_chain_key_id.service,
                &profile.audit_log_hash_chain_key_id.account,
            )
            .unwrap();
            enroll_owner_pubkey("v", &owner.verifying_key().to_bytes());

            let identity_ref = signer_identity_entry_ref(&profile.mcp_signer_default);
            let unbound = SignerIdentityRecord::agent(agent, "v", profile.chain_id)
                .render()
                .unwrap();
            let window = home.path().join("state.window");
            let args = BindSignerArgs {
                profile: "v".to_owned(),
                owner_secret_env: "OWNER_VAR".to_owned(),
            };

            // Case A: a competing binder completes between the pre-lock read and
            // WindowStoreLock acquisition. The locked reread observes lock contention
            // and the persisted bound record, returning bound=false with zero extra
            // writes or audit rows.
            write_keyring_string(&identity_ref, &unbound).unwrap();
            let reads = std::cell::Cell::new(0usize);
            let writes = std::cell::Cell::new(0usize);
            let lock_held_on_reread = std::cell::Cell::new(false);
            let mut out = Vec::new();
            let status = run_with_dependencies(
                &args,
                |name| loader::load_from_dir(name, &home.path().join("profiles"), None),
                |_| window.clone(),
                || Ok(()),
                |_| Ok(secret_strkey(&owner)),
                |entry| {
                    let call = reads.get();
                    reads.set(call + 1);
                    if call == 0 {
                        let pre_lock = read_keyring_string(entry)?;
                        assert!(
                            bind_with_key("v", &profile, &window, &owner).unwrap(),
                            "competing binder must succeed before outer lock acquisition"
                        );
                        Ok(pre_lock)
                    } else {
                        let probe = WindowStoreLock::acquire_for(
                            &window,
                            &profile.policy_window_state_key_id,
                        );
                        assert!(
                            matches!(probe, Err(StateLockError::WriterLocked)),
                            "identity reread must run while WindowStoreLock is held"
                        );
                        lock_held_on_reread.set(true);
                        read_keyring_string(entry)
                    }
                },
                |entry, value| {
                    writes.set(writes.get() + 1);
                    write_keyring_string(entry, value)
                },
                &mut out,
            )
            .await;
            assert_eq!(status, 0, "{}", String::from_utf8_lossy(&out));
            assert_eq!(reads.get(), 2);
            assert!(lock_held_on_reread.get());
            assert_eq!(writes.get(), 0);
            assert_eq!(render::single_json_document(&out)["data"]["bound"], false);
            assert_eq!(audit_bind_row_count(&profile.audit_log_path), 1);
            drop(
                WindowStoreLock::acquire_for(&window, &profile.policy_window_state_key_id)
                    .expect("lock must be released after idempotent reread"),
            );

            // Case B: identity is removed, corrupted, or replaced by a foreign record between
            // pre-lock read and locked reread -> locked reread proves contention and refuses
            // conflict with zero writes or extra audit rows.
            let foreign = SignerIdentityRecord::agent(agent, "other", profile.chain_id)
                .render()
                .unwrap();
            for changed in [None, Some("corrupt".to_owned()), Some(foreign)] {
                write_keyring_string(&identity_ref, &unbound).unwrap();
                let reads = std::cell::Cell::new(0usize);
                let writes = std::cell::Cell::new(0usize);
                let lock_held_on_reread = std::cell::Cell::new(false);
                let mut out = Vec::new();
                let status = run_with_dependencies(
                    &args,
                    |name| loader::load_from_dir(name, &home.path().join("profiles"), None),
                    |_| window.clone(),
                    || Ok(()),
                    |_| Ok(secret_strkey(&owner)),
                    |entry| {
                        let call = reads.get();
                        reads.set(call + 1);
                        if call == 0 {
                            let pre_lock = read_keyring_string(entry)?;
                            if let Some(replacement) = &changed {
                                write_keyring_string(&identity_ref, replacement)?;
                            } else {
                                keyring_core::Entry::new(
                                    &identity_ref.service,
                                    &identity_ref.account,
                                )
                                .unwrap()
                                .delete_credential()
                                .unwrap();
                            }
                            Ok(pre_lock)
                        } else {
                            let probe = WindowStoreLock::acquire_for(
                                &window,
                                &profile.policy_window_state_key_id,
                            );
                            assert!(
                                matches!(probe, Err(StateLockError::WriterLocked)),
                                "identity reread must run while WindowStoreLock is held"
                            );
                            lock_held_on_reread.set(true);
                            read_keyring_string(entry)
                        }
                    },
                    |entry, value| {
                        writes.set(writes.get() + 1);
                        write_keyring_string(entry, value)
                    },
                    &mut out,
                )
                .await;
                assert_eq!(status, 1);
                assert_eq!(reads.get(), 2);
                assert!(lock_held_on_reread.get());
                assert_eq!(writes.get(), 0);
                assert_eq!(
                    render::single_json_document(&out)["error"]["code"],
                    "profile.bind_signer_record_conflict"
                );
                assert_eq!(audit_bind_row_count(&profile.audit_log_path), 1);
                drop(
                    WindowStoreLock::acquire_for(&window, &profile.policy_window_state_key_id)
                        .expect("lock must be released after conflict reread"),
                );
            }
        }
    }
}
