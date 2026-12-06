//! Shared secret-env signer ceremony for CLI write commands.
//!
//! Every subcommand that accepts a `--*-secret-env <VAR>` flag derives a
//! `SoftwareSigningKey` from an `S...` ed25519 strkey stored in an
//! environment variable through the same mlock-protected unlock window:
//!
//! 1. Read the S-strkey from the named env var into a `Zeroizing<String>`.
//! 2. Parse it into a 32-byte seed; wrap the seed in `Zeroizing<[u8; 32]>`.
//! 3. Explicitly zeroize the `Copy` residue left in `PrivateKey.0` (until
//!    `stellar-strkey` gains its own `Drop`/`Zeroize` impl for the type).
//! 4. Borrow the seed into `Wallet::unlock`, which copies into a stable home
//!    after the resolved profile's configured lock attempt.
//! 5. Transfer that home into `SoftwareSigningKey` via `signer_from_wallet`.
//!    The signer zeroizes before unlocking and freeing its home on drop. The
//!    command keeps it for its run, which can outlast the wallet's
//!    clock-checked unlock TTL.
//!
//! The ceremony erases the wallet's own copies only. The inherited process
//! environment keeps the exported seed for the life of the process. Runtime
//! signing for a profile with mainnet protections refuses environment-variable
//! seed sources through [`check_runtime_signer_source`],
//! [`runtime_env_signer_preflight`], and [`MainnetSignerChoice::from_flags`].
//! Standard-testnet software signing and enrollment use this ceremony. Policy
//! signing, signer binding, and window-state resets read owner seeds through
//! `commands::profile::owner_seed`.
//!
//! [`resolve_software_signer_from_env`] reads the environment and delegates to
//! [`resolve_software_signer_from_snapshot`]. Signer enrollment passes its one
//! acquired snapshot directly to the latter. Both entries share the `[wallet]`
//! profile controls and zeroization discipline.
//!
//! # `WalletMlockFailed` audit recording
//!
//! When `Wallet::unlock` degrades under `MlockRequired::Warn` (mlock
//! unavailable), [`resolve_software_signer_from_env`] returns the details in
//! [`SignerCeremonyOutcome::mlock_degradation`]. A caller that holds an open
//! audit writer when it resolves the signer writes the `WalletMlockFailed`
//! entry through [`record_mlock_degradation`]: the smart-account handler
//! context, `execute`, `multicall`, the timelock verbs, and `accounts
//! deploy-c` with `--profile`. Every other caller relies on the
//! `tracing::warn!` that `Wallet::unlock` emits.
//!
//! # Enrolled signer identity
//!
//! Protected profiles refuse runtime environment-seed resolvers before
//! identity preflight, keyring initialization, or environment reads. Runtime
//! Ledger and keyring resolvers validate protected identity evidence before
//! device or seed access and compare the resolved key with the enrolled pin.
//! Both protected chains require this evidence in both feature states.
//! Enrollment ceremonies establish identity and use the raw derivation path.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use stellar_agent_core::audit_log::entry::AuditEntry;
use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_core::error::{AuthError, ValidationError, WalletError, WalletStateError};
use stellar_agent_core::profile::{Profile, ProtectionRequirements, caip2::Caip2};
#[cfg(test)]
use stellar_agent_core::wallet::{DEFAULT_TTL_SECONDS, MlockRequired};
use stellar_agent_core::wallet::{MlockDegradation, Wallet};
use stellar_agent_network::keyring::{EnrolledRole, EnrolledSigner, lazy_signer_from_keyring};
use stellar_agent_network::signing::hardware::HardwareSigningKey;
use stellar_agent_network::signing::source::require_signer_key;
use stellar_agent_network::signing::wallet::signer_from_wallet;
use stellar_agent_network::{
    KeyringSignHandle, MessagePayload, Signer, SmartAccountAuthDigest, SoftwareSigningKey,
    SorobanAuthPayload, TxSigningPayload, WebAuthnAssertion,
};
use stellar_agent_smart_account::deployment::DeployerKeypair;
use zeroize::Zeroizing;

/// Outcome of [`resolve_software_signer_from_env`]: the derived signer plus
/// whether the mlock-protected unlock window degraded to unprotected memory.
///
/// `#[must_use]`: a call site that derives a signer without inspecting
/// `mlock_degradation` silently drops the information needed to record a
/// `WalletMlockFailed` audit-log entry via [`record_mlock_degradation`].
#[must_use]
pub(crate) struct SignerCeremonyOutcome {
    /// The derived signing key.
    pub(crate) signer: SoftwareSigningKey,
    /// `Some` when `Wallet::unlock` degraded under `MlockRequired::Warn`.
    pub(crate) mlock_degradation: Option<MlockDegradation>,
}

#[cfg(test)]
thread_local! {
    /// Calls to [`resolve_software_signer_from_env`] on this thread.
    static SIGNER_RESOLUTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Calls to [`mainnet_signer`] on this thread.
    static MAINNET_SIGNERS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many signer resolutions the calling thread attempted: the
/// environment ceremonies of [`resolve_software_signer_from_env`] plus the
/// mainnet signers [`mainnet_signer`] constructs.
///
/// An attempt counts when it starts, before it succeeds or fails.
/// The lazy Ledger signer opens its device on its first [`Signer`] method call.
/// The lazy keyring signer reads its seed during signing; `public_key` returns
/// the expected key without a keyring read. Construction accesses neither.
///
/// A command test on a current-thread runtime reads it before and after one
/// command: an unchanged count proves the command refused before it resolved
/// any signer, from the environment, the keyring or a Ledger.
#[cfg(test)]
pub(crate) fn signer_resolutions_on_this_thread() -> usize {
    SIGNER_RESOLUTIONS.with(std::cell::Cell::get) + MAINNET_SIGNERS.with(std::cell::Cell::get)
}

/// Supplies the device public key and Ledger signer for a test on this thread.
#[cfg(test)]
pub(crate) type LedgerSignerFactory = std::rc::Rc<
    dyn Fn(
        u32,
        &str,
    ) -> Result<
        (
            stellar_strkey::ed25519::PublicKey,
            Box<dyn Signer + Send + Sync>,
        ),
        WalletError,
    >,
>;

#[cfg(test)]
thread_local! {
    /// The Ledger signer factory a test set on this thread.
    static LEDGER_SIGNER_FACTORY: std::cell::RefCell<Option<LedgerSignerFactory>> =
        const { std::cell::RefCell::new(None) };
}

/// Restores the previous Ledger signer factory when dropped.
#[cfg(test)]
pub(crate) struct LedgerSignerFactoryGuard(Option<LedgerSignerFactory>);

#[cfg(test)]
impl Drop for LedgerSignerFactoryGuard {
    fn drop(&mut self) {
        let previous = self.0.take();
        LEDGER_SIGNER_FACTORY.with(|factory| *factory.borrow_mut() = previous);
    }
}

/// Makes Ledger signers on this thread come from `factory` until the guard drops.
#[cfg(test)]
pub(crate) fn set_ledger_signer_factory(factory: LedgerSignerFactory) -> LedgerSignerFactoryGuard {
    LedgerSignerFactoryGuard(LEDGER_SIGNER_FACTORY.with(|slot| slot.replace(Some(factory))))
}

/// Derives a software signer using the loaded profile's wallet controls.
///
/// # Errors
/// Refuses an absent or invalid seed, an invalid TTL, or an unsuccessful unlock.
pub(crate) async fn resolve_software_signer_from_env(
    var_name: &str,
    wallet_label: &str,
    profile: &Profile,
) -> Result<SignerCeremonyOutcome, WalletError> {
    #[cfg(test)]
    SIGNER_RESOLUTIONS.with(|count| count.set(count.get() + 1));
    let s_strkey: Zeroizing<String> = Zeroizing::new(
        std::env::var(var_name)
            .map_err(|_| WalletError::Validation(ValidationError::SecretEnvNotSet))?,
    );
    resolve_software_signer_from_snapshot(&s_strkey, wallet_label, profile).await
}

/// Derives a signer from the zeroizing input that enrollment persists.
///
/// # Errors
/// Refuses an invalid seed, an invalid TTL, or an unsuccessful unlock.
pub(crate) async fn resolve_software_signer_from_snapshot(
    s_strkey: &Zeroizing<String>,
    wallet_label: &str,
    profile: &Profile,
) -> Result<SignerCeremonyOutcome, WalletError> {
    let mlock_required = profile.wallet.mlock_required;
    let ttl_seconds = profile.wallet.unlock_ttl_seconds;
    let mut private_key = stellar_strkey::ed25519::PrivateKey::from_string(s_strkey)
        .map_err(|_| WalletError::Validation(ValidationError::SecretEnvInvalid))?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(private_key.0);
    zeroize::Zeroize::zeroize(&mut private_key.0);

    let wallet = Wallet::unlock(wallet_label.to_owned(), &seed, ttl_seconds, mlock_required)
        .map_err(|e| {
            WalletError::WalletState(WalletStateError::UnlockFailed {
                detail: e.to_string(),
            })
        })?;
    let mlock_degradation = wallet.mlock_degradation().cloned();

    let signer = signer_from_wallet(wallet)?;
    Ok(SignerCeremonyOutcome {
        signer,
        mlock_degradation,
    })
}

/// Checks the resolved signer's identity on a protected profile.
///
/// Standard testnet returns without touching the signer. Both protected chains
/// validate the pin before fetching the signer's public key, then compare it
/// with that pin. This check grants no write authority.
///
/// # Errors
///
/// - The signer's own error when its public key cannot be fetched.
/// - `auth.enrolled_signer_unpinned` when the profile's
///   `mcp_signer_default.account` is the placeholder or malformed.
/// - `auth.enrolled_signer_mismatch` when the signer is not the enrolled
///   identity.
pub(crate) async fn require_enrolled_signer(
    profile_name: &str,
    profile: &Profile,
    signer: &dyn Signer,
) -> Result<(), WalletError> {
    if stellar_agent_core::profile::enrolled_signer_pin(profile_name, profile)?.is_none() {
        return Ok(());
    }
    let derived = signer.public_key().await?.to_string().to_string();
    stellar_agent_core::profile::check_enrolled_signer(profile_name, profile, &derived)?;
    Ok(())
}

/// Identity evidence permitting signer construction, without write authority.
pub(crate) struct SignerPreflight {
    _enrolled: Option<EnrolledSigner>,
}

/// Validates pure identity inputs before resolving the protected profile directory.
pub(crate) fn runtime_signer_preflight(
    name: &str,
    profile: &Profile,
    role: EnrolledRole,
    expected: Option<(&str, &'static str)>,
) -> Result<SignerPreflight, WalletError> {
    let Some(pin) = stellar_agent_core::profile::enrolled_signer_pin(name, profile)? else {
        return Ok(SignerPreflight { _enrolled: None });
    };
    let (source, flag) = expected.unwrap_or((&pin, "mcp_signer_default.account"));
    let expected_key = stellar_strkey::ed25519::PublicKey::from_string(source)
        .map_err(|_| ValidationError::address_argument(flag))?;
    let directory = super::mainnet_write::mainnet_profiles_dir()?;
    protected_signer_preflight(
        name,
        profile,
        &directory,
        role,
        &expected_key.0,
        expected.map(|(_, flag)| flag),
    )
}

/// Acquires owner and identity evidence only, using the concrete stored-profile directory.
fn protected_signer_preflight(
    name: &str,
    profile: &Profile,
    directory: &std::path::Path,
    role: EnrolledRole,
    expected_key: &[u8; 32],
    source_flag: Option<&'static str>,
) -> Result<SignerPreflight, WalletError> {
    stellar_agent_network::keyring::init_platform_keyring_store()?;
    let owner =
        stellar_agent_core::profile::owner_key::read_enrolled_owner(profile)?.ok_or_else(|| {
            AuthError::EnrolledIdentityUnusable {
                profile: name.to_owned(),
                reason: "owner_required",
                enrolled: None,
                source_flag: None,
            }
        })?;
    let enrolled = stellar_agent_network::keyring::enrolled_signer(
        name,
        directory,
        profile,
        role,
        expected_key,
        &owner,
    )
    .map_err(|mut error| {
        if let WalletError::Auth(AuthError::EnrolledIdentityUnusable {
            reason: "public_key_mismatch" | "fee_source_mismatch",
            source_flag: flag,
            ..
        }) = &mut error
        {
            *flag = source_flag;
        }
        error
    })?;
    Ok(SignerPreflight {
        _enrolled: Some(enrolled),
    })
}

/// Pure requirements-aware runtime signer-source admissibility check.
///
/// Refuses an environment-only runtime signer source whenever `requirements`
/// carries mainnet protections. Hardware (`sign_with_ledger == true`) takes
/// precedence over a co-supplied environment flag. Performs no I/O, reads no
/// environment variable, and touches neither the keyring nor any device.
///
/// # Errors
///
/// `validation.mainnet_secret_env_refused` when `requirements.is_protected()`,
/// `sign_with_ledger` is `false`, and `secret_env` is `Some`.
pub(crate) fn check_runtime_signer_source(
    requirements: ProtectionRequirements,
    sign_with_ledger: bool,
    secret_env: Option<&str>,
) -> Result<(), WalletError> {
    if requirements.is_protected() && !sign_with_ledger && secret_env.is_some() {
        return Err(ValidationError::MainnetSecretEnvRefused.into());
    }
    Ok(())
}

/// Proof that an environment-variable runtime signer is admissible for this profile.
///
/// Only [`runtime_env_signer_preflight`] constructs this token, refusing every
/// profile with mainnet protections before directory acquisition, identity
/// evidence, keyring access, or environment reads.
pub(crate) struct EnvSignerPreflight<'a> {
    profile: &'a Profile,
}

/// Checks runtime environment-source admissibility for `profile` without I/O.
///
/// Standard testnet passes without reading disk or keyring state. Both
/// protected chains refuse with `validation.mainnet_secret_env_refused` before
/// directory acquisition, identity evidence, keyring initialization, or
/// environment reads.
///
/// # Errors
///
/// `validation.mainnet_secret_env_refused` when
/// `profile.protection_requirements().is_protected()` is `true`.
pub(crate) fn runtime_env_signer_preflight(
    profile: &Profile,
) -> Result<EnvSignerPreflight<'_>, WalletError> {
    check_runtime_signer_source(profile.protection_requirements(), false, Some(""))?;
    Ok(EnvSignerPreflight { profile })
}

/// Unlocks the runtime environment signer only after source-admissibility preflight.
pub(crate) async fn software_signer_after_preflight(
    identity: &EnvSignerPreflight<'_>,
    variable: &str,
    label: &str,
) -> Result<SignerCeremonyOutcome, WalletError> {
    resolve_software_signer_from_env(variable, label, identity.profile).await
}

/// Opens hardware only after profile identity has passed.
pub(crate) fn hardware_signer_after_preflight(
    _identity: &SignerPreflight,
    account_index: u32,
) -> Result<Box<dyn Signer + Send + Sync>, WalletError> {
    #[cfg(test)]
    if let Some(factory) = LEDGER_SIGNER_FACTORY.with(|slot| slot.borrow().clone()) {
        return factory(account_index, "").map(|(_, signer)| signer);
    }
    Ok(Box::new(
        HardwareSigningKey::native()?.with_account_index(account_index),
    ))
}

/// Opens and compares the Ledger only after profile identity has passed.
pub(crate) async fn ledger_signer_after_preflight(
    _identity: &SignerPreflight,
    account_index: u32,
    source: &str,
    flag: &'static str,
) -> Result<Box<dyn Signer + Send + Sync>, WalletError> {
    ledger_signer(account_index, source, flag).await
}

/// Resolves a deployer from `--deployer-secret-env` or `--sign-with-ledger`
/// and holds it to the profile's enrolled identity.
///
/// Returns the deployer with any `mlock` degradation the seed ceremony
/// reported. The Ledger arm reports none.
///
/// # Errors
///
/// - `validation.signer_source_required` when neither flag is supplied.
/// - `validation.mainnet_secret_env_refused` when a protected profile uses
///   `--deployer-secret-env`.
/// - `validation.secret_env_not_set` or `validation.secret_env_invalid` for an
///   absent or invalid seed, and `wallet_state.unlock_failed` when the unlock
///   fails.
/// - The Ledger device errors (`wallet_state.hardware_not_found`, or the
///   timeout and wrong-app variants).
/// - The enrolled-signer refusals of [`require_enrolled_signer`].
pub(crate) async fn resolve_deployer_keypair(
    deployer_secret_env: Option<&str>,
    sign_with_ledger: bool,
    account_index: u32,
    wallet_label: &str,
    profile: &Profile,
    profile_name: &str,
) -> Result<(DeployerKeypair, Option<MlockDegradation>), WalletError> {
    let (signer, var_name, degradation): (Box<dyn Signer + Send + Sync>, _, _) = if sign_with_ledger
    {
        let identity = runtime_signer_preflight(profile_name, profile, EnrolledRole::Agent, None)?;
        let signer = hardware_signer_after_preflight(&identity, account_index)?;
        (signer, None, None)
    } else {
        let var_name = deployer_secret_env.ok_or_else(|| {
            WalletError::Validation(ValidationError::SignerSourceRequired {
                detail: "no deployer signer flag specified; pass --deployer-secret-env <VAR> \
                             or --sign-with-ledger"
                    .to_owned(),
            })
        })?;
        let identity = runtime_env_signer_preflight(profile)?;
        let SignerCeremonyOutcome {
            signer,
            mlock_degradation,
        } = software_signer_after_preflight(&identity, var_name, wallet_label).await?;
        (Box::new(signer), Some(var_name), mlock_degradation)
    };
    require_enrolled_signer(profile_name, profile, signer.as_ref()).await?;
    let deployer = match var_name {
        Some(var_name) => DeployerKeypair::SecretEnv {
            var_name: var_name.to_owned(),
            signer,
        },
        None => DeployerKeypair::Ledger {
            account_index,
            signer,
        },
    };
    Ok((deployer, degradation))
}

/// Records a `WalletMlockFailed` audit-log entry when `degradation` is
/// `Some`, using the caller's already-open audit writer.
///
/// No-op when `degradation` is `None`. Best-effort: a poisoned writer mutex
/// or a failed write does not fail the signing operation. Either is logged at
/// `error` with the event kind, matching the `write_success_audit_rows` /
/// `write_failure_audit_row` convention used elsewhere in the CLI.
pub(crate) fn record_mlock_degradation(
    audit_writer: &Arc<Mutex<AuditWriter>>,
    degradation: Option<&MlockDegradation>,
    profile_name: &str,
    request_id: &str,
) {
    let Some(degradation) = degradation else {
        return;
    };
    let entry = AuditEntry::new_mlock_failed(
        profile_name.to_owned(),
        degradation.reason.clone(),
        degradation.errno,
        request_id.to_owned(),
    );
    crate::commands::value_audit::write_row_logged(
        audit_writer,
        entry,
        "wallet_mlock_failed",
        request_id,
    );
}

/// The signer a mainnet write signs with, resolved from the verb's flags
/// without any I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MainnetSignerChoice {
    /// The connected Ledger at `account_index`.
    Ledger {
        /// The BIP-44 account index.
        account_index: u32,
    },
    /// The profile's enrolled agent seed in the keyring, read at signing.
    Keyring,
}

impl MainnetSignerChoice {
    /// The protected runtime signer of a verb that takes `--sign-with-ledger`
    /// and `--secret-env`, chosen from the flags alone under `requirements`:
    ///
    /// - `--sign-with-ledger` selects the Ledger at `account_index`, also when
    ///   `--secret-env` is given beside it.
    /// - `--secret-env` without `--sign-with-ledger` is refused when
    ///   `requirements.is_protected()` is `true` via
    ///   [`check_runtime_signer_source`].
    /// - No signer flag selects the profile's enrolled seed in the keyring.
    ///
    /// The variable named by `secret_env` is never read.
    ///
    /// # Errors
    ///
    /// `validation.mainnet_secret_env_refused` when `requirements.is_protected()`
    /// and `secret_env` is given without `sign_with_ledger`.
    pub(crate) fn from_flags_for(
        requirements: ProtectionRequirements,
        sign_with_ledger: bool,
        account_index: u32,
        secret_env: Option<&str>,
    ) -> Result<Self, WalletError> {
        check_runtime_signer_source(requirements, sign_with_ledger, secret_env)?;
        if sign_with_ledger {
            Ok(Self::Ledger { account_index })
        } else {
            Ok(Self::Keyring)
        }
    }

    /// Mainnet-specific wrapper over [`Self::from_flags_for`].
    ///
    /// # Errors
    ///
    /// `validation.mainnet_secret_env_refused` when `secret_env` is given
    /// without `sign_with_ledger`.
    pub(crate) fn from_flags(
        sign_with_ledger: bool,
        account_index: u32,
        secret_env: Option<&str>,
    ) -> Result<Self, WalletError> {
        const MAINNET_REQUIREMENTS: ProtectionRequirements =
            match ProtectionRequirements::derive(Caip2::Mainnet, None) {
                Ok(requirements) => requirements,
                #[allow(
                    clippy::panic,
                    reason = "compile-time invariant: Caip2::Mainnet with None is always Ok"
                )]
                Err(_) => panic!("mainnet protection requirements derivation is infallible"),
            };
        Self::from_flags_for(
            MAINNET_REQUIREMENTS,
            sign_with_ledger,
            account_index,
            secret_env,
        )
    }

    /// The signer kind the submission records.
    #[must_use]
    pub(crate) fn submission_kind(&self) -> stellar_agent_network::SubmissionSignerKind {
        match self {
            Self::Ledger { .. } => stellar_agent_network::SubmissionSignerKind::Hardware,
            Self::Keyring => stellar_agent_network::SubmissionSignerKind::Keyring,
        }
    }
}

/// A mainnet signer, constructed after the authorization is minted.
///
/// `handle_failure` records whether lazy signer acquisition failed inside the
/// authorized attach: either a keyring handle error or a Ledger device open,
/// key-read, or key-mismatch error. Both map to `SignerUnavailable`.
pub(crate) struct MainnetSigner {
    signer: Box<dyn Signer + Send + Sync>,
    handle_failure: Option<Arc<AtomicBool>>,
}

impl MainnetSigner {
    /// The signer the authorized attach signs with.
    #[must_use]
    pub(crate) fn signer(&self) -> &(dyn Signer + Send + Sync) {
        self.signer.as_ref()
    }

    /// Whether lazy signer acquisition returned an error inside the attach.
    #[must_use]
    pub(crate) fn handle_failed(&self) -> bool {
        self.handle_failure
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
    }
}

/// Constructs the signer `choice` names for the enrolled Agent or FeePayer identity.
///
/// Runs after the authorization is minted. The source must first match the
/// enrolled evidence. Neither the Ledger nor the keyring seed is accessed
/// here: the Ledger is opened and checked against `source` on its first
/// [`Signer`] call after the authorized attach durably claims the
/// authorization, and the keyring seed is read inside its signing call.
///
/// # Errors
///
/// Refuses a malformed source address or a source that differs from the enrolled
/// evidence (`auth.enrolled_identity_unusable`) before constructing a signer,
/// and returns the refusal of [`lazy_signer_from_keyring`] for the keyring.
pub(crate) async fn mainnet_signer(
    profile_name: &str,
    choice: &MainnetSignerChoice,
    enrolled: &EnrolledSigner,
    source: &str,
    source_flag: &'static str,
) -> Result<MainnetSigner, WalletError> {
    let key = stellar_strkey::ed25519::PublicKey::from_string(source)
        .map_err(|_| ValidationError::address_argument(source_flag))?;
    if key.0 != enrolled.public_key() {
        return Err(
            stellar_agent_core::error::AuthError::EnrolledIdentityUnusable {
                profile: profile_name.to_owned(),
                reason: match enrolled.role() {
                    stellar_agent_network::keyring::EnrolledRole::Agent => "public_key_mismatch",
                    stellar_agent_network::keyring::EnrolledRole::FeePayer => "fee_source_mismatch",
                },
                enrolled: Some(
                    stellar_strkey::ed25519::PublicKey(enrolled.public_key())
                        .to_string()
                        .to_string(),
                ),
                source_flag: Some(source_flag),
            }
            .into(),
        );
    }
    #[cfg(test)]
    MAINNET_SIGNERS.with(|count| count.set(count.get() + 1));
    match choice {
        MainnetSignerChoice::Ledger { account_index } => {
            let failed = Arc::new(AtomicBool::new(false));
            Ok(MainnetSigner {
                signer: Box::new(LazyLedgerSigner::new(
                    *account_index,
                    source.to_owned(),
                    source_flag,
                    Arc::clone(&failed),
                )),
                handle_failure: Some(failed),
            })
        }
        MainnetSignerChoice::Keyring => {
            let handle = lazy_signer_from_keyring(enrolled.seed_entry(), source)?;
            let failed = Arc::new(AtomicBool::new(false));
            Ok(MainnetSigner {
                signer: Box::new(KeyringHandleSigner {
                    handle,
                    failed: Arc::clone(&failed),
                }),
                handle_failure: Some(failed),
            })
        }
    }
}

/// Lazy Ledger facade for checked runtime signing.
///
/// Opens the device through [`ledger_signer`] and caches it on the first
/// [`Signer`] call, after the authorization is durably claimed. Errors during
/// opening, key lookup, or key matching (`auth.signer_key_mismatch`) mark
/// `failed` so the pipeline classifies the refusal as `SignerUnavailable`;
/// subsequent device refusals during signing (such as user refusal) leave
/// `failed` unset so the pipeline classifies them as `SignRefused`.
pub(crate) struct LazyLedgerSigner {
    account_index: u32,
    source: String,
    source_flag: &'static str,
    inner: tokio::sync::OnceCell<Box<dyn Signer + Send + Sync>>,
    failed: Arc<AtomicBool>,
}

impl LazyLedgerSigner {
    pub(crate) fn new(
        account_index: u32,
        source: String,
        source_flag: &'static str,
        failed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            account_index,
            source,
            source_flag,
            inner: tokio::sync::OnceCell::new(),
            failed,
        }
    }

    async fn open_device(&self) -> Result<&(dyn Signer + Send + Sync), WalletError> {
        let signer = self
            .inner
            .get_or_try_init(|| async {
                ledger_signer(self.account_index, &self.source, self.source_flag).await
            })
            .await
            .inspect_err(|_| {
                self.failed.store(true, Ordering::SeqCst);
            })?;
        Ok(signer.as_ref())
    }
}

#[async_trait::async_trait]
impl Signer for LazyLedgerSigner {
    async fn sign_tx_payload(&self, payload: &TxSigningPayload) -> Result<[u8; 64], WalletError> {
        self.open_device().await?.sign_tx_payload(payload).await
    }

    async fn sign_auth_digest(
        &self,
        digest: &SmartAccountAuthDigest,
    ) -> Result<[u8; 64], WalletError> {
        self.open_device().await?.sign_auth_digest(digest).await
    }

    async fn sign_soroban_address_auth_payload(
        &self,
        payload: &SorobanAuthPayload,
    ) -> Result<[u8; 64], WalletError> {
        self.open_device()
            .await?
            .sign_soroban_address_auth_payload(payload)
            .await
    }

    async fn sign_message(&self, payload: &MessagePayload) -> Result<[u8; 64], WalletError> {
        self.open_device().await?.sign_message(payload).await
    }

    async fn sign_webauthn_assertion(
        &self,
        auth_digest: &SmartAccountAuthDigest,
        credential_id: &[u8],
    ) -> Result<WebAuthnAssertion, WalletError> {
        self.open_device()
            .await?
            .sign_webauthn_assertion(auth_digest, credential_id)
            .await
    }

    async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
        self.open_device().await?.public_key().await
    }
}

/// Opens the Ledger at `account_index` and requires its key to be `source`.
async fn ledger_signer(
    account_index: u32,
    source: &str,
    source_flag: &'static str,
) -> Result<Box<dyn Signer + Send + Sync>, WalletError> {
    let device = async {
        let signer = HardwareSigningKey::native()?.with_account_index(account_index);
        let public_key = signer.public_key().await?;
        Ok::<_, WalletError>((
            public_key,
            Box::new(signer) as Box<dyn Signer + Send + Sync>,
        ))
    };
    #[cfg(test)]
    let (public_key, signer) = {
        let factory_result = LEDGER_SIGNER_FACTORY
            .with(|slot| slot.borrow().clone())
            .map(|factory| factory(account_index, source));
        match factory_result {
            Some(result) => result?,
            None => device.await?,
        }
    };
    #[cfg(not(test))]
    let (public_key, signer) = device.await?;
    require_signer_key(public_key, source, source_flag)?;
    Ok(signer)
}

/// The lazy keyring handle of the enrolled agent seed, recording whether a
/// delegated call returned an error.
///
/// The handle loads the seed inside its first signing call, so an error it
/// returns there means the seed was unavailable.
pub(crate) struct KeyringHandleSigner {
    handle: KeyringSignHandle,
    failed: Arc<AtomicBool>,
}

impl KeyringHandleSigner {
    fn observe<T>(&self, result: Result<T, WalletError>) -> Result<T, WalletError> {
        if result.is_err() {
            self.failed.store(true, Ordering::SeqCst);
        }
        result
    }
}

#[async_trait::async_trait]
impl Signer for KeyringHandleSigner {
    async fn sign_tx_payload(&self, payload: &TxSigningPayload) -> Result<[u8; 64], WalletError> {
        self.observe(Signer::sign_tx_payload(&self.handle, payload).await)
    }

    async fn sign_auth_digest(
        &self,
        digest: &SmartAccountAuthDigest,
    ) -> Result<[u8; 64], WalletError> {
        self.observe(Signer::sign_auth_digest(&self.handle, digest).await)
    }

    async fn sign_soroban_address_auth_payload(
        &self,
        payload: &SorobanAuthPayload,
    ) -> Result<[u8; 64], WalletError> {
        self.observe(Signer::sign_soroban_address_auth_payload(&self.handle, payload).await)
    }

    async fn sign_message(&self, payload: &MessagePayload) -> Result<[u8; 64], WalletError> {
        self.observe(Signer::sign_message(&self.handle, payload).await)
    }

    async fn sign_webauthn_assertion(
        &self,
        auth_digest: &SmartAccountAuthDigest,
        credential_id: &[u8],
    ) -> Result<WebAuthnAssertion, WalletError> {
        self.observe(
            Signer::sign_webauthn_assertion(&self.handle, auth_digest, credential_id).await,
        )
    }

    async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
        self.observe(Signer::public_key(&self.handle).await)
    }
}

/// Enrolled-identity fixtures shared by the signing tests of the CLI verbs.
#[cfg(test)]
pub(crate) mod test_fixtures {
    #![allow(
        clippy::expect_used,
        clippy::unwrap_used,
        reason = "test fixture assertions"
    )]

    use stellar_agent_core::error::WalletError;
    use stellar_agent_core::profile::Profile;

    /// The seed every enrolled-identity test signs with.
    const ENROLLED_TEST_SEED: [u8; 32] = [42; 32];

    /// How a mainnet profile's enrolled pin relates to the key the test seed
    /// derives.
    #[derive(Clone, Copy, Debug)]
    pub(crate) enum EnrolledPin {
        /// The pin is the derived key.
        Derived,
        /// The pin is the placeholder.
        Placeholder,
        /// The pin is another valid key.
        Other,
    }

    impl EnrolledPin {
        /// The refusal code a signer derived from the test seed meets, or
        /// `None` when it passes.
        fn expected_refusal(self) -> Option<&'static str> {
            match self {
                Self::Derived => None,
                Self::Placeholder => Some("auth.enrolled_signer_unpinned"),
                Self::Other => Some("auth.enrolled_signer_mismatch"),
            }
        }

        fn account(self) -> String {
            match self {
                Self::Derived => enrolled_test_g(),
                Self::Placeholder => "default".to_owned(),
                Self::Other => stellar_strkey::ed25519::PublicKey([7; 32])
                    .to_string()
                    .to_string(),
            }
        }
    }

    /// The G-strkey the test seed derives.
    pub(crate) fn enrolled_test_g() -> String {
        let verifying_key =
            ed25519_dalek::SigningKey::from_bytes(&ENROLLED_TEST_SEED).verifying_key();
        stellar_strkey::ed25519::PublicKey(verifying_key.to_bytes())
            .to_string()
            .to_string()
    }

    /// The S-strkey of the test seed.
    pub(crate) fn enrolled_test_secret() -> String {
        stellar_strkey::ed25519::PrivateKey(ENROLLED_TEST_SEED)
            .as_unredacted()
            .to_string()
            .to_string()
    }

    /// A Ledger factory returning the public key and software signer of `ENROLLED_TEST_SEED`.
    pub(crate) fn enrolled_test_ledger_factory() -> super::LedgerSignerFactory {
        let public = stellar_strkey::ed25519::PublicKey::from_string(&enrolled_test_g()).unwrap();
        std::rc::Rc::new(move |_, _| {
            Ok((
                public,
                Box::new(stellar_agent_network::SoftwareSigningKey::new_from_bytes(
                    ENROLLED_TEST_SEED,
                )),
            ))
        })
    }

    /// A mainnet profile named `enrolled` whose pin follows `pin`. The
    /// `[wallet]` posture skips mlock so the ceremony runs on any host.
    pub(crate) fn enrolled_mainnet_profile(pin: EnrolledPin) -> Profile {
        let mut profile = Profile::builder_mainnet_named(
            "enrolled",
            "https://rpc.example.invalid",
            "s",
            &pin.account(),
            "n",
            "a",
        )
        .build();
        profile.wallet.mlock_required = stellar_agent_core::wallet::MlockRequired::False;
        stellar_agent_test_support::keyring_mock::install().unwrap();
        persist_enrollment(&profile);
        profile
    }

    /// Persists independently enrolled owner evidence and an actual-chain signed record.
    pub(crate) fn persist_enrollment(profile: &Profile) {
        use stellar_agent_core::profile::{loader, schema, signer_identity::SignerIdentityRecord};
        let directory = schema::default_profile_dir().unwrap();
        loader::save_to_dir("enrolled", profile, &directory).unwrap();
        let owner = ed25519_dalek::SigningKey::from_bytes(&[19; 32]);
        stellar_agent_network::keyring::write_keyring_string(
            &profile.policy_owner_key_id,
            &stellar_agent_core::profile::owner_key::encode_owner_public_key(
                &owner.verifying_key().to_bytes(),
            ),
        )
        .unwrap();
        if let Ok(key) =
            stellar_strkey::ed25519::PublicKey::from_string(&profile.mcp_signer_default.account)
        {
            let record = SignerIdentityRecord::signed_for_test(key.0, "enrolled", profile, &owner);
            stellar_agent_network::keyring::write_keyring_string(
                &schema::signer_identity_entry_ref(&profile.mcp_signer_default),
                &record.render().unwrap(),
            )
            .unwrap();
        }
    }

    /// Traps evidence, seed, and device access at every resolver boundary.
    pub(crate) async fn assert_runtime_preflight(
        resolve: impl for<'a> Fn(
            &'a Profile,
            bool,
            Option<&'a str>,
            &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), WalletError>> + 'a>,
        >,
        ledger: bool,
        source_flag: Option<&'static str>,
        missing_flag: bool,
    ) {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use stellar_agent_core::profile::{
            ProtectionSetting, caip2::Caip2, schema::signer_identity_entry_ref,
            signer_identity::SignerIdentityRecord,
        };
        use stellar_agent_test_support::keyring_mock::{self, ReadHook};
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let source = enrolled_test_g();
        let public = stellar_strkey::ed25519::PublicKey::from_string(&source)
            .unwrap()
            .0;
        let owner = ed25519_dalek::SigningKey::from_bytes(&[19; 32]);
        let device_calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let observed = device_calls.clone();
        let _device = super::set_ledger_signer_factory(std::rc::Rc::new(move |_, _| {
            observed.set(observed.get() + 1);
            Err(stellar_agent_core::error::ValidationError::SecretEnvInvalid.into())
        }));
        for chain in [Caip2::Mainnet, Caip2::Testnet] {
            for case in [
                "placeholder",
                "malformed_pin",
                "missing_owner",
                "malformed_owner",
                "unbound",
                "wrong_owner",
                "disk_disagrees",
                "valid",
            ] {
                let mut profile =
                    Profile::builder_testnet_named("enrolled", "s", &source, "n", "a")
                        .protections(ProtectionSetting::MainnetEquivalent)
                        .build();
                profile.chain_id = chain;
                profile.wallet.mlock_required = stellar_agent_core::wallet::MlockRequired::False;
                let owner_reads = Arc::new(AtomicUsize::new(0));
                let identity_reads = Arc::new(AtomicUsize::new(0));
                let seed_reads = Arc::new(AtomicUsize::new(0));
                let identity = signer_identity_entry_ref(&profile.mcp_signer_default);
                let hooks = [
                    (&profile.policy_owner_key_id, &owner_reads),
                    (&identity, &identity_reads),
                    (&profile.mcp_signer_default, &seed_reads),
                ]
                .into_iter()
                .map(|(entry, count)| {
                    let count = count.clone();
                    ReadHook::new(
                        &entry.service,
                        &entry.account,
                        Arc::new(move || {
                            count.fetch_add(1, Ordering::SeqCst);
                        }),
                    )
                })
                .collect();
                keyring_mock::install_with_read_hooks(hooks).unwrap();
                persist_enrollment(&profile);
                match case {
                    "placeholder" => profile.mcp_signer_default.account = "default".into(),
                    "malformed_pin" => profile.mcp_signer_default.account = "malformed".into(),
                    "missing_owner" => {
                        keyring_core::Entry::new(
                            &profile.policy_owner_key_id.service,
                            &profile.policy_owner_key_id.account,
                        )
                        .unwrap()
                        .delete_credential()
                        .unwrap();
                    }
                    "unbound" => {
                        let record =
                            SignerIdentityRecord::agent(public, "enrolled", profile.chain_id);
                        stellar_agent_network::keyring::write_keyring_string(
                            &identity,
                            &record.render().unwrap(),
                        )
                        .unwrap();
                    }
                    "malformed_owner" => {
                        stellar_agent_network::keyring::write_keyring_string(
                            &profile.policy_owner_key_id,
                            "synthetic unusable owner value",
                        )
                        .unwrap();
                    }
                    "wrong_owner" => {
                        stellar_agent_network::keyring::write_keyring_string(
                            &profile.policy_owner_key_id,
                            &stellar_agent_core::profile::owner_key::encode_owner_public_key(
                                &[20; 32],
                            ),
                        )
                        .unwrap();
                    }
                    "disk_disagrees" => profile.mcp_signer_default.service = "different".into(),
                    _ => {}
                }
                let constructions = Arc::new(AtomicUsize::new(0));
                let _construction_guard = keyring_mock::count_entry_constructions(
                    &profile.mcp_signer_default.service,
                    &profile.mcp_signer_default.account,
                    constructions.clone(),
                );
                for hardware in [false, true]
                    .into_iter()
                    .filter(|hardware| !*hardware || ledger)
                {
                    let before = super::signer_resolutions_on_this_thread();
                    let devices = device_calls.get();
                    owner_reads.store(0, Ordering::SeqCst);
                    identity_reads.store(0, Ordering::SeqCst);
                    let error = resolve(
                        &profile,
                        hardware,
                        Some("__ENROLLMENT_ABSENT_SEED"),
                        &source,
                    )
                    .await
                    .unwrap_err();
                    if !hardware {
                        assert_eq!(
                            error.code(),
                            "validation.mainnet_secret_env_refused",
                            "{chain:?} {case} env-only: {error}"
                        );
                        assert_eq!(
                            error.to_string(),
                            "runtime signing for a profile with mainnet protections does not read a seed from the environment"
                        );
                        assert_eq!(super::signer_resolutions_on_this_thread() - before, 0);
                        assert_eq!(device_calls.get() - devices, 0);
                        assert_eq!(owner_reads.load(Ordering::SeqCst), 0);
                        assert_eq!(identity_reads.load(Ordering::SeqCst), 0);
                        assert_eq!(seed_reads.load(Ordering::SeqCst), 0);
                        assert_eq!(constructions.load(Ordering::SeqCst), 0);
                        continue;
                    }
                    let expected = match case {
                        "placeholder" | "malformed_pin" => "auth.enrolled_signer_unpinned",
                        "malformed_owner" => "wallet_state.keyring_corrupted",
                        "valid" => "validation.secret_env_invalid",
                        _ => "auth.enrolled_identity_unusable",
                    };
                    assert_eq!(
                        error.code(),
                        expected,
                        "{chain:?} {case} ledger={hardware}: {error}"
                    );
                    assert_eq!(super::signer_resolutions_on_this_thread() - before, 0);
                    assert_eq!(device_calls.get() - devices, usize::from(case == "valid"));
                    assert_eq!(
                        owner_reads.load(Ordering::SeqCst),
                        usize::from(!matches!(case, "placeholder" | "malformed_pin"))
                    );
                    assert_eq!(
                        identity_reads.load(Ordering::SeqCst),
                        usize::from(matches!(case, "unbound" | "wrong_owner" | "valid"))
                    );
                    assert_eq!(seed_reads.load(Ordering::SeqCst), 0);
                    assert_eq!(constructions.load(Ordering::SeqCst), 0);
                }
                if missing_flag {
                    let _directory_trap = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
                        "STELLAR_AGENT_HOME",
                        Some(std::ffi::OsStr::new("relative-profile-home")),
                    );
                    assert!(stellar_agent_core::profile::schema::default_profile_dir().is_err());
                    let before = owner_reads.load(Ordering::SeqCst);
                    assert_eq!(
                        resolve(&profile, false, None, &source)
                            .await
                            .unwrap_err()
                            .code(),
                        "validation.signer_source_required"
                    );
                    assert_eq!(owner_reads.load(Ordering::SeqCst), before);
                }
                if case == "valid" {
                    if let Some(flag) = source_flag {
                        let other = stellar_strkey::ed25519::PublicKey([21; 32])
                            .to_string()
                            .to_string();
                        // Env-only refuses before source-address validation or identity reads.
                        let before = super::signer_resolutions_on_this_thread();
                        let metadata = owner_reads.load(Ordering::SeqCst);
                        for candidate in [other.as_str(), "bad"] {
                            let error = resolve(
                                &profile,
                                false,
                                Some("__ENROLLMENT_ABSENT_SEED"),
                                candidate,
                            )
                            .await
                            .unwrap_err();
                            assert_eq!(error.code(), "validation.mainnet_secret_env_refused");
                            assert_eq!(
                                error.to_string(),
                                "runtime signing for a profile with mainnet protections does not read a seed from the environment"
                            );
                        }
                        assert_eq!(super::signer_resolutions_on_this_thread(), before);
                        assert_eq!(owner_reads.load(Ordering::SeqCst), metadata);

                        // Ledger retains identity-before-device source validation and precedence over env.
                        let before = super::signer_resolutions_on_this_thread();
                        let devices = device_calls.get();
                        let error =
                            resolve(&profile, true, Some("__ENROLLMENT_ABSENT_SEED"), &other)
                                .await
                                .unwrap_err();
                        assert!(
                            matches!(error, WalletError::Auth(stellar_agent_core::error::AuthError::EnrolledIdentityUnusable { reason: "public_key_mismatch", source_flag: Some(actual), .. }) if actual == flag)
                        );
                        assert_eq!(super::signer_resolutions_on_this_thread(), before);
                        assert_eq!(device_calls.get(), devices);
                        let metadata = owner_reads.load(Ordering::SeqCst);
                        assert_eq!(
                            resolve(&profile, true, Some("__ENROLLMENT_ABSENT_SEED"), "bad")
                                .await
                                .unwrap_err()
                                .code(),
                            stellar_agent_core::error::ValidationError::address_argument(flag)
                                .code()
                        );
                        assert_eq!(owner_reads.load(Ordering::SeqCst), metadata);
                        assert_eq!(device_calls.get(), devices);
                    }
                    assert_ne!(owner.verifying_key().to_bytes(), public);
                    if ledger {
                        let wrong =
                            crate::test_rpc::EnvSigner::new([43; 32], "__ENROLLMENT_WRONG_SEED");
                        let wrong_public =
                            stellar_strkey::ed25519::PublicKey::from_string(&wrong.g).unwrap();
                        let _wrong_device =
                            super::set_ledger_signer_factory(std::rc::Rc::new(move |_, _| {
                                Ok((
                                    wrong_public,
                                    Box::new(
                                        stellar_agent_network::SoftwareSigningKey::new_from_bytes(
                                            [43; 32],
                                        ),
                                    ),
                                ))
                            }));
                        let error = resolve(&profile, true, Some(wrong.var), &source)
                            .await
                            .unwrap_err();
                        assert_eq!(
                            error.code(),
                            if source_flag.is_some() {
                                "auth.signer_key_mismatch"
                            } else {
                                "auth.enrolled_signer_mismatch"
                            }
                        );
                    }
                }
            }
        }
        let profile = Profile::builder_testnet_named("enrolled", "s", "default", "n", "a").build();
        keyring_mock::install().unwrap();
        assert_eq!(
            resolve(&profile, false, Some("__ENROLLMENT_ABSENT_SEED"), &source)
                .await
                .unwrap_err()
                .code(),
            "validation.secret_env_not_set"
        );
    }

    pub(crate) fn assert_enrolled_outcome<T: std::fmt::Debug>(
        pin: EnrolledPin,
        result: Result<T, WalletError>,
    ) {
        match pin.expected_refusal() {
            None => {
                result.expect("the enrolled signer must pass");
            }
            Some(code) => assert_eq!(
                result
                    .expect_err("a signer that is not enrolled must be refused")
                    .code(),
                code
            ),
        }
    }

    /// Asserts the outcome `pin` predicts for a mainnet signing attempt with a
    /// signer derived from the test seed: the enrolled pin is checked first,
    /// and a signer that passes it meets the signing primitive's mainnet
    /// refusal.
    pub(crate) fn assert_enrolled_mainnet_signing_outcome<T: std::fmt::Debug>(
        pin: EnrolledPin,
        result: Result<T, WalletError>,
    ) {
        let expected = match pin {
            EnrolledPin::Other => "auth.enrolled_identity_unusable",
            _ => pin
                .expected_refusal()
                .unwrap_or("network.mainnet_write_forbidden"),
        };
        assert_eq!(
            result.expect_err("mainnet signing is refused").code(),
            expected
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only assertions"
    )]

    use std::sync::atomic::{AtomicUsize, Ordering};

    use stellar_agent_core::error::AuthError;
    use stellar_agent_network::WebAuthnAssertion;

    use super::*;

    #[test]
    #[serial_test::serial]
    fn protected_directory_failure_precedes_evidence() {
        use stellar_agent_core::profile::{ProtectionSetting, caip2::Caip2};
        use stellar_agent_test_support::keyring_mock::{self, ReadHook};

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let source = test_fixtures::enrolled_test_g();
        let mut profile = Profile::builder_testnet_named("enrolled", "s", &source, "n", "a")
            .protections(ProtectionSetting::MainnetEquivalent)
            .build();
        let standard = Profile::builder_testnet_named("enrolled", "s", "default", "n", "a").build();
        let reads = Arc::new(AtomicUsize::new(0));
        let observed = reads.clone();
        keyring_mock::install_with_read_hooks(vec![ReadHook::new(
            &profile.policy_owner_key_id.service,
            &profile.policy_owner_key_id.account,
            Arc::new(move || {
                observed.fetch_add(1, Ordering::SeqCst);
            }),
        )])
        .unwrap();
        let _directory_trap = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
            "STELLAR_AGENT_HOME",
            Some(std::ffi::OsStr::new("relative-profile-home")),
        );
        for chain in [Caip2::Mainnet, Caip2::Testnet] {
            profile.chain_id = chain;
            for expected in [None, Some((source.as_str(), "--source"))] {
                let error =
                    runtime_signer_preflight("enrolled", &profile, EnrolledRole::Agent, expected)
                        .err()
                        .expect("an invalid directory refuses before evidence");
                assert!(matches!(error, WalletError::Internal(
                    stellar_agent_core::error::InternalError::UnexpectedState { detail }
                ) if detail.starts_with("could not determine profile directory:")));
                assert_eq!(reads.load(Ordering::SeqCst), 0);
            }
        }
        assert!(runtime_signer_preflight("enrolled", &standard, EnrolledRole::Agent, None).is_ok());
        assert_eq!(reads.load(Ordering::SeqCst), 0);
    }

    /// The CLI wrapper preserves the binding when a callback forwards a mainnet payload.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial]
    async fn keyring_handle_signer_refuses_another_mainnet_key() {
        use crate::common::mainnet_write_fixture::{AGENT_SEED, DESTINATION, Spec};
        use clap::Parser;

        struct ForwardingSigner {
            target: KeyringHandleSigner,
        }

        #[async_trait::async_trait]
        impl Signer for ForwardingSigner {
            async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
                SoftwareSigningKey::new_from_bytes(AGENT_SEED)
                    .public_key()
                    .await
            }

            async fn sign_tx_payload(
                &self,
                payload: &TxSigningPayload,
            ) -> Result<[u8; 64], WalletError> {
                let error = self.target.sign_tx_payload(payload).await.unwrap_err();
                assert_eq!(error.code(), "network.mainnet_authorization_refused");
                Err(error)
            }

            async fn sign_auth_digest(
                &self,
                _: &SmartAccountAuthDigest,
            ) -> Result<[u8; 64], WalletError> {
                panic!("unexpected smart-account signing")
            }

            async fn sign_soroban_address_auth_payload(
                &self,
                _: &SorobanAuthPayload,
            ) -> Result<[u8; 64], WalletError> {
                panic!("unexpected Soroban signing")
            }

            async fn sign_message(&self, _: &MessagePayload) -> Result<[u8; 64], WalletError> {
                panic!("unexpected message signing")
            }

            async fn sign_webauthn_assertion(
                &self,
                _: &SmartAccountAuthDigest,
                _: &[u8],
            ) -> Result<WebAuthnAssertion, WalletError> {
                panic!("unexpected WebAuthn signing")
            }
        }

        #[derive(Parser)]
        struct PayCommand {
            #[command(flatten)]
            args: crate::commands::pay::PayArgs,
        }

        let fixture = Spec::new("keyring-payload-binding").build().await;
        let seed = [0x3b; 32];
        let public = SoftwareSigningKey::new_from_bytes(seed)
            .public_key()
            .await
            .unwrap();
        let entry = stellar_agent_core::profile::schema::KeyringEntryRef::new(
            "stellar-agent-cli-payload-binding",
            "default",
        );
        keyring_core::Entry::new(&entry.service, &entry.account)
            .unwrap()
            .set_password(
                &stellar_strkey::ed25519::PrivateKey(seed)
                    .as_unredacted()
                    .to_string(),
            )
            .unwrap();
        let failed = Arc::new(AtomicBool::new(false));
        let target = KeyringHandleSigner {
            handle: lazy_signer_from_keyring(&entry, &public.to_string()).unwrap(),
            failed: Arc::clone(&failed),
        };
        assert!(target.sign_tx_payload(&tx_payload(7)).await.is_ok());
        assert!(!failed.load(Ordering::SeqCst));
        let record = Arc::clone(&failed);
        let agent_public = SoftwareSigningKey::new_from_bytes(AGENT_SEED)
            .public_key()
            .await
            .unwrap();
        let _factory = set_ledger_signer_factory(std::rc::Rc::new(move |_, _| {
            Ok((
                agent_public,
                Box::new(ForwardingSigner {
                    target: KeyringHandleSigner {
                        handle: lazy_signer_from_keyring(&entry, &public.to_string())?,
                        failed: Arc::clone(&record),
                    },
                }),
            ))
        }));
        let business_id = crate::common::business_entry::fresh_business_id();
        let command = PayCommand::parse_from([
            "pay",
            DESTINATION,
            "1 XLM",
            "--profile",
            fixture.name,
            "--source",
            &fixture.agent.g,
            "--sign-with-ledger",
            "--business-id",
            &business_id,
        ]);
        assert_eq!(crate::commands::pay::run(&command.args).await, 1);
        assert!(
            failed.load(Ordering::SeqCst),
            "the wrapper refuses the bound payload"
        );
        assert!(fixture.sent_envelopes().await.is_empty());
    }

    fn test_profile() -> Profile {
        let mut profile = Profile::builder_testnet_named("ceremony", "s", "a", "n", "a").build();
        profile.wallet.mlock_required = MlockRequired::Warn;
        profile
    }

    fn unique_var(tag: &str) -> String {
        format!("SIGNER_CEREMONY_TEST_{tag}_{}", std::process::id())
    }

    /// The SEP-23 payload of an empty testnet transaction at `sequence`.
    #[cfg(feature = "mainnet-write")]
    fn tx_payload(sequence: i64) -> TxSigningPayload {
        use stellar_xdr::{
            Memo, MuxedAccount, Preconditions, SequenceNumber, Transaction, TransactionEnvelope,
            TransactionExt, TransactionV1Envelope, Uint256, VecM,
        };
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: Transaction {
                source_account: MuxedAccount::Ed25519(Uint256([0x11; 32])),
                fee: 100,
                seq_num: SequenceNumber(sequence),
                cond: Preconditions::None,
                memo: Memo::None,
                operations: VecM::default(),
                ext: TransactionExt::V0,
            },
            signatures: VecM::default(),
        });
        TxSigningPayload::for_envelope(
            &envelope,
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
        )
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    #[serial_test::serial]
    #[allow(
        unsafe_code,
        reason = "test-only process environment mutation; the variable name is unique to this test"
    )]
    async fn derives_the_expected_public_key_with_testnet_profile() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let seed = [0x11u8; 32];
        let s_strkey = stellar_strkey::ed25519::PrivateKey(seed)
            .as_unredacted()
            .to_string()
            .to_string();
        let expected_g = {
            let vk = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
            stellar_strkey::ed25519::PublicKey(vk.to_bytes())
                .to_string()
                .to_string()
        };
        let var = unique_var("NO_PROFILE");
        unsafe {
            std::env::set_var(&var, &s_strkey);
        }
        let outcome = resolve_software_signer_from_env(&var, "unit-test", &test_profile())
            .await
            .expect("resolve must succeed");
        assert!(
            outcome.mlock_degradation.is_none(),
            "a real mlock success/opt-out must not report degradation"
        );
        let derived = outcome
            .signer
            .public_key()
            .await
            .expect("public key must derive");
        assert_eq!(derived.to_string().to_string(), expected_g);
        unsafe {
            std::env::remove_var(&var);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[serial_test::serial]
    async fn unset_env_var_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let var = unique_var("UNSET_CREDMARKER7");
        let err = match resolve_software_signer_from_env(&var, "unit-test", &test_profile()).await {
            Ok(_) => panic!("unset env var must refuse"),
            Err(e) => e,
        };
        assert_eq!(err.code(), "validation.secret_env_not_set");
        assert_eq!(
            err.message(),
            "the secret environment variable named by the argument is not set"
        );
        stellar_agent_test_support::rejected_value::assert_no_marker(&err, "CREDMARKER7");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[serial_test::serial]
    #[allow(unsafe_code, reason = "test-only process environment mutation")]
    async fn invalid_s_strkey_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let var = unique_var("INVALID_CREDMARKER7");
        unsafe {
            std::env::set_var(&var, "invalid-CREDMARKER7");
        }
        let err = match resolve_software_signer_from_env(&var, "unit-test", &test_profile()).await {
            Ok(_) => panic!("invalid S-strkey must refuse"),
            Err(e) => e,
        };
        assert_eq!(err.code(), "validation.secret_env_invalid");
        assert_eq!(
            err.message(),
            "the secret environment variable named by the argument must contain a valid S-strkey"
        );
        stellar_agent_test_support::rejected_value::assert_no_marker(&err, "CREDMARKER7");
        unsafe {
            std::env::remove_var(&var);
        }
    }

    /// An out-of-range profile `unlock_ttl_seconds` is refused by
    /// `Wallet::unlock` inside the ceremony and surfaces as
    /// `wallet_state.unlock_failed`, not a keyring error. Profile load does
    /// not range-check the TTL (enforcement lives in `Wallet::unlock`), so the
    /// ceremony is the boundary that refuses it.
    #[tokio::test(flavor = "multi_thread")]
    #[serial_test::serial]
    #[allow(
        unsafe_code,
        reason = "test-only process environment mutation; the S-strkey variable name is unique to this test"
    )]
    async fn over_max_ttl_profile_surfaces_unlock_failed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::wallet::MAX_TTL_SECONDS;

        let mut profile = test_profile();
        // Above the permitted (0, MAX_TTL_SECONDS] range; refused at unlock, not
        // clamped, and not range-checked at profile load.
        profile.wallet.unlock_ttl_seconds = MAX_TTL_SECONDS + 1;

        let seed = [0x55u8; 32];
        let s_strkey = stellar_strkey::ed25519::PrivateKey(seed)
            .as_unredacted()
            .to_string()
            .to_string();
        let var = unique_var("OVER_MAX_TTL");
        unsafe {
            std::env::set_var(&var, &s_strkey);
        }

        let err = match resolve_software_signer_from_env(&var, "unit-test", &profile).await {
            Ok(_) => panic!("an over-maximum TTL must be refused at unlock"),
            Err(e) => e,
        };
        assert_eq!(err.code(), "wallet_state.unlock_failed");

        unsafe {
            std::env::remove_var(&var);
        }
    }

    /// A persisted profile with `mlock_required = false` and a non-default
    /// TTL loads with those `[wallet]` values, and the ceremony derives the
    /// expected key under them through [`resolve_software_signer_from_env`].
    #[tokio::test(flavor = "multi_thread")]
    #[serial_test::serial]
    #[allow(
        unsafe_code,
        reason = "test-only process environment mutation; the variable name is unique to this test"
    )]
    async fn wires_mlock_false_and_custom_ttl_from_a_persisted_profile() {
        use stellar_agent_core::profile::schema::Profile;

        let dir = tempfile::tempdir().expect("tempdir");
        let profile_name = "signer-ceremony-test-mlock-false";
        let mut profile = Profile::builder_testnet(
            "signer-ceremony-svc",
            "signer-ceremony-acct",
            "signer-ceremony-nonce-svc",
            "signer-ceremony-nonce-acct",
        )
        .audit_log_path(dir.path().join("audit.log"))
        .build();
        profile.wallet.mlock_required = MlockRequired::False;
        profile.wallet.unlock_ttl_seconds = 45;
        let toml_bytes = toml::to_string_pretty(&profile).expect("serialize profile");
        std::fs::write(dir.path().join(format!("{profile_name}.toml")), toml_bytes)
            .expect("write profile");

        let loaded =
            stellar_agent_core::profile::loader::load_from_dir(profile_name, dir.path(), None)
                .expect("profile must load");
        assert_eq!(loaded.wallet.mlock_required, MlockRequired::False);
        assert_eq!(loaded.wallet.unlock_ttl_seconds, 45);

        let seed = [0x22u8; 32];
        let s_strkey = stellar_strkey::ed25519::PrivateKey(seed)
            .as_unredacted()
            .to_string()
            .to_string();
        let expected_g = {
            let vk = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
            stellar_strkey::ed25519::PublicKey(vk.to_bytes())
                .to_string()
                .to_string()
        };
        let var = unique_var("MLOCK_FALSE_PROFILE");
        unsafe {
            std::env::set_var(&var, &s_strkey);
        }

        let outcome = resolve_software_signer_from_env(&var, "unit-test-mlock-false", &loaded)
            .await
            .expect("ceremony");
        let signer = outcome.signer;
        let derived = signer.public_key().await.expect("public key must derive");
        assert_eq!(derived.to_string().to_string(), expected_g);
        unsafe {
            std::env::remove_var(&var);
        }
    }

    /// An out-of-range TTL — as a profile's `unlock_ttl_seconds` could carry
    /// if misconfigured — is refused by `Wallet::unlock` rather than
    /// silently clamped.
    #[tokio::test(flavor = "multi_thread")]
    async fn out_of_range_ttl_is_refused_not_clamped() {
        let seed = [0x33u8; 32];
        let over_max = stellar_agent_core::wallet::MAX_TTL_SECONDS + 1;
        let seed_bytes = Zeroizing::new(seed);
        let result = Wallet::unlock(
            "unit-test".to_owned(),
            &seed_bytes,
            over_max,
            MlockRequired::Warn,
        );
        assert!(result.is_err(), "TTL above MAX_TTL_SECONDS must be refused");
    }

    // ── MainnetSignerChoice::from_flags ─────────────────────────────────────

    /// `--secret-env` alone is refused without reading the variable, no
    /// signer flag selects the enrolled keyring seed, and `--sign-with-ledger`
    /// selects the Ledger even beside `--secret-env`.
    #[test]
    fn mainnet_choice_maps_the_three_flag_cases() {
        let refused = MainnetSignerChoice::from_flags(false, 0, Some("PROBE_SEED_VAR"))
            .expect_err("an environment seed is refused on mainnet");
        assert_eq!(refused.code(), "validation.mainnet_secret_env_refused");
        assert!(
            !refused.message().contains("PROBE_SEED_VAR"),
            "the refusal names no variable: {refused}"
        );
        assert_eq!(
            MainnetSignerChoice::from_flags(false, 0, None).expect("no flag is the keyring"),
            MainnetSignerChoice::Keyring
        );
        assert_eq!(
            MainnetSignerChoice::from_flags(true, 3, Some("X")).expect("the Ledger is chosen"),
            MainnetSignerChoice::Ledger { account_index: 3 }
        );
    }

    // ── mlock-degradation detection ─────────────────────────────────────────
    //
    // There is no test-only hook to force `region::lock` to fail
    // deterministically (mlock.rs's own tests probe real mlock behaviour and
    // accept either outcome, e.g. `warn_mode_succeeds_or_falls_back`).
    // These tests instead pin the detection accessor's behaviour on the
    // paths that ARE deterministic (opt-out via `MlockRequired::False`), and
    // exercise `record_mlock_degradation` directly against a constructed
    // `MlockDegradation` value for the recording half.

    /// `Wallet::mlock_degradation` returns `None` under `MlockRequired::False`
    /// (locking never attempted, not a degradation).
    #[tokio::test(flavor = "multi_thread")]
    async fn mlock_degradation_is_none_when_locking_is_opted_out() {
        let seed_bytes = Zeroizing::new([0x44u8; 32]);
        let mut wallet = Wallet::unlock(
            "unit-test-mlock-false".to_owned(),
            &seed_bytes,
            DEFAULT_TTL_SECONDS,
            MlockRequired::False,
        )
        .expect("unlock under MlockRequired::False must always succeed");
        assert!(
            wallet.mlock_degradation().is_none(),
            "MlockRequired::False must never report degradation"
        );
        wallet.dispose();
        // The accessor is a snapshot taken at construction time: it remains
        // queryable (and still None) after dispose.
        assert!(wallet.mlock_degradation().is_none());
    }

    /// `record_mlock_degradation` writes a `WalletMlockFailed` audit-log
    /// entry carrying the supplied reason and errno when `degradation` is
    /// `Some`.
    #[test]
    fn record_mlock_degradation_writes_the_expected_row() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit").join("test.jsonl");
        let writer = AuditWriter::open(path.clone(), None).expect("open audit writer");
        let audit_writer = Arc::new(Mutex::new(writer));

        let degradation = MlockDegradation {
            reason: "ENOMEM".to_owned(),
            errno: Some(12),
        };
        record_mlock_degradation(
            &audit_writer,
            Some(&degradation),
            "test-profile",
            "req-mlock-degraded",
        );

        let contents = std::fs::read_to_string(&path).expect("read audit log");
        assert_eq!(
            contents.lines().count(),
            1,
            "exactly one audit row must be written; got: {contents}"
        );
        assert!(
            contents.contains("\"wallet_mlock_failed\""),
            "row must carry the WalletMlockFailed event-kind tag; got: {contents}"
        );
        assert!(
            contents.contains("ENOMEM") && contents.contains("test-profile"),
            "row must carry the reason and profile fields; got: {contents}"
        );
        assert!(
            contents.contains("req-mlock-degraded"),
            "row must carry the request_id; got: {contents}"
        );
    }

    /// `record_mlock_degradation` is a no-op when `degradation` is `None` —
    /// the common case (no mlock failure to report).
    #[test]
    fn record_mlock_degradation_is_a_noop_when_not_degraded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit").join("test.jsonl");
        let writer = AuditWriter::open(path.clone(), None).expect("open audit writer");
        let audit_writer = Arc::new(Mutex::new(writer));

        record_mlock_degradation(&audit_writer, None, "test-profile", "req-not-degraded");

        let contents = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            contents.is_empty(),
            "no row must be written when degradation is None; got: {contents}"
        );
    }

    // ── resolve_deployer_keypair ────────────────────────────────────────────

    /// With neither `--deployer-secret-env` nor `--sign-with-ledger`, the
    /// resolver refuses with `validation.signer_source_required` before any
    /// key access.
    #[tokio::test]
    #[serial_test::serial]
    async fn resolve_deployer_keypair_without_a_source_flag_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let error = match resolve_deployer_keypair(
            None,
            false,
            0,
            "unit-test",
            &test_profile(),
            "ceremony",
        )
        .await
        {
            Ok(_) => panic!("a missing signer-source flag must be refused"),
            Err(error) => error,
        };
        assert_eq!(error.code(), "validation.signer_source_required");
    }

    // ── require_enrolled_signer ─────────────────────────────────────────────

    /// A signer whose key fetch counts its calls and fails, standing in for a
    /// Ledger device whose key fetch is a round trip.
    #[derive(Default)]
    struct CountingKeyFetchSigner {
        key_fetches: AtomicUsize,
    }

    fn counting_signer_error() -> WalletError {
        WalletError::Auth(AuthError::KeyringNotFound {
            cause: stellar_agent_core::error::KeyringMissingCause::InvalidSecret,
        })
    }

    #[async_trait::async_trait]
    impl Signer for CountingKeyFetchSigner {
        async fn sign_tx_payload(
            &self,
            _payload: &TxSigningPayload,
        ) -> Result<[u8; 64], WalletError> {
            Err(counting_signer_error())
        }

        async fn sign_auth_digest(
            &self,
            _digest: &SmartAccountAuthDigest,
        ) -> Result<[u8; 64], WalletError> {
            Err(counting_signer_error())
        }

        async fn sign_soroban_address_auth_payload(
            &self,
            _payload: &SorobanAuthPayload,
        ) -> Result<[u8; 64], WalletError> {
            Err(counting_signer_error())
        }

        async fn sign_message(&self, _payload: &MessagePayload) -> Result<[u8; 64], WalletError> {
            Err(counting_signer_error())
        }

        async fn sign_webauthn_assertion(
            &self,
            _auth_digest: &SmartAccountAuthDigest,
            _credential_id: &[u8],
        ) -> Result<WebAuthnAssertion, WalletError> {
            Err(counting_signer_error())
        }

        async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
            self.key_fetches.fetch_add(1, Ordering::SeqCst);
            Err(counting_signer_error())
        }
    }

    /// A pinned mainnet profile: the enrolled account is a valid G-strkey.
    fn pinned_mainnet_profile() -> Profile {
        let pin = stellar_strkey::ed25519::PublicKey([0x66u8; 32])
            .to_string()
            .to_string();
        Profile::builder_mainnet_named(
            "enrolled",
            "https://rpc.example.invalid",
            "s",
            &pin,
            "n",
            "a",
        )
        .build()
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_pin_refuses_before_signer_public_key() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        for chain in [
            stellar_agent_core::profile::caip2::Caip2::Mainnet,
            stellar_agent_core::profile::caip2::Caip2::Testnet,
        ] {
            for (pin, reason) in [("default", "placeholder"), ("bad", "malformed")] {
                let mut profile = Profile::builder_testnet_named("enrolled", "s", pin, "n", "a")
                    .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
                    .build();
                profile.chain_id = chain;
                profile.mcp_signer_default.account = pin.into();
                let signer = CountingKeyFetchSigner::default();
                let error = require_enrolled_signer("enrolled", &profile, &signer)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(error, WalletError::Auth(AuthError::EnrolledSignerUnpinned { reason: actual, .. }) if actual == reason)
                );
                assert_eq!(signer.key_fetches.load(Ordering::SeqCst), 0);
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_resolvers_preflight_before_env_or_device() {
        test_fixtures::assert_runtime_preflight(
            |profile, hardware, variable, _| {
                Box::pin(async move {
                    resolve_deployer_keypair(variable, hardware, 0, "boundary", profile, "enrolled")
                        .await
                        .map(|_| ())
                })
            },
            true,
            None,
            true,
        )
        .await;
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn enrolled_source_mismatch_precedes_signer_factory() {
        use super::test_fixtures::{EnrolledPin, enrolled_mainnet_profile};
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let profile = enrolled_mainnet_profile(EnrolledPin::Derived);
        let key =
            stellar_strkey::ed25519::PublicKey::from_string(&profile.mcp_signer_default.account)
                .unwrap();
        let owner = ed25519_dalek::SigningKey::from_bytes(&[19; 32])
            .verifying_key()
            .to_bytes();
        let directory = stellar_agent_core::profile::schema::default_profile_dir().unwrap();
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let observed = calls.clone();
        let _device = set_ledger_signer_factory(std::rc::Rc::new(move |_, _| {
            observed.set(observed.get() + 1);
            Ok((key, Box::new(SoftwareSigningKey::new_from_bytes([42; 32]))))
        }));
        let mut expected_opens = 0;
        for role in [EnrolledRole::Agent, EnrolledRole::FeePayer] {
            let proof = stellar_agent_network::keyring::enrolled_signer(
                "enrolled", &directory, &profile, role, &key.0, &owner,
            )
            .unwrap();
            for choice in [
                MainnetSignerChoice::Keyring,
                MainnetSignerChoice::Ledger { account_index: 0 },
            ] {
                for source in [
                    stellar_strkey::ed25519::PublicKey([21; 32])
                        .to_string()
                        .to_string(),
                    "malformed".into(),
                ] {
                    let before = signer_resolutions_on_this_thread();
                    let factories = calls.get();
                    let error = mainnet_signer("enrolled", &choice, &proof, &source, "--source")
                        .await
                        .err()
                        .unwrap();
                    if source == "malformed" {
                        assert!(error.to_string().contains("--source"));
                        assert_eq!(
                            error.code(),
                            ValidationError::address_argument("--source").code()
                        );
                    } else {
                        let WalletError::Auth(AuthError::EnrolledIdentityUnusable {
                            profile: name,
                            reason,
                            enrolled,
                            source_flag,
                        }) = error
                        else {
                            panic!("identity refusal");
                        };
                        assert_eq!(name, "enrolled");
                        assert_eq!(
                            reason,
                            if role == EnrolledRole::Agent {
                                "public_key_mismatch"
                            } else {
                                "fee_source_mismatch"
                            }
                        );
                        assert_eq!(
                            enrolled.as_deref(),
                            Some(profile.mcp_signer_default.account.as_str())
                        );
                        assert_eq!(source_flag, Some("--source"));
                    }
                    assert_eq!(calls.get(), factories);
                    assert_eq!(signer_resolutions_on_this_thread(), before);
                }
                let signer = mainnet_signer(
                    "enrolled",
                    &choice,
                    &proof,
                    &profile.mcp_signer_default.account,
                    "--source",
                )
                .await
                .unwrap();
                assert_eq!(
                    calls.get(),
                    expected_opens,
                    "mainnet_signer must not open the Ledger before first use"
                );
                if matches!(choice, MainnetSignerChoice::Ledger { .. }) {
                    assert_eq!(signer.signer().public_key().await.unwrap(), key);
                    expected_opens += 1;
                    assert_eq!(calls.get(), expected_opens);
                    assert_eq!(signer.signer().public_key().await.unwrap(), key);
                    assert_eq!(
                        calls.get(),
                        expected_opens,
                        "second call must reuse the cached Ledger signer"
                    );
                }
            }
        }
        assert_eq!(calls.get(), 2);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn require_enrolled_signer_leaves_the_signer_untouched_on_testnet() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let signer = CountingKeyFetchSigner::default();
        let result = require_enrolled_signer("ceremony", &test_profile(), &signer).await;
        assert_eq!(
            signer.key_fetches.load(Ordering::SeqCst),
            0,
            "a testnet profile must not fetch the signer's key"
        );
        result.expect("a testnet profile admits any signer");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn require_enrolled_signer_fetches_the_key_once_on_mainnet() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let signer = CountingKeyFetchSigner::default();
        let error = require_enrolled_signer("enrolled", &pinned_mainnet_profile(), &signer)
            .await
            .expect_err("the failing key fetch must surface on mainnet");
        assert_eq!(error.code(), counting_signer_error().code());
        assert_eq!(
            error.message(),
            counting_signer_error().message(),
            "the signer's own error must surface: {error}"
        );
        assert_eq!(signer_key_fetches_count(&signer), 1);
    }

    fn signer_key_fetches_count(signer: &CountingKeyFetchSigner) -> usize {
        signer.key_fetches.load(Ordering::SeqCst)
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_runtime_source_refuses_before_preflight() {
        use stellar_agent_core::profile::{
            ProtectionSetting, caip2::Caip2, schema::signer_identity_entry_ref,
        };
        use stellar_agent_test_support::keyring_mock::{self, ReadHook};

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let source = test_fixtures::enrolled_test_g();
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            let mut profile = Profile::builder_testnet_named("enrolled", "s", &source, "n", "a")
                .rpc_url("https://rpc.example.invalid")
                .protections(ProtectionSetting::MainnetEquivalent)
                .build();
            profile.chain_id = chain;
            let owner_reads = Arc::new(AtomicUsize::new(0));
            let identity_reads = Arc::new(AtomicUsize::new(0));
            let seed_reads = Arc::new(AtomicUsize::new(0));
            let identity = signer_identity_entry_ref(&profile.mcp_signer_default);
            let hooks = [
                (&profile.policy_owner_key_id, &owner_reads),
                (&identity, &identity_reads),
                (&profile.mcp_signer_default, &seed_reads),
            ]
            .into_iter()
            .map(|(entry, count)| {
                let count = count.clone();
                ReadHook::new(
                    &entry.service,
                    &entry.account,
                    Arc::new(move || {
                        count.fetch_add(1, Ordering::SeqCst);
                    }),
                )
            })
            .collect();
            keyring_mock::install_with_read_hooks(hooks).unwrap();
            test_fixtures::persist_enrollment(&profile);
            owner_reads.store(0, Ordering::SeqCst);
            identity_reads.store(0, Ordering::SeqCst);
            seed_reads.store(0, Ordering::SeqCst);
            let before = signer_resolutions_on_this_thread();
            let err = match resolve_deployer_keypair(
                Some("__PROTECTED_SOURCE_ENV_NEVER_READ"),
                false,
                0,
                "source-policy-test",
                &profile,
                "enrolled",
            )
            .await
            {
                Ok(_) => panic!("protected env-only must refuse"),
                Err(err) => err,
            };
            assert_eq!(err.code(), "validation.mainnet_secret_env_refused");
            assert_eq!(
                err.to_string(),
                "runtime signing for a profile with mainnet protections does not read a seed from the environment"
            );
            assert_eq!(owner_reads.load(Ordering::SeqCst), 0);
            assert_eq!(identity_reads.load(Ordering::SeqCst), 0);
            assert_eq!(seed_reads.load(Ordering::SeqCst), 0);
            assert_eq!(signer_resolutions_on_this_thread(), before);
        }
    }

    #[test]
    fn protected_choice_preserves_ledger_and_keyring_defaults() {
        use stellar_agent_core::profile::ProtectionSetting;

        let expected_msg = "runtime signing for a profile with mainnet protections does not read a seed from the environment";
        // Mainnet wrapper delegates to requirements-aware source policy.
        let refused = MainnetSignerChoice::from_flags(false, 0, Some("PROBE_SECRET_VAR"))
            .expect_err("mainnet env-only must refuse");
        assert_eq!(refused.code(), "validation.mainnet_secret_env_refused");
        assert_eq!(refused.to_string(), expected_msg);
        assert!(!refused.to_string().contains("PROBE_SECRET_VAR"));
        assert_eq!(
            MainnetSignerChoice::from_flags(false, 0, None).unwrap(),
            MainnetSignerChoice::Keyring
        );
        assert_eq!(
            MainnetSignerChoice::from_flags(true, 4, Some("PROBE_SECRET_VAR")).unwrap(),
            MainnetSignerChoice::Ledger { account_index: 4 }
        );

        // Requirements-aware helper enforces identical policy for protected testnet and mainnet.
        for requirements in [
            ProtectionRequirements::derive(Caip2::Mainnet, None).unwrap(),
            ProtectionRequirements::derive(
                Caip2::Testnet,
                Some(ProtectionSetting::MainnetEquivalent),
            )
            .unwrap(),
        ] {
            let err =
                MainnetSignerChoice::from_flags_for(requirements, false, 0, Some("NEVER_READ"))
                    .unwrap_err();
            assert_eq!(err.code(), "validation.mainnet_secret_env_refused");
            assert_eq!(err.to_string(), expected_msg);
            assert_eq!(
                MainnetSignerChoice::from_flags_for(requirements, true, 2, Some("NEVER_READ"))
                    .unwrap(),
                MainnetSignerChoice::Ledger { account_index: 2 }
            );
            assert_eq!(
                MainnetSignerChoice::from_flags_for(requirements, false, 0, None).unwrap(),
                MainnetSignerChoice::Keyring
            );
        }

        // Standard testnet admits environment signing under the same policy helper.
        let standard = ProtectionRequirements::derive(Caip2::Testnet, None).unwrap();
        assert!(check_runtime_signer_source(standard, false, Some("ALLOWED")).is_ok());
    }

    /// Runtime Ledger acquisition through `mainnet_signer` and
    /// `LazyLedgerSigner` defers opening the device until the first `Signer`
    /// call, caches the opened handle across calls, classifies open/key/mismatch
    /// errors as `handle_failed == true` (`SignerUnavailable`), and leaves
    /// post-open signing refusals as `handle_failed == false` (`SignRefused`).
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn runtime_ledger_acquisition_is_lazy() {
        use std::sync::atomic::AtomicUsize;

        use super::test_fixtures::{EnrolledPin, enrolled_mainnet_profile};
        use ed25519_dalek::{Signature as DalekSignature, Verifier as _, VerifyingKey};
        use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;
        use stellar_xdr::{Limits, ReadXdr as _, TransactionEnvelope};

        struct RefusingDevice {
            key: stellar_strkey::ed25519::PublicKey,
            sign_calls: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl Signer for RefusingDevice {
            async fn sign_tx_payload(
                &self,
                _payload: &TxSigningPayload,
            ) -> Result<[u8; 64], WalletError> {
                self.sign_calls.fetch_add(1, Ordering::SeqCst);
                Err(WalletError::Auth(AuthError::HardwareUserRefused))
            }

            async fn sign_auth_digest(
                &self,
                _digest: &SmartAccountAuthDigest,
            ) -> Result<[u8; 64], WalletError> {
                Err(WalletError::Auth(AuthError::HardwareUserRefused))
            }

            async fn sign_soroban_address_auth_payload(
                &self,
                _payload: &SorobanAuthPayload,
            ) -> Result<[u8; 64], WalletError> {
                Err(WalletError::Auth(AuthError::HardwareUserRefused))
            }

            async fn sign_message(
                &self,
                _payload: &MessagePayload,
            ) -> Result<[u8; 64], WalletError> {
                Err(WalletError::Auth(AuthError::HardwareUserRefused))
            }

            async fn sign_webauthn_assertion(
                &self,
                _auth_digest: &SmartAccountAuthDigest,
                _credential_id: &[u8],
            ) -> Result<WebAuthnAssertion, WalletError> {
                Err(WalletError::Auth(AuthError::SignerKindMismatch {
                    signer_kind: "hardware",
                    requested_primitive: "sign_webauthn_assertion",
                }))
            }

            async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
                Ok(self.key)
            }
        }

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let profile = enrolled_mainnet_profile(EnrolledPin::Derived);
        let source = profile.mcp_signer_default.account.clone();
        let key = stellar_strkey::ed25519::PublicKey::from_string(&source).unwrap();
        let owner = ed25519_dalek::SigningKey::from_bytes(&[19; 32])
            .verifying_key()
            .to_bytes();
        let directory = stellar_agent_core::profile::schema::default_profile_dir().unwrap();
        let enrolled = stellar_agent_network::keyring::enrolled_signer(
            "enrolled",
            &directory,
            &profile,
            EnrolledRole::Agent,
            &key.0,
            &owner,
        )
        .unwrap();

        let unsigned = SignedTestEnvelope::builder([42; 32])
            .network_passphrase("Test SDF Network ; September 2015")
            .unsigned()
            .build();
        let envelope =
            TransactionEnvelope::from_xdr_base64(unsigned.envelope_xdr(), Limits::none()).unwrap();
        let tx_payload =
            TxSigningPayload::for_envelope(&envelope, "Test SDF Network ; September 2015").unwrap();

        // 1. Lazy open + single-open cache for pay/claim (`--source`) and create (`--sponsor`).
        for source_flag in ["--source", "--sponsor"] {
            let opens = Arc::new(AtomicUsize::new(0));
            let seen_index = Arc::new(Mutex::new(Vec::new()));
            let opens_cb = Arc::clone(&opens);
            let idx_cb = Arc::clone(&seen_index);
            let _factory = set_ledger_signer_factory(std::rc::Rc::new(move |idx, _| {
                opens_cb.fetch_add(1, Ordering::SeqCst);
                idx_cb.lock().unwrap().push(idx);
                Ok((key, Box::new(SoftwareSigningKey::new_from_bytes([42; 32]))))
            }));
            let choice = MainnetSignerChoice::Ledger { account_index: 2 };
            let signer = mainnet_signer("enrolled", &choice, &enrolled, &source, source_flag)
                .await
                .unwrap();
            assert_eq!(opens.load(Ordering::SeqCst), 0, "{source_flag}");
            assert!(!signer.handle_failed(), "{source_flag}");

            let sig = signer.signer().sign_tx_payload(&tx_payload).await.unwrap();
            assert_eq!(opens.load(Ordering::SeqCst), 1, "{source_flag}");
            assert_eq!(*seen_index.lock().unwrap(), [2]);
            assert!(!signer.handle_failed(), "{source_flag}");
            VerifyingKey::from_bytes(&key.0)
                .unwrap()
                .verify(tx_payload.as_bytes(), &DalekSignature::from_bytes(&sig))
                .unwrap();

            // Subsequent calls reuse the cached device across every Signer trait method.
            assert_eq!(signer.signer().public_key().await.unwrap(), key);
            let _ = signer
                .signer()
                .sign_message(&MessagePayload::sep53(b"cached"))
                .await
                .unwrap();
            let _ = signer.signer().sign_tx_payload(&tx_payload).await.unwrap();
            let preimage = stellar_xdr::HashIdPreimage::SorobanAuthorization(
                stellar_xdr::HashIdPreimageSorobanAuthorization {
                    network_id: stellar_xdr::Hash({
                        use sha2::{Digest as _, Sha256};
                        Sha256::digest(b"Test SDF Network ; September 2015").into()
                    }),
                    nonce: 1,
                    signature_expiration_ledger: 100,
                    invocation: stellar_xdr::SorobanAuthorizedInvocation {
                        function: stellar_xdr::SorobanAuthorizedFunction::ContractFn(
                            stellar_xdr::InvokeContractArgs {
                                contract_address: stellar_xdr::ScAddress::Contract(
                                    stellar_xdr::ContractId(stellar_xdr::Hash([1; 32])),
                                ),
                                function_name: stellar_xdr::ScSymbol(
                                    "transfer".try_into().unwrap(),
                                ),
                                args: stellar_xdr::VecM::default(),
                            },
                        ),
                        sub_invocations: stellar_xdr::VecM::default(),
                    },
                },
            );
            let soroban_payload = SorobanAuthPayload::from_preimage(&preimage).unwrap();
            let soroban_sig = signer
                .signer()
                .sign_soroban_address_auth_payload(&soroban_payload)
                .await
                .unwrap();
            VerifyingKey::from_bytes(&key.0)
                .unwrap()
                .verify(
                    soroban_payload.as_bytes(),
                    &DalekSignature::from_bytes(&soroban_sig),
                )
                .unwrap();
            let auth_digest = SmartAccountAuthDigest::new(&preimage, &[1, 2, 3, 4]).unwrap();
            let digest_sig = signer
                .signer()
                .sign_auth_digest(&auth_digest)
                .await
                .unwrap();
            VerifyingKey::from_bytes(&key.0)
                .unwrap()
                .verify(
                    auth_digest.as_bytes(),
                    &DalekSignature::from_bytes(&digest_sig),
                )
                .unwrap();
            let webauthn_err = signer
                .signer()
                .sign_webauthn_assertion(&auth_digest, b"cred")
                .await
                .unwrap_err();
            assert_eq!(webauthn_err.code(), "auth.signer_kind_mismatch");
            assert_eq!(opens.load(Ordering::SeqCst), 1, "{source_flag}");
        }

        // 2. Mismatched device key: refused on first use naming source_flag, sets handle_failed.
        let wrong_key = stellar_strkey::ed25519::PublicKey([0x77; 32]);
        for source_flag in ["--source", "--sponsor"] {
            let opens = Arc::new(AtomicUsize::new(0));
            let sign_calls = Arc::new(AtomicUsize::new(0));
            let opens_cb = Arc::clone(&opens);
            let signs_cb = Arc::clone(&sign_calls);
            let _factory = set_ledger_signer_factory(std::rc::Rc::new(move |_, _| {
                opens_cb.fetch_add(1, Ordering::SeqCst);
                Ok((
                    wrong_key,
                    Box::new(RefusingDevice {
                        key: wrong_key,
                        sign_calls: Arc::clone(&signs_cb),
                    }),
                ))
            }));
            let choice = MainnetSignerChoice::Ledger { account_index: 0 };
            let signer = mainnet_signer("enrolled", &choice, &enrolled, &source, source_flag)
                .await
                .unwrap();
            assert_eq!(opens.load(Ordering::SeqCst), 0);
            let err = signer
                .signer()
                .sign_tx_payload(&tx_payload)
                .await
                .unwrap_err();
            assert_eq!(err.code(), "auth.signer_key_mismatch");
            assert!(err.message().contains(source_flag), "{}", err.message());
            assert!(signer.handle_failed());
            assert_eq!(opens.load(Ordering::SeqCst), 1);
            assert_eq!(sign_calls.load(Ordering::SeqCst), 0);
        }

        // 3. Device open error sets handle_failed; post-open user refusal keeps handle_failed false.
        {
            let opens = Arc::new(AtomicUsize::new(0));
            let opens_cb = Arc::clone(&opens);
            let _factory = set_ledger_signer_factory(std::rc::Rc::new(move |_, _| {
                opens_cb.fetch_add(1, Ordering::SeqCst);
                Err(WalletError::WalletState(WalletStateError::HardwareNotFound))
            }));
            let choice = MainnetSignerChoice::Ledger { account_index: 0 };
            let signer = mainnet_signer("enrolled", &choice, &enrolled, &source, "--source")
                .await
                .unwrap();
            assert_eq!(opens.load(Ordering::SeqCst), 0);
            let err = signer
                .signer()
                .sign_tx_payload(&tx_payload)
                .await
                .unwrap_err();
            assert_eq!(err.code(), "wallet_state.hardware_not_found");
            assert!(signer.handle_failed());
            assert_eq!(opens.load(Ordering::SeqCst), 1);
        }
        {
            let opens = Arc::new(AtomicUsize::new(0));
            let sign_calls = Arc::new(AtomicUsize::new(0));
            let opens_cb = Arc::clone(&opens);
            let signs_cb = Arc::clone(&sign_calls);
            let _factory = set_ledger_signer_factory(std::rc::Rc::new(move |_, _| {
                opens_cb.fetch_add(1, Ordering::SeqCst);
                Ok((
                    key,
                    Box::new(RefusingDevice {
                        key,
                        sign_calls: Arc::clone(&signs_cb),
                    }),
                ))
            }));
            let choice = MainnetSignerChoice::Ledger { account_index: 0 };
            let signer = mainnet_signer("enrolled", &choice, &enrolled, &source, "--source")
                .await
                .unwrap();
            let err = signer
                .signer()
                .sign_tx_payload(&tx_payload)
                .await
                .unwrap_err();
            assert_eq!(err.code(), "auth.hardware_user_refused");
            assert!(
                !signer.handle_failed(),
                "post-open user refusal must remain SignRefused, not SignerUnavailable"
            );
            assert_eq!(opens.load(Ordering::SeqCst), 1);
            assert_eq!(sign_calls.load(Ordering::SeqCst), 1);
        }
    }
}
