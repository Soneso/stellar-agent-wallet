//! `stellar-agent profile sign-policy` signs a policy file with the owner key.
//!
//! The V1 engine loads `<state_dir>/policies/<profile>.toml`, recomputes the
//! canonical form (the `[signature]` table excluded), and verifies the
//! `[signature]` against the owner PUBLIC key enrolled in the keyring.  This
//! command produces that `[signature]` table: it reads the owner seed from an
//! environment variable, computes the same canonical digest the loader
//! computes, signs it, and writes `owner_id` + `sig` back into the file.
//! The authoring guard holds the sibling `.authoring.lock` file from read through replacement.
//! The lock file persists after success or refusal and binds no earlier preview.
//!
//! # Signing pre-image
//!
//! The signed bytes are exactly what the loader verifies:
//! `sig = ed25519_sign(seed, blake3(canonical_bytes(policy_toml)))`, where
//! `canonical_bytes` excludes the `[signature]` table.  See
//! `stellar_agent_core::policy::v1::{canonical, signature}`.
//!
//! # Body checks
//!
//! The command validates unsigned content before signing. Before canonicalising,
//! it refuses a key outside the policy schema
//! (`sign_policy.canonicalization_failed`, naming the key's location and the
//! accepted keys).
//! It reads the installation's policy pin and assigns a version 2 body the
//! next sequence. Without a pin entry in the keyring, the read creates no
//! state file. With one, a missing window-state directory and lock file are
//! created before the seed is read, also when the signing then refuses, so a
//! moved directory cannot hide the pin. Before signing, it runs the
//! loader's body checks for the engine's profile name and refuses a body the
//! loader would refuse (`sign_policy.policy_body_invalid`, with the loader's
//! detail). Both builds apply the minimum to a protected version 2 body with
//! either table, then check the profile-dependent `[protections]` or `[mainnet]`
//! table fields and signed `chain` rule. A protected testnet profile requires
//! the table with `chain = "stellar:testnet"` (refusing absence or any other
//! value with `policy.protections_chain_mismatch`), a mainnet profile accepts
//! an absent `chain` or `chain = "stellar:mainnet"` and refuses other values
//! with `policy.protections_chain_mismatch`, and a standard testnet profile
//! refuses the table under either name with `policy.mainnet_table_on_testnet`.
//! All four installation binding fields may be absent together while the nonce is absent.
//! A present nonce requires them. An unreadable nonce refuses before either seed is read.
//! This admission grants no runtime authority. The existing
//! `[signature]` table is not checked: signing replaces it whole, so a stale or
//! malformed signature is repaired by signing again. The key and body
//! refusals name the policy file and state that no file was written. A pin
//! that cannot be read refuses with its state code: `policy.pin_unusable` for
//! an unreadable or malformed pin entry, and `policy.state_lock_busy` or
//! `policy.state_lock_io` for the state lock.
//!
//! # Publication
//!
//! Under the exclusive policy-state lock, the command advances an existing
//! policy pin to the signed sequence and digest, then replaces the file
//! atomically. A restored earlier file then refuses every load, and every
//! authorization minted under the earlier sequence refuses at its claim and
//! its consumption. A `--file` signature advances the pin too. Without a pin
//! nothing is pinned; the first verified load establishes it. A pin advance
//! refuses a rollback, a fork, or an owner change without a valid rotation
//! statement, and writes no file.
//!
//! # Owner-key cross-check
//!
//! Before writing, the derived public key is compared against the owner public
//! key enrolled at the profile's owner coordinate (the key the engine will
//! verify against).  A seed that does not match the enrolled owner key would
//! produce a file the engine rejects, so signing refuses on a mismatch and
//! points the operator at `enroll-owner-key`.
//!
//! # Owner rotation
//!
//! With `--previous-owner-secret-env`, the seed in `--secret-env` is the new
//! owner's. The previous seed must derive to the owner the installation's
//! policy pin names, or to the enrolled owner when no pin exists, because a
//! verified load checks the statement against the pin. When the pin already
//! names the new owner while another owner stays enrolled, as after a
//! rotation whose file replacement failed, the previous seed must derive to
//! the enrolled owner, so the same command completes it. That seed signs the
//! `[owner_rotation]` statement for the new owner, and the new seed then
//! signs the policy including the table. Both seeds go through the same
//! mlock-protected ceremony.
//!
//! # Secret handling
//!
//! The owner seed is held only in `Zeroizing` wrappers and the
//! `ed25519_dalek::SigningKey` (which zeroizes on drop).  It is never printed,
//! logged, returned, or written to disk.  The policy digest and signature are
//! derived from the non-secret policy document and are safe to report.
//!
//! # Output (JSON envelope)
//!
//! On success:
//!
//! ```json
//! {
//!   "ok": true,
//!   "data": {
//!     "profile": "default",
//!     "signed": true,
//!     "owner_address": "G...",
//!     "policy_path": "/.../policies/default.toml",
//!     "digest": "<hex>",
//!     "replaced": false
//!   },
//!   "request_id": "..."
//! }
//! ```

use std::path::PathBuf;

use clap::Args;
use keyring_core::Entry as KeyringEntry;
use serde::Serialize;

use super::owner_seed::OwnerSeedError;
#[cfg(not(test))]
use super::owner_seed::with_owner_seed;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::WalletError;
use stellar_agent_core::policy::v1::canonical::canonical_bytes;
use stellar_agent_core::policy::v1::signature::{digest, sign};
use stellar_agent_core::policy::v1::verified::{
    OwnerKeySource, PolicyLoad, PublishError, publish_signed_policy,
};
use stellar_agent_core::policy::v1::{validate_policy_keys, validate_unsigned_policy};
use stellar_agent_core::profile::loader;
use stellar_agent_core::profile::owner_key::{OwnerKeyDecodeError, owner_key_fingerprint};
use stellar_agent_core::profile::schema::{KeyringEntryRef, Profile, default_policy_dir};
use stellar_agent_core::wallet::MlockRequired;
use stellar_agent_network::keyring::{KeyringOperation, map_keyring_operation_error};
// Test builds route seed reads through the trap shim to assert nonce refusals precede secret access.
#[cfg(test)]
use tests::with_owner_seed;

use crate::common::profile_access::{
    injected_profile_load, profile_access_envelope, reconcile_loaded_profile,
};
use crate::common::{render, resolve_profile_name};
use stellar_agent_core::profile::name::{
    OWNER_KEY_SERVICE_PREFIX, derive_profile_name_from_owner_key,
};

/// Arguments for `stellar-agent profile sign-policy`.
#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct SignPolicyArgs {
    /// Profile whose policy file should be signed.
    ///
    /// Defaults to the `STELLAR_AGENT_PROFILE` env var, then `"default"`.
    /// A mainnet profile must be named with this flag.
    #[arg(long = "profile", value_name = "NAME")]
    pub(crate) profile: Option<String>,

    /// Name of the environment variable that holds the owner `S...` strkey.
    ///
    /// The flag takes the variable NAME, never the secret itself.
    #[arg(long, value_name = "VAR")]
    pub(crate) secret_env: String,

    /// Name of the environment variable that holds the previous owner's
    /// `S...` strkey. Signs an `[owner_rotation]` statement that hands the
    /// policy to the owner in `--secret-env`.
    #[arg(long, value_name = "VAR")]
    pub(crate) previous_owner_secret_env: Option<String>,

    /// Path to the policy file to sign.
    ///
    /// Defaults to the engine's expected location
    /// `<state_dir>/policies/<profile>.toml`.  Use this to sign a policy file
    /// at a non-default path while authoring; the engine only loads the default
    /// location. The signature still advances an existing pin, so the
    /// installed policy refuses until this file replaces it.
    #[arg(long, value_name = "PATH")]
    pub(crate) file: Option<PathBuf>,
}

/// Success payload for the `sign-policy` envelope.
#[derive(Debug, Serialize)]
struct SignPolicyData {
    /// Name of the profile whose policy file was signed.
    profile: String,
    /// Always `true` on success.
    signed: bool,
    /// The G-strkey of the owner key that signs the policy.
    owner_address: String,
    /// Absolute path of the signed policy file.
    policy_path: String,
    /// Hex-encoded BLAKE3 digest of the canonical policy bytes that was signed.
    digest: String,
    /// Hex-encoded 64-byte ed25519 signature written to the `[signature]` table.
    signature: String,
    /// `true` when an existing `[signature]` table was replaced (re-signing).
    replaced: bool,
    /// The `owner_id` of the replaced `[signature]` table, when one existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_owner_id: Option<String>,
    /// Assigned v2 sequence; absent for v1.
    #[serde(skip_serializing_if = "Option::is_none")]
    sequence: Option<i64>,
    /// Maximum of the input sequence and the installed pin.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_sequence: Option<i64>,
    /// Actions needed before mainnet writes or the next policy load.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
}

/// Runs `stellar-agent profile sign-policy`.
///
/// Returns `0` on success, `1` on error.
///
/// # Errors
///
/// Never returns `Err` — errors are captured into the exit code.
///
/// # Panics
///
/// Never panics.
pub(crate) async fn run(args: &SignPolicyArgs) -> i32 {
    run_with_dependencies(
        args,
        injected_profile_load,
        stellar_agent_network::keyring::init_platform_keyring_store,
    )
    .await
}

/// Testable core of [`run`] with the profile loader and platform-keyring
/// initialiser injected.
async fn run_with_dependencies<LoadProfile, InitKeyring>(
    args: &SignPolicyArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
) -> i32
where
    LoadProfile: Fn(&str) -> Result<Profile, loader::ProfileLoadError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    // `--profile`, then `STELLAR_AGENT_PROFILE`, then `"default"`.
    let resolved = resolve_profile_name(args.profile.as_deref());
    let profile_name = resolved.name.clone();

    // ── Load profile first, then initialise the keyring store ─────────────────
    // Reconciled in the CALLER of the injected loader: several test closures
    // ignore the name they are handed, so a check placed inside one would be
    // bypassed by every test that supplies it.
    let profile = match reconcile_loaded_profile(load_profile(&profile_name), &resolved) {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!(error = %e, "profile access refused");
            render::render_json(&profile_access_envelope(&e));
            return 1;
        }
    };
    if let Err(e) = stellar_agent_core::profile::owner_key::refuse_installation_key_coordinate(
        &profile.policy_window_state_key_id,
        "policy_window_state_key_id",
    ) {
        render::render_json(&Envelope::<()>::err(&e));
        return 1;
    }
    if let Err(e) = init_keyring() {
        render::render_json(&Envelope::<()>::err(&e));
        return 1;
    }

    // ── Resolve the profile name + owner coordinate the engine uses ───────────
    let engine_profile_name = match engine_profile_name(&profile) {
        Ok(n) => n,
        Err(msg) => {
            render::render_json(&Envelope::<()>::err_raw(
                "sign_policy.invalid_owner_service",
                msg,
            ));
            return 1;
        }
    };
    let owner_coord = KeyringEntryRef::default_owner_key(&engine_profile_name);

    // ── Read the enrolled owner PUBLIC key (the engine's verification key) ────
    let enrolled_pubkey = match read_owner_pubkey(&owner_coord) {
        Ok(pk) => pk,
        Err(error) => {
            let code = match &error {
                OwnerReadError::OlderForm => "sign_policy.owner_key_older_form",
                OwnerReadError::Unavailable(_) => "sign_policy.owner_key_unavailable",
            };
            render::render_json(&Envelope::<()>::err_raw(code, error.message()));
            return 1;
        }
    };

    // ── Resolve the policy file path ──────────────────────────────────────────
    // Binding: the default path mirrors the engine's own construction —
    // `default_policy_dir().join("<profile>.toml")` in
    // `commands::policy_engine::build_v1_policy_engine` (policy_engine.rs:132)
    // and `build_policy_engine` in `stellar-agent-mcp/src/server.rs:478`. Signing
    // any other file has no effect unless the operator moves it there.
    let (policy_path, path_source) = match args.file.clone() {
        Some(p) => (p, super::policy_authoring::PolicyPathSource::ExplicitFile),
        None => match default_policy_dir() {
            Ok(dir) => (
                dir.join(format!("{engine_profile_name}.toml")),
                super::policy_authoring::PolicyPathSource::ProfileDefault,
            ),
            Err(e) => {
                render::render_json(&Envelope::<()>::err_raw(
                    "sign_policy.policy_dir_unavailable",
                    format!("the OS policy state directory is unavailable ({e})"),
                ));
                return 1;
            }
        },
    };

    let _authoring = match super::policy_authoring::acquire_for(&policy_path, path_source) {
        Ok(guard) => guard,
        Err((code, detail)) => {
            render::render_json(&Envelope::<()>::err_raw(code, detail));
            return 1;
        }
    };

    // ── Read the policy TOML ──────────────────────────────────────────────────
    let raw = match std::fs::read_to_string(&policy_path) {
        Ok(s) => s,
        Err(e) => {
            let (code, detail) = super::policy_authoring::unreadable_policy_file(path_source, &e);
            render::render_json(&Envelope::<()>::err_raw(code, detail));
            return 1;
        }
    };

    let window_path =
        stellar_agent_core::profile::schema::default_policy_window_state_path_for(&profile_name);
    let prepared = match prepare_policy(
        &raw,
        &profile,
        &engine_profile_name,
        &policy_path,
        &window_path,
    ) {
        Ok(prepared) => prepared,
        Err((code, detail)) => {
            render::render_json(&Envelope::<()>::err_raw(code, detail));
            return 1;
        }
    };
    let raw = prepared.raw;

    // ── Sign the digest inside an mlock-protected window ──────────────────────
    // The policy signature is a raw ed25519 signature over the BLAKE3 digest, a
    // pre-image class distinct from every `Signer` trait method (Stellar tx/auth
    // payloads, which MUST NOT be substituted). The owner seed is pinned via
    // `Wallet::unlock` (matching `enroll-owner-key`'s mlock ceremony posture:
    // `Wallet::unlock` emits the same `tracing::warn!` on degradation) and the
    // dalek key is built from the pinned bytes only for this one signature.
    let (raw, derived_pubkey, sig, d) = match sign_policy_with_owner_seeds(
        &args.secret_env,
        profile.wallet.mlock_required,
        profile.wallet.unlock_ttl_seconds,
        &enrolled_pubkey,
        &raw,
        args.previous_owner_secret_env
            .as_deref()
            .map(|var_name| PreviousOwner {
                var_name,
                pinned: prepared.pinned_owner,
                enrolled: enrolled_pubkey,
            }),
    )
    .await
    {
        Ok(pair) => pair,
        Err(OwnerSignError::Policy(error)) => {
            render::render_json(&Envelope::<()>::err_raw(
                error.wire_code(),
                error.to_string(),
            ));
            return 1;
        }
        Err(OwnerSignError::Env(msg)) => {
            render::render_json(&Envelope::<()>::err_raw(
                "sign_policy.invalid_owner_seed",
                msg,
            ));
            return 1;
        }
        Err(OwnerSignError::Unlock(msg)) => {
            render::render_json(&Envelope::<()>::err_raw(
                "sign_policy.owner_seed_unlock_failed",
                msg,
            ));
            return 1;
        }
        Err(OwnerSignError::Mismatch { derived }) => {
            let derived_address = stellar_strkey::ed25519::PublicKey(derived)
                .to_string()
                .to_string();
            let enrolled_fingerprint = owner_key_fingerprint(&enrolled_pubkey);
            let derived_fingerprint = owner_key_fingerprint(&derived);
            render::render_json(&Envelope::<()>::err_raw(
                "sign_policy.owner_key_mismatch",
                format!(
                    "the seed in '{}' derives to owner key {derived_address} (fingerprint {derived_fingerprint}), \
                     but the profile's enrolled owner key has fingerprint {enrolled_fingerprint}; \
                     a policy signed with this seed would be rejected by the engine. Supply the \
                     enrolled owner's seed, or enroll the owner public key again with \
                     `stellar-agent profile enroll-owner-key --force`. No file was written.",
                    args.secret_env
                ),
            ));
            return 1;
        }
        Err(OwnerSignError::PreviousMismatch { derived, expected }) => {
            let derived_address = stellar_strkey::ed25519::PublicKey(derived)
                .to_string()
                .to_string();
            let from_pin = prepared.pinned_owner == Some(expected);
            let expected_identity = if from_pin {
                stellar_strkey::ed25519::PublicKey(expected)
                    .to_string()
                    .to_string()
            } else {
                format!("fingerprint {}", owner_key_fingerprint(&expected))
            };
            let source = if from_pin {
                "the owner the installation's policy pin names"
            } else if prepared.pinned_owner.is_some() {
                "the enrolled owner, as the policy pin already names the new owner"
            } else {
                "the enrolled owner, as no policy pin exists"
            };
            render::render_json(&Envelope::<()>::err_raw(
                "sign_policy.owner_key_mismatch",
                format!(
                    "the seed in '{}' derives to owner key {derived_address}, but the previous \
                     owner of this rotation is {expected_identity}, {source}. Supply that \
                     owner's seed. No file was written.",
                    args.previous_owner_secret_env
                        .as_deref()
                        .unwrap_or_default()
                ),
            ));
            return 1;
        }
    };
    let owner_address = stellar_strkey::ed25519::PublicKey(derived_pubkey)
        .to_string()
        .to_string();
    let sig_hex = to_hex(&sig);
    let digest_hex = to_hex(&d);

    // ── Render + atomically write the `[signature]` table ─────────────────────
    let (rendered, replaced, previous_owner_id) =
        match render_with_signature(&raw, &owner_address, &sig_hex) {
            Ok(r) => r,
            Err(msg) => {
                render::render_json(&Envelope::<()>::err_raw(
                    "sign_policy.policy_file_invalid",
                    msg,
                ));
                return 1;
            }
        };
    let load = PolicyLoad {
        path: &policy_path,
        profile: &profile,
        profile_name: &engine_profile_name,
        owner_pubkey: &derived_pubkey,
        owner_source: OwnerKeySource::Keyring,
        window_path: &window_path,
    };
    if let Err((code, detail)) = publish(&load, &rendered) {
        render::render_json(&Envelope::<()>::err_raw(code, detail));
        return 1;
    }

    tracing::info!("policy file signed for profile '{profile_name}'");
    render::render_json(&Envelope::ok(SignPolicyData {
        profile: profile_name.clone(),
        signed: true,
        owner_address,
        policy_path: policy_path.display().to_string(),
        digest: digest_hex,
        signature: sig_hex,
        replaced,
        previous_owner_id,
        sequence: prepared.sequence,
        previous_sequence: prepared.previous_sequence,
        warnings: prepared.warnings,
    }));
    0
}

/// Publishes the signed policy `rendered` at `load.path` with
/// [`publish_signed_policy`]: the installation's pin advances to it under the
/// policy-state lock, then the file is replaced atomically.
///
/// # Errors
///
/// The wire code and a message naming the policy file: the policy code of a
/// lock, pin, or advance refusal, which writes nothing, or
/// `sign_policy.policy_file_write_failed`.
fn publish(load: &PolicyLoad<'_>, rendered: &str) -> Result<(), (&'static str, String)> {
    publish_signed_policy(load, rendered, atomic_write_string)
        .map(|_| ())
        .map_err(|error| match error {
            PublishError::Policy(e) => (
                e.wire_code(),
                format!(
                    "the installation's policy pin cannot advance to the signed policy file {} \
                     ({e}). No file was written.",
                    load.path.display()
                ),
            ),
            PublishError::Write {
                error,
                pin_advanced,
            } => write_failure(load.path, &error, pin_advanced, SIGN_POLICY_RECOVERY),
        })
}

/// The recovery a failed `sign-policy` replacement names: the same command,
/// with the same seeds.
const SIGN_POLICY_RECOVERY: &str =
    "Once the file can be written, run this command again with all owner seeds it took.";

/// The refusal of a signed policy file that could not be written.
/// `pin_advanced` tells whether the pin already names the signed body; the
/// refusal then names `recovery`, the command sequence that signs it again.
pub(super) fn write_failure(
    path: &std::path::Path,
    error: &std::io::Error,
    pin_advanced: bool,
    recovery: &str,
) -> (&'static str, String) {
    let mut detail = format!(
        "could not write signed policy file {}: {error}",
        path.display()
    );
    if pin_advanced {
        detail.push_str(
            "; the policy pin names the signed body, so every load refuses the earlier file \
             until the policy is signed again. ",
        );
        detail.push_str(recovery);
    }
    ("sign_policy.policy_file_write_failed", detail)
}

/// Why a version 2 body cannot take a signing sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SequenceRefusal {
    /// The body's `sequence` is not an integer in `1..=i64::MAX`.
    Invalid,
    /// The sequence cannot advance past `i64::MAX`.
    Exhausted,
}

/// Assigns a version 2 body the sequence signing gives it: one past the
/// larger of the body's own sequence and the installation's pinned
/// sequence `pin`. Every signature thus advances past both. An absent body
/// sequence counts as 0.
///
/// Returns the assigned sequence and the one it advances past. A body of
/// another version keeps its text and returns `None`.
pub(super) fn assign_signing_sequence(
    body: &mut toml_edit::DocumentMut,
    pin: Option<i64>,
) -> Result<Option<(i64, i64)>, SequenceRefusal> {
    if body.get("version").and_then(toml_edit::Item::as_integer) != Some(2) {
        return Ok(None);
    }
    let previous_body = match body.get("sequence") {
        None => 0,
        Some(value) => value
            .as_integer()
            .filter(|n| *n >= 1)
            .ok_or(SequenceRefusal::Invalid)?,
    };
    let previous = pin.unwrap_or(0).max(previous_body);
    let sequence = previous.checked_add(1).ok_or(SequenceRefusal::Exhausted)?;
    body["sequence"] = toml_edit::value(sequence);
    Ok(Some((sequence, previous)))
}

/// A policy body that passed every check signing applies, with its assigned
/// sequence and canonical bytes.
pub(super) struct PreparedPolicy {
    /// The body signing signs, `[signature]` aside.
    pub(super) raw: String,
    /// The owner the installation's pin names, when a pin exists.
    pub(super) pinned_owner: Option<[u8; 32]>,
    pub(super) sequence: Option<i64>,
    pub(super) previous_sequence: Option<i64>,
    pub(super) warnings: Vec<String>,
}

/// Checks the policy text at `policy_path` in the order the loader applies
/// them and assigns a v2 sequence, so every refusal happens before the owner
/// seed is read.
///
/// The checks run in this order: a key outside the policy schema, the
/// installation's pin, the v2 sequence, and canonicalization. The loader's
/// body checks for the engine's profile `name` follow, then the minimum
/// protected policy in both builds when required, then the profile-dependent
/// `[protections]` or `[mainnet]` fields and signed `chain` rule. A protected
/// testnet profile requires the table with `chain = "stellar:testnet"`, a
/// mainnet profile accepts an absent `chain` or `chain = "stellar:mainnet"`,
/// and a standard testnet profile refuses the table under either name. Nonce
/// absence permits all four binding fields to be absent together.
/// Partial bindings refuse before the nonce probe. Pin absence does not select admission.
/// The `[signature]` table is not checked: signing
/// replaces it whole.
///
/// The pin is never written here. A present lock file is read without
/// creating anything. Without it, a pin entry in the keyring recreates the
/// window-state directory and lock file so that the pin is read, as the
/// publication does; without either, no pin exists.
///
/// # Errors
///
/// Returns the wire code and a message naming the policy file:
///
/// - A body that does not parse as TOML or cannot be canonicalized refuses
///   with `sign_policy.canonicalization_failed`.
/// - A key outside the schema, or both `[protections]` and `[mainnet]` in one
///   file, refuses with `sign_policy.canonicalization_failed`.
/// - A body the loader refuses refuses with `sign_policy.policy_body_invalid`.
/// - An exhausted sequence refuses with `sign_policy.sequence_exhausted`.
/// - The minimum and the protections-table fields (including
///   `policy.protections_chain_mismatch` and `policy.mainnet_table_on_testnet`)
///   keep their policy codes.
/// - An unreadable nonce refuses with `profile.mainnet_enablement_invalid: nonce`.
/// - A pin entry that cannot be read or is malformed refuses with
///   `policy.pin_unusable`.
/// - A state lock that cannot be taken refuses with `policy.state_lock_busy`
///   or `policy.state_lock_io`.
///
/// Every refusal except the parse and canonicalization failures states that
/// no file was written.
pub(super) fn prepare_policy(
    raw: &str,
    profile: &Profile,
    name: &str,
    policy_path: &std::path::Path,
    window_path: &std::path::Path,
) -> Result<PreparedPolicy, (&'static str, String)> {
    use stellar_agent_core::policy::{
        PolicyError,
        pin::PinState,
        v1::{mainnet_minimum, verified::read_pin_for_publication},
    };
    let path = policy_path.display();
    let not_canonical = |e: PolicyError| {
        (
            "sign_policy.canonicalization_failed",
            format!("policy file {path} could not be canonicalised for signing ({e})"),
        )
    };
    let body_invalid = |detail: &dyn std::fmt::Display| {
        (
            "sign_policy.policy_body_invalid",
            format!(
                "the V1 policy loader refuses the body of policy file {path} ({detail}); correct \
                 the policy, then sign again. No file was written."
            ),
        )
    };
    let mut body = raw
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| not_canonical(PolicyError::toml_syntax(raw, &e)))?;

    // The loader refuses a key outside the schema before it verifies the
    // signature, so a file signed with one is never accepted.
    let mut unsigned = body.clone();
    unsigned.remove("signature");
    validate_policy_keys(&unsigned).map_err(|e| {
        (
            "sign_policy.canonicalization_failed",
            format!(
                "policy file {path} holds a key outside the V1 policy schema ({e}); correct the \
                 key, then sign again. No file was written."
            ),
        )
    })?;

    let pin = match read_pin_for_publication(window_path, profile) {
        Ok(PinState::Absent) => None,
        Ok(PinState::Present(pin)) => Some(pin),
        Err(e) => {
            return Err((
                e.wire_code(),
                format!(
                    "could not read the installation's policy pin for policy file {path} ({e}). \
                     No file was written."
                ),
            ));
        }
    };
    let pinned_owner = pin
        .as_ref()
        .map(stellar_agent_core::policy::pin::Pin::owner);
    let pin = pin.map(|pin| pin.sequence());
    let mut result = PreparedPolicy {
        raw: raw.to_owned(),
        pinned_owner,
        sequence: None,
        previous_sequence: None,
        warnings: Vec::new(),
    };
    let assigned = assign_signing_sequence(&mut body, pin).map_err(|refusal| match refusal {
        SequenceRefusal::Invalid => body_invalid(&"sequence must be in 1..=i64::MAX"),
        SequenceRefusal::Exhausted => (
            "sign_policy.sequence_exhausted",
            format!(
                "the sequence of policy file {path} cannot advance past i64::MAX. No file was \
                 written."
            ),
        ),
    })?;
    if let Some((sequence, previous)) = assigned {
        result.sequence = Some(sequence);
        result.previous_sequence = Some(previous);
        result.raw = body.to_string();
    } else {
        if profile.chain_id.is_mainnet() {
            result
                .warnings
                .push("Mainnet writes require a v2 policy body with [mainnet].".into());
        }
        if let Some(pinned) = pin {
            return Err((
                PolicyError::SequenceRollback.wire_code(),
                format!(
                    "policy file {path} is a version 1 body, which carries no sequence, and the \
                     installation's policy pin is at sequence {pinned}. Its signature cannot \
                     advance the pin, so an earlier signed file could be restored. Set \
                     `version = 2`, then sign again. No file was written."
                ),
            ));
        }
    }
    canonical_bytes(&result.raw).map_err(not_canonical)?;
    validate_unsigned_policy(&result.raw, name, &profile.network_passphrase)
        .map_err(|e| body_invalid(&e))?;
    if mainnet_minimum::required(&body, profile) {
        mainnet_minimum::validate(&body, profile, name).map_err(|e| {
            (
                e.wire_code(),
                format!(
                    "policy file {path} does not meet the minimum protected policy ({e}); correct \
                     the policy, then sign again. No file was written."
                ),
            )
        })?;
    }
    let field_error = |e: PolicyError| {
        (
            e.wire_code(),
            format!(
                "the protections of policy file {path} do not fit this profile ({e}); \
                 correct the policy, then sign again. No file was written."
            ),
        )
    };
    if stellar_agent_core::policy::v1::schema::has_protections_table(&body) {
        stellar_agent_core::policy::v1::verified::validate_provisioning_body(&body, profile)
            .map_err(field_error)?;
        let nonce_present = stellar_agent_core::mainnet::enablement::has_enablement_nonce(profile)
            .map_err(|e| (e.code(), e.to_string()))?;
        if nonce_present {
            stellar_agent_core::policy::v1::verified::validate_profile_body(&body, profile)
                .map_err(field_error)?;
        }
    } else {
        stellar_agent_core::policy::v1::verified::validate_profile_body(&body, profile)
            .map_err(field_error)?;
    }
    Ok(result)
}

/// Derives the engine's profile name from `policy_owner_key_id.service`,
/// matching the engine's own derivation.
///
/// Binding: [`derive_profile_name_from_owner_key`] is the single implementation
/// of this strip, shared with `build_v1_policy_engine` and with
/// `stellar-agent-mcp`. Signing must derive the same name so it targets the
/// owner coordinate and policy path the engine will read.
///
/// The profile reaching this point has already been reconciled against the
/// requested name, so the derived name equals the name the operator selected.
pub(super) fn engine_profile_name(profile: &Profile) -> Result<String, String> {
    derive_profile_name_from_owner_key(profile)
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            format!(
                "the profile's policy_owner_key_id.service does not start with the expected \
                 prefix '{OWNER_KEY_SERVICE_PREFIX}'; the profile was not constructed with the \
                 standard owner coordinate"
            )
        })
}

/// A value-free failure to read the enrolled owner.
#[derive(Debug)]
pub(super) enum OwnerReadError {
    OlderForm,
    Unavailable(String),
}

impl From<String> for OwnerReadError {
    fn from(message: String) -> Self {
        Self::Unavailable(message)
    }
}

impl OwnerReadError {
    pub(super) fn message(self) -> String {
        match self {
            Self::OlderForm => "the owner key entry is in the older base64 form; \
                enroll the owner public key again with \
                `stellar-agent profile enroll-owner-key --force`"
                .to_owned(),
            Self::Unavailable(message) => message,
        }
    }
}

/// Reads the enrolled owner public key (32 bytes) from the keyring coordinate.
///
/// Accepts only the stored G-strkey; the older form requires enrollment again.
pub(super) fn read_owner_pubkey(coord: &KeyringEntryRef) -> Result<[u8; 32], OwnerReadError> {
    let entry = KeyringEntry::new(&coord.service, &coord.account).map_err(|e| {
        let classified =
            map_keyring_operation_error(&e, KeyringOperation::Construct, &coord.service);
        format!(
            "owner keyring entry '{}:{}' could not be opened ({classified})",
            coord.service, coord.account
        )
    })?;
    let raw = entry
        .get_password()
        .map(zeroize::Zeroizing::new)
        .map_err(|e| match &e {
            // Absence keeps the outward not-enrolled contract; any other cause is
            // classified and surfaced, so a non-interactive Windows session is not
            // misreported as a missing enrolment.
            keyring_core::Error::NoEntry => format!(
                "no owner key is enrolled at keyring service '{}' account '{}'; run \
                 `stellar-agent profile enroll-owner-key` first",
                coord.service, coord.account
            ),
            other => {
                let classified =
                    map_keyring_operation_error(other, KeyringOperation::Read, &coord.service);
                format!(
                    "the owner key at keyring service '{}' account '{}' could not be read ({}): {}",
                    coord.service,
                    coord.account,
                    classified.code(),
                    classified.message()
                )
            }
        })?;
    stellar_agent_core::profile::owner_key::decode_owner_public_key(&raw).map_err(|error| {
        match error {
            OwnerKeyDecodeError::OlderForm => OwnerReadError::OlderForm,
            _ => OwnerReadError::Unavailable(
                "the enrolled owner key is neither a G-strkey nor the older form; \
                 enroll the owner public key again with \
                 `stellar-agent profile enroll-owner-key --force`"
                    .to_owned(),
            ),
        }
    })
}

/// Failure modes of the owner signing ceremony.
pub(super) enum OwnerSignError {
    /// The policy cannot be canonicalized.
    Policy(stellar_agent_core::policy::PolicyError),
    /// The env var is unset or does not hold a valid `S...` strkey.
    Env(String),
    /// `Wallet::unlock` (mlock pinning) or seed access failed.
    Unlock(String),
    /// The seed derives to `derived`, which is not the enrolled owner key.
    Mismatch {
        /// The public key the supplied seed derives to.
        derived: [u8; 32],
    },
    /// The previous seed derives to `derived`, which is not the previous
    /// owner the statement must name.
    PreviousMismatch {
        /// The public key the previous seed derives to.
        derived: [u8; 32],
        /// The previous owner `PreviousOwner::expected` names.
        expected: [u8; 32],
    },
}

impl From<OwnerSeedError> for OwnerSignError {
    fn from(error: OwnerSeedError) -> Self {
        match error {
            // The flag value names no set variable, so the text names the
            // flags.
            OwnerSeedError::NotSet => Self::Env(
                "--secret-env or --previous-owner-secret-env names an environment variable \
                 that is not set"
                    .to_owned(),
            ),
            OwnerSeedError::Invalid => Self::Env(
                "--secret-env or --previous-owner-secret-env names an environment variable \
                 that does not hold a valid S-strkey"
                    .to_owned(),
            ),
            OwnerSeedError::Unlock(message) => Self::Unlock(message),
        }
    }
}

/// The previous owner a rotation statement must name.
#[derive(Clone, Copy)]
struct PreviousOwner<'a> {
    /// Environment variable holding the previous owner's seed.
    var_name: &'a str,
    /// The owner the installation's pin names, when a pin exists.
    pinned: Option<[u8; 32]>,
    /// The enrolled owner.
    enrolled: [u8; 32],
}

impl PreviousOwner<'_> {
    /// The owner a rotation statement to `new_owner` names: the pin's owner,
    /// or the enrolled owner when no pin exists.
    ///
    /// A pin that already names `new_owner` while another owner stays
    /// enrolled comes from a rotation whose pin advanced and whose file
    /// replacement failed. The statement then names the enrolled owner, as
    /// that rotation's did, so the same command completes it. The new owner
    /// is the pinned owner and signs the policy; the statement adds no
    /// authority, and a load with the pinned owner does not check it.
    fn expected(&self, new_owner: &[u8; 32]) -> [u8; 32] {
        match self.pinned {
            Some(pinned) if pinned == *new_owner && pinned != self.enrolled => self.enrolled,
            Some(pinned) => pinned,
            None => self.enrolled,
        }
    }
}

/// Signs a policy with the seed in `var_name`.
///
/// Without `previous`, that seed must derive to `enrolled_pubkey`. With it,
/// the previous seed must derive to the owner
/// `PreviousOwner::expected` names for the new owner; it signs the
/// `[owner_rotation]` statement for the new owner first, and the new seed
/// then signs the policy including that table. Both seeds run through
/// [`with_owner_seed`].
async fn sign_policy_with_owner_seeds(
    var_name: &str,
    mlock_required: MlockRequired,
    ttl_seconds: u32,
    enrolled_pubkey: &[u8; 32],
    raw: &str,
    previous: Option<PreviousOwner<'_>>,
) -> Result<(String, [u8; 32], [u8; 64], [u8; 32]), OwnerSignError> {
    with_owner_seed(
        var_name,
        "profile-sign-policy",
        mlock_required,
        ttl_seconds,
        async |key| {
            let derived = key.verifying_key().to_bytes();
            let mut raw = raw.to_owned();
            match previous {
                Some(previous) => {
                    let table = with_owner_seed(
                        previous.var_name,
                        "profile-sign-policy",
                        mlock_required,
                        ttl_seconds,
                        async |previous_key| {
                            let previous_owner = previous_key.verifying_key().to_bytes();
                            let expected = previous.expected(&derived);
                            if previous_owner != expected {
                                return Err(OwnerSignError::PreviousMismatch {
                                    derived: previous_owner,
                                    expected,
                                });
                            }
                            stellar_agent_core::policy::v1::signature::build_owner_rotation(
                                &raw,
                                previous_key,
                                &derived,
                            )
                            .map_err(OwnerSignError::Policy)
                        },
                    )
                    .await?;
                    let mut doc = raw.parse::<toml_edit::DocumentMut>().map_err(|e| {
                        OwnerSignError::Policy(
                            stellar_agent_core::policy::PolicyError::toml_syntax(&raw, &e),
                        )
                    })?;
                    doc["owner_rotation"] = toml_edit::Item::Table(table);
                    raw = doc.to_string();
                }
                None if derived != *enrolled_pubkey => {
                    return Err(OwnerSignError::Mismatch { derived });
                }
                None => {}
            }
            let canonical = canonical_bytes(&raw).map_err(OwnerSignError::Policy)?;
            let digest = digest(&canonical);
            Ok((raw, derived, sign(&digest, key), digest))
        },
    )
    .await
}

/// A seed failure of the prompt route, worded for entered text.
struct TextSeedError(OwnerSignError);

impl From<OwnerSeedError> for TextSeedError {
    fn from(error: OwnerSeedError) -> Self {
        Self(match error {
            // The text route never reports `NotSet`; both cases name the text.
            OwnerSeedError::NotSet | OwnerSeedError::Invalid => {
                OwnerSignError::Env("the entered text is not a valid S-strkey".to_owned())
            }
            OwnerSeedError::Unlock(message) => OwnerSignError::Unlock(message),
        })
    }
}

/// Signs `raw` with the seed text an operator entered at a prompt.
///
/// The seed must derive to `enrolled_pubkey`. The body is returned unchanged
/// with the derived key, the signature, and the digest of its canonical bytes.
///
/// # Errors
///
/// Returns [`OwnerSignError::Env`] for text that is not an S-strkey,
/// [`OwnerSignError::Unlock`] when the locked page fails,
/// [`OwnerSignError::Mismatch`] for another owner, and
/// [`OwnerSignError::Policy`] when the body cannot be canonicalized.
pub(super) async fn sign_with_seed_text(
    seed: zeroize::Zeroizing<String>,
    mlock_required: MlockRequired,
    ttl_seconds: u32,
    enrolled_pubkey: &[u8; 32],
    raw: &str,
) -> Result<(String, [u8; 32], [u8; 64], [u8; 32]), OwnerSignError> {
    super::owner_seed::with_owner_seed_text(
        seed,
        "profile-policy-add-counterparty",
        mlock_required,
        ttl_seconds,
        async |key| {
            let derived = key.verifying_key().to_bytes();
            if derived != *enrolled_pubkey {
                return Err(TextSeedError(OwnerSignError::Mismatch { derived }));
            }
            let canonical =
                canonical_bytes(raw).map_err(|e| TextSeedError(OwnerSignError::Policy(e)))?;
            let digest = digest(&canonical);
            Ok((raw.to_owned(), derived, sign(&digest, key), digest))
        },
    )
    .await
    .map_err(|TextSeedError(error)| error)
}

/// Atomically writes `contents` to `path`: writes a temp file in the same
/// directory, fsyncs it, then renames it over the target.
///
/// The policy file is the root-of-trust document; a mid-write crash must not
/// truncate or corrupt the operator's body. `rename(2)` is atomic on a single
/// host, mirroring the profile writer's approach
/// (`stellar-agent-core::profile::migrate`).
pub(crate) fn atomic_write_string(path: &std::path::Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write as _;

    let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(contents.as_bytes())?;
    tmp.as_file().sync_all()?;
    #[cfg(test)]
    tests::observe_replace(path)?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Parses `raw`, replaces (or inserts) the `[signature]` table with `owner_id`
/// + `sig`, and returns `(rendered_toml, replaced, previous_owner_id)`.
///
/// The body (`version`, `scope`, `[[rules]]`) is preserved verbatim; only the
/// `[signature]` table is written.  Because
/// [`canonical_bytes`] excludes the `[signature]` table, replacing it never
/// changes the signed pre-image.
pub(super) fn render_with_signature(
    raw: &str,
    owner_id: &str,
    sig_hex: &str,
) -> Result<(String, bool, Option<String>), String> {
    let mut doc = raw.parse::<toml_edit::DocumentMut>().map_err(|e| {
        format!(
            "policy file is {}",
            stellar_agent_core::policy::toml_syntax_detail(raw, &e)
        )
    })?;

    let previous_owner_id = doc
        .get("signature")
        .and_then(toml_edit::Item::as_table)
        .and_then(|t| t.get("owner_id"))
        .and_then(toml_edit::Item::as_str)
        .map(ToOwned::to_owned);
    let replaced = doc.contains_key("signature");

    let mut sig_table = toml_edit::Table::new();
    sig_table.insert("owner_id", toml_edit::value(owner_id));
    sig_table.insert("sig", toml_edit::value(sig_hex));
    doc.insert("signature", toml_edit::Item::Table(sig_table));

    Ok((doc.to_string(), replaced, previous_owner_id))
}

/// Lower-case hex-encodes `bytes` (the encoding the loader hex-decodes).
pub(super) fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(super) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only assertions"
    )]

    use serial_test::serial;
    use stellar_agent_core::policy::PolicyError;
    use stellar_agent_core::policy::v1::loader::load_signed_policy;
    use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
    use stellar_agent_test_support::keyring_mock;
    use tempfile::TempDir;

    use super::*;

    const PROFILE_NAME: &str = "sign-policy-test";

    thread_local! {
        static WATCH_REPLACE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static REPLACE_SEEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static FAIL_REPLACE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Runs before a replacement renames its temporary file into place. When
    /// a test set `FAIL_REPLACE`, the replacement fails once instead.
    pub(super) fn observe_replace(path: &std::path::Path) -> std::io::Result<()> {
        if FAIL_REPLACE.take() {
            return Err(std::io::Error::other("injected replace failure"));
        }
        if WATCH_REPLACE.get() {
            REPLACE_SEEN.set(true);
            assert_eq!(
                super::super::policy_authoring::acquire(path)
                    .err()
                    .map(|e| e.0),
                Some("sign_policy.authoring_lock_busy")
            );
        }
        Ok(())
    }

    #[tokio::test]
    #[serial]
    async fn sign_policy_takes_the_guard() {
        keyring_mock::install().unwrap();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let profile = provisioning_profile();
        let (_, owner, _) = seed_material([11; 32]);
        enroll_owner_pubkey("operator", &owner);
        let path = dir.path().join("policy.toml");
        let before = provisioning_body(false);
        std::fs::write(&path, &before).unwrap();
        let _guard = super::super::policy_authoring::acquire(&path).unwrap();
        let (status, output) = native_sign(&profile, &path, false).await;
        assert_eq!(status, 1);
        assert_eq!(output["error"]["code"], "sign_policy.authoring_lock_busy");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }

    #[tokio::test]
    #[serial]
    async fn guard_spans_read_to_replace() {
        keyring_mock::install().unwrap();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let profile = provisioning_profile();
        let (_, owner, _) = seed_material([11; 32]);
        enroll_owner_pubkey("operator", &owner);
        let path = dir.path().join("policy.toml");
        std::fs::write(&path, provisioning_body(false)).unwrap();
        WATCH_REPLACE.set(true);
        REPLACE_SEEN.set(false);
        let (status, output) = native_sign(&profile, &path, false).await;
        WATCH_REPLACE.set(false);
        assert_eq!(status, 0, "{output}");
        assert!(REPLACE_SEEN.get());
        assert!(super::super::policy_authoring::acquire(&path).is_ok());
    }

    #[tokio::test]
    #[serial]
    async fn guard_released_after_refusal() {
        keyring_mock::install().unwrap();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let profile = provisioning_profile();
        let (_, owner, _) = seed_material([11; 32]);
        enroll_owner_pubkey("operator", &owner);
        let path = dir.path().join("policy.toml");
        std::fs::write(&path, "[").unwrap();
        assert_eq!(native_sign(&profile, &path, false).await.0, 1);
        assert!(super::super::policy_authoring::acquire(&path).is_ok());
    }

    #[tokio::test]
    #[serial]
    async fn sign_policy_missing_directory_keeps_unreadable_code() {
        keyring_mock::install().unwrap();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let profile = provisioning_profile();
        let (_, owner, _) = seed_material([11; 32]);
        enroll_owner_pubkey("operator", &owner);
        let (status, output) =
            native_sign(&profile, &dir.path().join("missing/policy.toml"), false).await;
        assert_eq!(status, 1);
        assert_eq!(
            output["error"]["code"],
            "sign_policy.policy_file_unreadable"
        );
        assert!(
            output["error"]["message"]
                .as_str()
                .unwrap()
                .starts_with("could not read the policy file --file names: ")
        );
        assert!(!dir.path().join("missing").exists());
    }

    #[tokio::test]
    #[serial]
    async fn sign_policy_unreadable_names_flag_only_when_passed() {
        keyring_mock::install().unwrap();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let profile = provisioning_profile();
        let (_, owner, _) = seed_material([11; 32]);
        enroll_owner_pubkey("operator", &owner);

        // 1. Default policy path with missing `policies/` directory (authoring lock NotFound).
        let default_args = SignPolicyArgs {
            profile: Some("operator".into()),
            secret_env: "UNUSED_VAR".into(),
            previous_owner_secret_env: None,
            file: None,
        };
        crate::common::render::take_rendered_for_test();
        let p = profile.clone();
        let status = run_with_dependencies(&default_args, move |_| Ok(p.clone()), || Ok(())).await;
        let output = crate::common::render::take_rendered_for_test().remove(0);
        assert_eq!(status, 1, "{output}");
        assert_eq!(
            output["error"]["code"],
            "sign_policy.policy_file_unreadable"
        );
        let msg = output["error"]["message"].as_str().unwrap();
        assert!(
            msg.starts_with("could not read the profile's policy file: "),
            "missing policy dir without --file must name profile's policy file: {msg}"
        );
        assert!(!msg.contains("--file"), "{msg}");

        // 2. Default policy path with existing `policies/` directory but missing file.
        let policies_dir = default_policy_dir().unwrap();
        std::fs::create_dir_all(&policies_dir).unwrap();
        crate::common::render::take_rendered_for_test();
        let p = profile.clone();
        let status = run_with_dependencies(&default_args, move |_| Ok(p.clone()), || Ok(())).await;
        let output = crate::common::render::take_rendered_for_test().remove(0);
        assert_eq!(status, 1, "{output}");
        assert_eq!(
            output["error"]["code"],
            "sign_policy.policy_file_unreadable"
        );
        let msg = output["error"]["message"].as_str().unwrap();
        assert!(
            msg.starts_with("could not read the profile's policy file: "),
            "missing policy file without --file must name profile's policy file: {msg}"
        );
        assert!(!msg.contains("--file"), "{msg}");

        // 3. Explicit `--file` with missing parent directory and with missing file.
        for explicit_path in [
            dir.path().join("no-such-dir/policy.toml"),
            policies_dir.join("explicit-missing.toml"),
        ] {
            let explicit_args = SignPolicyArgs {
                profile: Some("operator".into()),
                secret_env: "UNUSED_VAR".into(),
                previous_owner_secret_env: None,
                file: Some(explicit_path),
            };
            crate::common::render::take_rendered_for_test();
            let p = profile.clone();
            let status =
                run_with_dependencies(&explicit_args, move |_| Ok(p.clone()), || Ok(())).await;
            let output = crate::common::render::take_rendered_for_test().remove(0);
            assert_eq!(status, 1, "{output}");
            assert_eq!(
                output["error"]["code"],
                "sign_policy.policy_file_unreadable"
            );
            let msg = output["error"]["message"].as_str().unwrap();
            assert!(
                msg.starts_with("could not read the policy file --file names: "),
                "explicit --file refusal must name --file: {msg}"
            );
        }
    }

    /// `(S-strkey, pubkey bytes, G-strkey)` for a fixed 32-byte seed.
    pub(in crate::commands::profile) fn seed_material(
        seed: [u8; 32],
    ) -> (String, [u8; 32], String) {
        let s_strkey = stellar_strkey::ed25519::PrivateKey(seed)
            .as_unredacted()
            .to_string()
            .to_string();
        let pk = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        let g = stellar_strkey::ed25519::PublicKey(pk)
            .to_string()
            .to_string();
        (s_strkey, pk, g)
    }

    pub(in crate::commands::profile) fn profile_for(name: &str) -> Profile {
        let mut profile = Profile::builder_testnet(
            "stellar-agent-signer",
            "default",
            "stellar-agent-nonce",
            "default",
        )
        .with_profile_name(name)
        .build();
        // These tests exercise the sign/verify round trip, not mlock. The
        // platform default posture is `True` (fail-closed) on Linux/macOS, which
        // would make `Wallet::unlock` fail wherever mlock is unavailable (e.g.
        // sandboxed CI). `Warn` still attempts the lock but tolerates its
        // absence, keeping the crypto assertions deterministic — the same
        // fallback the signer ceremony applies to profiles it cannot load.
        profile.wallet.mlock_required = MlockRequired::Warn;
        profile
    }

    pub(in crate::commands::profile) fn enroll_owner_pubkey(name: &str, pk: &[u8; 32]) {
        let coord = KeyringEntryRef::default_owner_key(name);
        let entry = KeyringEntry::new(&coord.service, &coord.account).unwrap();
        entry
            .set_password(&stellar_agent_core::profile::owner_key::encode_owner_public_key(pk))
            .unwrap();
    }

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

    fn unique_var(tag: &str) -> String {
        format!("SIGN_POLICY_TEST_{tag}_{}", std::process::id())
    }

    fn policy_body(name: &str) -> String {
        format!(
            "version = 1\nscope = \"profile:{name}\"\n\n[[rules]]\nmatch = {{ tool = \"stellar_balances\", chain = \"*\" }}\ncriteria = []\ndecision = \"allow\"\n"
        )
    }

    fn args(file: &std::path::Path, var: &str) -> SignPolicyArgs {
        SignPolicyArgs {
            profile: Some(PROFILE_NAME.to_owned()),
            secret_env: var.to_owned(),
            previous_owner_secret_env: None,
            file: Some(file.to_path_buf()),
        }
    }

    #[tokio::test]
    #[serial]
    async fn owner_seed_engine_ceremony_has_cli_mcp_parity() {
        use crate::commands::policy_engine::build_v1_policy_engine;
        use stellar_agent_core::profile::schema::PolicyEngineKind;
        use stellar_agent_mcp::server::WalletServer;
        keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let (secret, public, _) = seed_material([0x51; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &public);
        let var = unique_var("ENGINE_SELECTION");
        let _secret = EnvGuard::set(var.clone(), &secret);
        let mut profile = profile_for(PROFILE_NAME);
        let directory = stellar_agent_core::profile::schema::default_policy_dir().unwrap();
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("{PROFILE_NAME}.toml"));
        let body = policy_body(PROFILE_NAME).replace("version = 1", "version = 2\nsequence = 1");
        std::fs::write(&path, body).unwrap();
        assert_eq!(
            run_with_dependencies(&args(&path, &var), |_| Ok(profile.clone()), || Ok(())).await,
            0
        );
        build_v1_policy_engine("pay", &profile.policy.engine, &profile, PROFILE_NAME).unwrap();
        WalletServer::new_with_policy_dir_for_test(profile.clone(), &directory).unwrap();
        for (name, kind) in [
            ("noop", PolicyEngineKind::Noop),
            ("v1", PolicyEngineKind::V1),
        ] {
            let window = stellar_agent_core::profile::schema::default_policy_window_state_path_for(
                PROFILE_NAME,
            );
            let pin_before = stellar_agent_core::policy::v1::verified::read_pin_without_creating(
                &window, &profile,
            )
            .unwrap();
            let mut document = std::fs::read_to_string(&path)
                .unwrap()
                .parse::<toml_edit::DocumentMut>()
                .unwrap();
            document["engine"] = toml_edit::value(name);
            std::fs::write(&path, document.to_string()).unwrap();
            let unsigned = std::fs::read(&path).unwrap();
            let (wrong, _, _) = seed_material([0x52; 32]);
            {
                let _wrong = EnvGuard::set(var.clone(), &wrong);
                assert_eq!(
                    run_with_dependencies(&args(&path, &var), |_| Ok(profile.clone()), || Ok(()))
                        .await,
                    1
                );
                assert_eq!(std::fs::read(&path).unwrap(), unsigned);
            }
            let _secret = EnvGuard::set(var.clone(), &secret);
            render::take_rendered_for_test();
            assert_eq!(
                run_with_dependencies(&args(&path, &var), |_| Ok(profile.clone()), || Ok(())).await,
                0
            );
            let signed = render::take_rendered_for_test().remove(0)["data"].clone();
            let pin_signed = stellar_agent_core::policy::v1::verified::read_pin_without_creating(
                &window, &profile,
            )
            .unwrap();
            let stellar_agent_core::policy::pin::PinState::Present(advanced) = &pin_signed else {
                panic!("missing pin");
            };
            assert_eq!(advanced.sequence(), signed["sequence"].as_i64().unwrap());
            assert_eq!(
                to_hex(&advanced.digest()),
                signed["digest"].as_str().unwrap()
            );
            let error =
                build_v1_policy_engine("pay", &profile.policy.engine, &profile, PROFILE_NAME)
                    .err()
                    .unwrap();
            assert_eq!(error.code(), "policy.engine_selection_unsigned");
            assert!(error.to_string().contains("engine selection"));
            let error = WalletServer::new_with_policy_dir_for_test(profile.clone(), &directory)
                .err()
                .unwrap();
            assert!(
                error
                    .to_string()
                    .contains("policy.engine_selection_unsigned")
            );
            assert_eq!(
                stellar_agent_core::policy::v1::verified::read_pin_without_creating(
                    &window, &profile
                )
                .unwrap(),
                pin_signed
            );
            profile.policy.engine = kind;
            build_v1_policy_engine("pay", &kind, &profile, PROFILE_NAME).unwrap();
            WalletServer::new_with_policy_dir_for_test(profile.clone(), &directory).unwrap();
            assert!(!std::fs::read_to_string(&path).unwrap().contains(&secret));
            let pin = stellar_agent_core::policy::v1::verified::read_pin_without_creating(
                &window, &profile,
            )
            .unwrap();
            let stellar_agent_core::policy::pin::PinState::Present(pin) = pin else {
                panic!("missing pin");
            };
            let stellar_agent_core::policy::pin::PinState::Present(before) = pin_before else {
                panic!("missing first pin");
            };
            assert!(pin.sequence() > before.sequence());
        }
    }

    /// A re-sign advances the installation's pin to the new sequence and
    /// digest. Another process that restores the earlier signed file then
    /// gets a refusal from every load: the CLI engine, an MCP start, and a
    /// verified load in either pin mode. The pin stays at the re-sign.
    #[tokio::test]
    #[serial]
    async fn a_resign_advances_the_pin_and_a_restored_older_policy_refuses() {
        use crate::commands::policy_engine::build_v1_policy_engine;
        use stellar_agent_core::policy::{
            PolicyError,
            pin::PinState,
            v1::{
                PolicyStateStore,
                verified::{
                    OwnerKeySource, PinMode, PolicyLoad, load_verified_policy,
                    read_pin_without_creating,
                },
            },
        };
        use stellar_agent_mcp::server::WalletServer;
        keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let (secret, public, _) = seed_material([0x61; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &public);
        let var = unique_var("RESIGN_PIN");
        let _secret = EnvGuard::set(var.clone(), &secret);
        let profile = profile_for(PROFILE_NAME);
        let directory = default_policy_dir().unwrap();
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("{PROFILE_NAME}.toml"));
        let window =
            stellar_agent_core::profile::schema::default_policy_window_state_path_for(PROFILE_NAME);
        std::fs::write(
            &path,
            policy_body(PROFILE_NAME).replace("version = 1", "version = 2\nsequence = 1"),
        )
        .unwrap();
        let sign = async || {
            render::take_rendered_for_test();
            assert_eq!(
                run_with_dependencies(&args(&path, &var), |_| Ok(profile.clone()), || Ok(())).await,
                0
            );
            render::take_rendered_for_test().remove(0)["data"].clone()
        };
        let pinned = || match read_pin_without_creating(&window, &profile).unwrap() {
            PinState::Present(pin) => (pin.sequence(), to_hex(&pin.digest())),
            PinState::Absent => panic!("missing pin"),
        };
        sign().await;
        build_v1_policy_engine("pay", &profile.policy.engine, &profile, PROFILE_NAME).unwrap();
        assert_eq!(pinned().0, 2);
        let earlier = std::fs::read(&path).unwrap();

        let resigned = sign().await;
        assert_eq!(resigned["sequence"], 3);
        let digest = resigned["digest"].as_str().unwrap().to_owned();
        assert_eq!(pinned(), (3, digest.clone()));

        std::fs::write(&path, &earlier).unwrap();
        let error = build_v1_policy_engine("pay", &profile.policy.engine, &profile, PROFILE_NAME)
            .err()
            .unwrap();
        assert_eq!(error.code(), "policy.engine_unavailable");
        assert!(
            error.to_string().contains("policy.sequence_rollback"),
            "{error}"
        );
        let error = WalletServer::new_with_policy_dir_for_test(profile.clone(), &directory)
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("policy.sequence_rollback"),
            "{error}"
        );
        for mode in [PinMode::CompareOnly, PinMode::Advance] {
            let refusal = load_verified_policy(
                &PolicyLoad {
                    path: &path,
                    profile: &profile,
                    profile_name: PROFILE_NAME,
                    owner_pubkey: &public,
                    owner_source: OwnerKeySource::Keyring,
                    window_path: &window,
                },
                PolicyStateStore::new(),
                mode,
            )
            .err();
            assert!(
                matches!(refusal, Some(PolicyError::SequenceRollback)),
                "{mode:?}"
            );
        }
        assert_eq!(pinned(), (3, digest));
    }

    /// The pin lives in the keyring, so a process that moves the window-state
    /// directory away during a re-sign does not hide it. The re-sign advances
    /// the pin, and once that process restores the directory and the earlier
    /// signed file, every load refuses.
    #[tokio::test]
    #[serial]
    async fn a_resign_with_the_state_directory_moved_still_advances_the_pin() {
        use crate::commands::policy_engine::build_v1_policy_engine;
        use stellar_agent_core::policy::{
            PolicyError,
            pin::PinState,
            v1::{
                PolicyStateStore,
                verified::{
                    OwnerKeySource, PinMode, PolicyLoad, load_verified_policy,
                    read_pin_without_creating,
                },
            },
        };
        use stellar_agent_mcp::server::WalletServer;
        keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let (secret, public, _) = seed_material([0x62; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &public);
        let var = unique_var("MOVED_STATE");
        let _secret = EnvGuard::set(var.clone(), &secret);
        let profile = profile_for(PROFILE_NAME);
        let directory = default_policy_dir().unwrap();
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("{PROFILE_NAME}.toml"));
        let window =
            stellar_agent_core::profile::schema::default_policy_window_state_path_for(PROFILE_NAME);
        let state = window.parent().unwrap().to_path_buf();
        let moved = state.with_file_name("moved-policy-state");
        std::fs::write(
            &path,
            policy_body(PROFILE_NAME).replace("version = 1", "version = 2\nsequence = 1"),
        )
        .unwrap();
        let sign = async || {
            render::take_rendered_for_test();
            let status =
                run_with_dependencies(&args(&path, &var), |_| Ok(profile.clone()), || Ok(())).await;
            let output = render::take_rendered_for_test().remove(0);
            assert_eq!(status, 0, "{output}");
            output["data"].clone()
        };
        let pinned = || match read_pin_without_creating(&window, &profile).unwrap() {
            PinState::Present(pin) => (pin.sequence(), to_hex(&pin.digest())),
            PinState::Absent => panic!("missing pin"),
        };
        sign().await;
        build_v1_policy_engine("pay", &profile.policy.engine, &profile, PROFILE_NAME).unwrap();
        assert_eq!(pinned().0, 2);
        let earlier = std::fs::read(&path).unwrap();

        std::fs::rename(&state, &moved).unwrap();
        let resigned = sign().await;
        assert_eq!(resigned["sequence"], 3);
        let digest = resigned["digest"].as_str().unwrap().to_owned();
        assert_eq!(pinned(), (3, digest.clone()));

        std::fs::remove_dir_all(&state).unwrap();
        std::fs::rename(&moved, &state).unwrap();
        std::fs::write(&path, &earlier).unwrap();
        let error = build_v1_policy_engine("pay", &profile.policy.engine, &profile, PROFILE_NAME)
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("policy.sequence_rollback"),
            "{error}"
        );
        let error = WalletServer::new_with_policy_dir_for_test(profile.clone(), &directory)
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("policy.sequence_rollback"),
            "{error}"
        );
        for mode in [PinMode::CompareOnly, PinMode::Advance] {
            let refusal = load_verified_policy(
                &PolicyLoad {
                    path: &path,
                    profile: &profile,
                    profile_name: PROFILE_NAME,
                    owner_pubkey: &public,
                    owner_source: OwnerKeySource::Keyring,
                    window_path: &window,
                },
                PolicyStateStore::new(),
                mode,
            )
            .err();
            assert!(
                matches!(refusal, Some(PolicyError::SequenceRollback)),
                "{mode:?}: {refusal:?}"
            );
        }
        assert_eq!(pinned(), (3, digest));
    }

    /// Asserts that every load of the installed policy at `path` refuses as a
    /// rollback: the CLI engine, an MCP start in `directory`, and a verified
    /// load in either pin mode under `owner`.
    fn assert_every_load_refuses(
        profile: &Profile,
        path: &std::path::Path,
        directory: &std::path::Path,
        owner: &[u8; 32],
    ) {
        use crate::commands::policy_engine::build_v1_policy_engine;
        use stellar_agent_core::policy::v1::{
            PolicyStateStore,
            verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
        };
        let window =
            stellar_agent_core::profile::schema::default_policy_window_state_path_for(PROFILE_NAME);
        let error = build_v1_policy_engine("pay", &profile.policy.engine, profile, PROFILE_NAME)
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("policy.sequence_rollback"),
            "{error}"
        );
        let error = stellar_agent_mcp::server::WalletServer::new_with_policy_dir_for_test(
            profile.clone(),
            directory,
        )
        .err()
        .unwrap();
        assert!(
            error.to_string().contains("policy.sequence_rollback"),
            "{error}"
        );
        for mode in [PinMode::CompareOnly, PinMode::Advance] {
            let refusal = load_verified_policy(
                &PolicyLoad {
                    path,
                    profile,
                    profile_name: PROFILE_NAME,
                    owner_pubkey: owner,
                    owner_source: OwnerKeySource::Keyring,
                    window_path: &window,
                },
                PolicyStateStore::new(),
                mode,
            )
            .err();
            assert!(
                matches!(refusal, Some(PolicyError::SequenceRollback)),
                "{mode:?}: {refusal:?}"
            );
        }
    }

    /// A process that moves the window-state directory away after
    /// `prepare_policy` read the pin and before the publication, here while
    /// the seed is read, does not hide the pin: the publication reads the
    /// keyring entry, recreates the directory and its lock file, and advances
    /// the pin. Once the directory and the earlier file are restored, every
    /// load refuses.
    #[tokio::test]
    #[serial]
    async fn a_resign_with_the_state_directory_moved_before_the_publication_advances_the_pin() {
        use crate::commands::policy_engine::build_v1_policy_engine;
        use stellar_agent_core::policy::{pin::PinState, v1::verified::read_pin_without_creating};
        keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let (secret, public, _) = seed_material([0x66; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &public);
        let var = unique_var("MOVED_AT_SEED");
        let _secret = EnvGuard::set(var.clone(), &secret);
        let profile = profile_for(PROFILE_NAME);
        let directory = default_policy_dir().unwrap();
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("{PROFILE_NAME}.toml"));
        let window =
            stellar_agent_core::profile::schema::default_policy_window_state_path_for(PROFILE_NAME);
        let state = window.parent().unwrap().to_path_buf();
        let moved = state.with_file_name("moved-policy-state");
        std::fs::write(
            &path,
            policy_body(PROFILE_NAME).replace("version = 1", "version = 2\nsequence = 1"),
        )
        .unwrap();
        let sign = async || {
            render::take_rendered_for_test();
            let status =
                run_with_dependencies(&args(&path, &var), |_| Ok(profile.clone()), || Ok(())).await;
            let output = render::take_rendered_for_test().remove(0);
            assert_eq!(status, 0, "{output}");
            output["data"].clone()
        };
        let pinned = || match read_pin_without_creating(&window, &profile).unwrap() {
            PinState::Present(pin) => (pin.sequence(), to_hex(&pin.digest())),
            PinState::Absent => panic!("missing pin"),
        };
        sign().await;
        build_v1_policy_engine("pay", &profile.policy.engine, &profile, PROFILE_NAME).unwrap();
        assert_eq!(pinned().0, 2);
        let earlier = std::fs::read(&path).unwrap();

        let (from, to) = (state.clone(), moved.clone());
        ON_SEED_READ.set(Some(Box::new(move || std::fs::rename(from, to).unwrap())));
        let resigned = sign().await;
        assert!(ON_SEED_READ.take().is_none(), "the seed was read");
        assert!(moved.exists(), "the directory moved during the signing");
        assert_eq!(resigned["sequence"], 3);
        let digest = resigned["digest"].as_str().unwrap().to_owned();
        assert_eq!(pinned(), (3, digest.clone()));

        std::fs::remove_dir_all(&state).unwrap();
        std::fs::rename(&moved, &state).unwrap();
        std::fs::write(&path, &earlier).unwrap();
        assert_every_load_refuses(&profile, &path, &directory, &public);
        assert_eq!(pinned(), (3, digest));
    }

    /// A pin that another signer moves after `prepare_policy` assigned
    /// sequence 3 and before the publication, here while the seed is read,
    /// refuses the publication: past the assigned sequence with
    /// `policy.sequence_rollback`, to it with another body with
    /// `policy.sequence_fork`. No file is written and the moved pin stays.
    #[tokio::test]
    #[serial]
    async fn a_pin_moved_while_the_seed_is_read_refuses_the_publication() {
        use stellar_agent_core::policy::{
            pin::{self, Pin, PinScope, PinState},
            state_lock::WindowStoreLock,
            v1::verified::read_pin_without_creating,
        };
        for (moved_to, code) in [(5, "policy.sequence_rollback"), (3, "policy.sequence_fork")] {
            keyring_mock::install().unwrap();
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let (secret, public, _) = seed_material([0x68; 32]);
            enroll_owner_pubkey(PROFILE_NAME, &public);
            let var = unique_var("PIN_AT_SEED");
            let _secret = EnvGuard::set(var.clone(), &secret);
            let profile = profile_for(PROFILE_NAME);
            let directory = default_policy_dir().unwrap();
            std::fs::create_dir_all(&directory).unwrap();
            let path = directory.join(format!("{PROFILE_NAME}.toml"));
            let window = stellar_agent_core::profile::schema::default_policy_window_state_path_for(
                PROFILE_NAME,
            );
            std::fs::write(
                &path,
                policy_body(PROFILE_NAME).replace("version = 1", "version = 2\nsequence = 1"),
            )
            .unwrap();
            let sign = async || {
                render::take_rendered_for_test();
                let status =
                    run_with_dependencies(&args(&path, &var), |_| Ok(profile.clone()), || Ok(()))
                        .await;
                (status, render::take_rendered_for_test().remove(0))
            };
            let pinned = || match read_pin_without_creating(&window, &profile).unwrap() {
                PinState::Present(pin) => (pin.sequence(), pin.digest()),
                PinState::Absent => panic!("missing pin"),
            };
            assert_eq!(sign().await.0, 0);
            crate::commands::policy_engine::build_v1_policy_engine(
                "pay",
                &profile.policy.engine,
                &profile,
                PROFILE_NAME,
            )
            .unwrap();
            assert_eq!(pinned().0, 2);
            let installed = std::fs::read(&path).unwrap();

            let (writer_profile, writer_window) = (profile.clone(), window.clone());
            ON_SEED_READ.set(Some(Box::new(move || {
                let lock = WindowStoreLock::acquire_for(
                    &writer_window,
                    &writer_profile.policy_window_state_key_id,
                )
                .unwrap();
                pin::write_for_test(
                    &lock,
                    &PinScope::for_profile(&writer_window, &writer_profile),
                    &Pin::new(moved_to, [3; 32], public).unwrap(),
                )
                .unwrap();
            })));
            let (status, output) = sign().await;
            assert!(ON_SEED_READ.take().is_none(), "{code}: the seed was read");
            assert_eq!(status, 1, "{code}: {output}");
            assert_eq!(output["error"]["code"], code, "{output}");
            let message = output["error"]["message"].as_str().unwrap();
            assert!(
                message.contains(&path.display().to_string())
                    && message.contains("No file was written."),
                "{message}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), installed, "{code}");
            assert_eq!(pinned(), (moved_to, [3; 32]), "{code}");
        }
    }

    /// A reader that holds the policy-state lock across a re-sign lets the
    /// pin read before the seed proceed and refuses the publication, which
    /// takes the lock exclusively, with `policy.state_lock_busy`. No file is
    /// written and the pin stays; once the reader releases, a re-sign
    /// publishes.
    #[tokio::test]
    #[serial]
    async fn a_reader_holding_the_state_lock_refuses_the_publication() {
        use stellar_agent_core::policy::{
            pin::PinState, state_lock::WindowStoreReadLock, v1::verified::read_pin_without_creating,
        };
        keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let (secret, public, _) = seed_material([0x69; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &public);
        let var = unique_var("READER_LOCK");
        let _secret = EnvGuard::set(var.clone(), &secret);
        let profile = profile_for(PROFILE_NAME);
        let directory = default_policy_dir().unwrap();
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("{PROFILE_NAME}.toml"));
        let window =
            stellar_agent_core::profile::schema::default_policy_window_state_path_for(PROFILE_NAME);
        std::fs::write(
            &path,
            policy_body(PROFILE_NAME).replace("version = 1", "version = 2\nsequence = 1"),
        )
        .unwrap();
        let sign = async || {
            render::take_rendered_for_test();
            let status =
                run_with_dependencies(&args(&path, &var), |_| Ok(profile.clone()), || Ok(())).await;
            (status, render::take_rendered_for_test().remove(0))
        };
        let pinned = || match read_pin_without_creating(&window, &profile).unwrap() {
            PinState::Present(pin) => (pin.sequence(), pin.digest()),
            PinState::Absent => panic!("missing pin"),
        };
        assert_eq!(sign().await.0, 0);
        crate::commands::policy_engine::build_v1_policy_engine(
            "pay",
            &profile.policy.engine,
            &profile,
            PROFILE_NAME,
        )
        .unwrap();
        let before = pinned();
        assert_eq!(before.0, 2);
        let installed = std::fs::read(&path).unwrap();

        let reader = WindowStoreReadLock::acquire_for_with_retry(
            &window,
            &profile.policy_window_state_key_id,
        )
        .unwrap();
        ON_SEED_READ.set(Some(Box::new(|| ())));
        let (status, output) = sign().await;
        assert!(ON_SEED_READ.take().is_none(), "the seed was read");
        assert_eq!(status, 1, "{output}");
        assert_eq!(
            output["error"]["code"], "policy.state_lock_busy",
            "{output}"
        );
        assert!(
            output["error"]["message"]
                .as_str()
                .unwrap()
                .contains("No file was written."),
            "{output}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), installed);
        assert_eq!(pinned(), before);

        drop(reader);
        let (status, output) = sign().await;
        assert_eq!(status, 0, "{output}");
        assert_eq!(output["data"]["sequence"], 3);
        assert_eq!(pinned().0, 3);
    }

    /// A writer that holds the policy-state lock across a re-sign refuses
    /// the pin read before the seed with `policy.state_lock_busy`. The seed
    /// is not read, no file is written, and the pin stays; once the writer
    /// releases, a re-sign publishes.
    #[tokio::test]
    #[serial]
    async fn a_writer_holding_the_state_lock_refuses_the_pin_read() {
        use stellar_agent_core::policy::{
            pin::PinState, state_lock::WindowStoreLock, v1::verified::read_pin_without_creating,
        };
        keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let (secret, public, _) = seed_material([0x6a; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &public);
        let var = unique_var("WRITER_LOCK");
        let _secret = EnvGuard::set(var.clone(), &secret);
        let profile = profile_for(PROFILE_NAME);
        let directory = default_policy_dir().unwrap();
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("{PROFILE_NAME}.toml"));
        let window =
            stellar_agent_core::profile::schema::default_policy_window_state_path_for(PROFILE_NAME);
        std::fs::write(
            &path,
            policy_body(PROFILE_NAME).replace("version = 1", "version = 2\nsequence = 1"),
        )
        .unwrap();
        let sign = async || {
            render::take_rendered_for_test();
            let status =
                run_with_dependencies(&args(&path, &var), |_| Ok(profile.clone()), || Ok(())).await;
            (status, render::take_rendered_for_test().remove(0))
        };
        let pinned = || match read_pin_without_creating(&window, &profile).unwrap() {
            PinState::Present(pin) => (pin.sequence(), pin.digest()),
            PinState::Absent => panic!("missing pin"),
        };
        assert_eq!(sign().await.0, 0);
        crate::commands::policy_engine::build_v1_policy_engine(
            "pay",
            &profile.policy.engine,
            &profile,
            PROFILE_NAME,
        )
        .unwrap();
        let before = pinned();
        assert_eq!(before.0, 2);
        let installed = std::fs::read(&path).unwrap();

        let writer =
            WindowStoreLock::acquire_for(&window, &profile.policy_window_state_key_id).unwrap();
        let (status, output) = {
            let _trap = SecretTrapGuard::arm();
            sign().await
        };
        assert_eq!(status, 1, "{output}");
        assert_eq!(
            output["error"]["code"], "policy.state_lock_busy",
            "{output}"
        );
        let message = output["error"]["message"].as_str().unwrap();
        assert!(
            message.starts_with(&format!(
                "could not read the installation's policy pin for policy file {} (",
                path.display()
            )),
            "{message}"
        );
        assert!(message.ends_with("No file was written."), "{message}");
        assert_eq!(std::fs::read(&path).unwrap(), installed);
        drop(writer);
        assert_eq!(pinned(), before);

        let (status, output) = sign().await;
        assert_eq!(status, 0, "{output}");
        assert_eq!(output["data"]["sequence"], 3);
        assert_eq!(pinned().0, 3);
    }

    /// A plain re-sign whose replacement fails after the pin advanced leaves
    /// the pin on the signed body over the earlier file, so every load
    /// refuses. The refusal names the recovery, the same command again,
    /// which signs the next sequence and loads.
    #[tokio::test]
    #[serial]
    async fn a_resign_whose_replacement_failed_completes_when_run_again() {
        use crate::commands::policy_engine::build_v1_policy_engine;
        use stellar_agent_core::policy::{pin::PinState, v1::verified::read_pin_without_creating};
        keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let (secret, public, _) = seed_material([0x67; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &public);
        let var = unique_var("RESIGN_REPLACE");
        let _secret = EnvGuard::set(var.clone(), &secret);
        let profile = profile_for(PROFILE_NAME);
        let directory = default_policy_dir().unwrap();
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("{PROFILE_NAME}.toml"));
        let window =
            stellar_agent_core::profile::schema::default_policy_window_state_path_for(PROFILE_NAME);
        std::fs::write(
            &path,
            policy_body(PROFILE_NAME).replace("version = 1", "version = 2\nsequence = 1"),
        )
        .unwrap();
        let sign = async || {
            render::take_rendered_for_test();
            let status =
                run_with_dependencies(&args(&path, &var), |_| Ok(profile.clone()), || Ok(())).await;
            (status, render::take_rendered_for_test().remove(0))
        };
        let pinned = || match read_pin_without_creating(&window, &profile).unwrap() {
            PinState::Present(pin) => pin.sequence(),
            PinState::Absent => panic!("missing pin"),
        };
        assert_eq!(sign().await.0, 0);
        build_v1_policy_engine("pay", &profile.policy.engine, &profile, PROFILE_NAME).unwrap();
        assert_eq!(pinned(), 2);
        let installed = std::fs::read_to_string(&path).unwrap();

        tests::FAIL_REPLACE.set(true);
        let (status, output) = sign().await;
        tests::FAIL_REPLACE.set(false);
        assert_eq!(status, 1, "{output}");
        assert_eq!(
            output["error"]["code"],
            "sign_policy.policy_file_write_failed"
        );
        let message = output["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("every load refuses the earlier file")
                && message.contains("run this command again"),
            "{message}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), installed);
        assert_eq!(pinned(), 3);
        assert_every_load_refuses(&profile, &path, &directory, &public);

        let (status, output) = sign().await;
        assert_eq!(status, 0, "{output}");
        assert_eq!(output["data"]["sequence"], 4);
        assert_eq!(output["data"]["previous_sequence"], 3);
        assert_eq!(pinned(), 4);
        build_v1_policy_engine("pay", &profile.policy.engine, &profile, PROFILE_NAME).unwrap();
    }

    /// A `--file` signature of a copy outside the installed path advances
    /// the installation's pin, so the installed policy refuses every load
    /// until the signed file is installed; then it loads.
    #[tokio::test]
    #[serial]
    async fn a_file_signature_elsewhere_refuses_the_installed_policy_until_installed() {
        use crate::commands::policy_engine::build_v1_policy_engine;
        use stellar_agent_core::policy::{pin::PinState, v1::verified::read_pin_without_creating};
        keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let (secret, public, _) = seed_material([0x68; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &public);
        let var = unique_var("FILE_ELSEWHERE");
        let _secret = EnvGuard::set(var.clone(), &secret);
        let profile = profile_for(PROFILE_NAME);
        let directory = default_policy_dir().unwrap();
        std::fs::create_dir_all(&directory).unwrap();
        let installed = directory.join(format!("{PROFILE_NAME}.toml"));
        let window =
            stellar_agent_core::profile::schema::default_policy_window_state_path_for(PROFILE_NAME);
        std::fs::write(
            &installed,
            policy_body(PROFILE_NAME).replace("version = 1", "version = 2\nsequence = 1"),
        )
        .unwrap();
        let sign = async |path: &std::path::Path| {
            render::take_rendered_for_test();
            let status =
                run_with_dependencies(&args(path, &var), |_| Ok(profile.clone()), || Ok(())).await;
            let output = render::take_rendered_for_test().remove(0);
            assert_eq!(status, 0, "{output}");
            output["data"].clone()
        };
        let pinned = || match read_pin_without_creating(&window, &profile).unwrap() {
            PinState::Present(pin) => (pin.sequence(), to_hex(&pin.digest())),
            PinState::Absent => panic!("missing pin"),
        };
        sign(&installed).await;
        build_v1_policy_engine("pay", &profile.policy.engine, &profile, PROFILE_NAME).unwrap();
        assert_eq!(pinned().0, 2);
        let before = std::fs::read_to_string(&installed).unwrap();

        let elsewhere = home.path().join("review-copy.toml");
        std::fs::write(&elsewhere, &before).unwrap();
        let signed = sign(&elsewhere).await;
        assert_eq!(signed["sequence"], 3);
        assert_eq!(pinned(), (3, signed["digest"].as_str().unwrap().to_owned()));
        assert_eq!(std::fs::read_to_string(&installed).unwrap(), before);
        assert_every_load_refuses(&profile, &installed, &directory, &public);

        std::fs::copy(&elsewhere, &installed).unwrap();
        build_v1_policy_engine("pay", &profile.policy.engine, &profile, PROFILE_NAME).unwrap();
        stellar_agent_mcp::server::WalletServer::new_with_policy_dir_for_test(
            profile.clone(),
            &directory,
        )
        .unwrap();
        assert_eq!(pinned().0, 3);
    }

    /// An owner rotation whose file replacement fails after the pin advanced
    /// leaves a pin that names the new owner over the earlier file, so every
    /// load refuses. The refusal names the recovery: the same command again.
    /// That retry signs the next sequence, and the documented enrollment of
    /// the new owner then loads it.
    #[tokio::test]
    #[serial]
    async fn a_rotation_whose_replacement_failed_completes_when_run_again() {
        use crate::commands::policy_engine::build_v1_policy_engine;
        use stellar_agent_core::policy::{
            PolicyError,
            pin::PinState,
            v1::{
                PolicyStateStore,
                verified::{
                    OwnerKeySource, PinMode, PolicyLoad, check_owner_enrollment,
                    load_verified_policy, read_pin_without_creating,
                },
            },
        };
        keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let (previous_secret, previous_public, _) = seed_material([0x64; 32]);
        let (new_secret, new_public, _) = seed_material([0x65; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &previous_public);
        let previous_var = unique_var("ROTATION_PREVIOUS");
        let new_var = unique_var("ROTATION_NEW");
        let _previous = EnvGuard::set(previous_var.clone(), &previous_secret);
        let _new = EnvGuard::set(new_var.clone(), &new_secret);
        let profile = profile_for(PROFILE_NAME);
        let directory = default_policy_dir().unwrap();
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("{PROFILE_NAME}.toml"));
        let window =
            stellar_agent_core::profile::schema::default_policy_window_state_path_for(PROFILE_NAME);
        std::fs::write(
            &path,
            policy_body(PROFILE_NAME).replace("version = 1", "version = 2\nsequence = 1"),
        )
        .unwrap();
        render::take_rendered_for_test();
        assert_eq!(
            run_with_dependencies(
                &args(&path, &previous_var),
                |_| Ok(profile.clone()),
                || { Ok(()) }
            )
            .await,
            0
        );
        build_v1_policy_engine("pay", &profile.policy.engine, &profile, PROFILE_NAME).unwrap();
        let installed = std::fs::read_to_string(&path).unwrap();
        let pinned = || match read_pin_without_creating(&window, &profile).unwrap() {
            PinState::Present(pin) => (pin.sequence(), pin.owner()),
            PinState::Absent => panic!("missing pin"),
        };
        assert_eq!(pinned(), (2, previous_public));
        let load = |owner: &[u8; 32]| {
            load_verified_policy(
                &PolicyLoad {
                    path: &path,
                    profile: &profile,
                    profile_name: PROFILE_NAME,
                    owner_pubkey: owner,
                    owner_source: OwnerKeySource::Keyring,
                    window_path: &window,
                },
                PolicyStateStore::new(),
                PinMode::CompareOnly,
            )
        };

        let mut rotation = args(&path, &new_var);
        rotation.previous_owner_secret_env = Some(previous_var.clone());
        tests::FAIL_REPLACE.set(true);
        render::take_rendered_for_test();
        let status = run_with_dependencies(&rotation, |_| Ok(profile.clone()), || Ok(())).await;
        tests::FAIL_REPLACE.set(false);
        let output = render::take_rendered_for_test().remove(0);
        assert_eq!(status, 1, "{output}");
        assert_eq!(
            output["error"]["code"],
            "sign_policy.policy_file_write_failed"
        );
        let message = output["error"]["message"].as_str().unwrap();
        assert!(message.contains("run this command again"), "{message}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), installed);
        assert_eq!(pinned(), (3, new_public));
        assert!(
            matches!(load(&previous_public), Err(PolicyError::SequenceRollback)),
            "the earlier file refuses"
        );

        render::take_rendered_for_test();
        let status = run_with_dependencies(&rotation, |_| Ok(profile.clone()), || Ok(())).await;
        let output = render::take_rendered_for_test().remove(0);
        assert_eq!(status, 0, "{output}");
        assert_eq!(output["data"]["sequence"], 4);
        assert_eq!(pinned(), (4, new_public));
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("[owner_rotation]")
        );

        // The documented next step enrolls the new owner, which the pin names.
        let PinState::Present(pin) = read_pin_without_creating(&window, &profile).unwrap() else {
            panic!("missing pin");
        };
        check_owner_enrollment(
            &PolicyLoad {
                path: &path,
                profile: &profile,
                profile_name: PROFILE_NAME,
                owner_pubkey: &new_public,
                owner_source: OwnerKeySource::Keyring,
                window_path: &window,
            },
            &pin,
        )
        .unwrap();
        enroll_owner_pubkey(PROFILE_NAME, &new_public);
        assert_eq!(load(&new_public).unwrap().sequence(), 4);
        build_v1_policy_engine("pay", &profile.policy.engine, &profile, PROFILE_NAME).unwrap();
    }

    /// A version 1 body carries no sequence, so its signature cannot advance
    /// a present pin, and a restored earlier version 2 file would still load.
    /// Signing it refuses before the seed is read and writes neither the file
    /// nor the pin.
    #[tokio::test]
    #[serial]
    async fn a_v1_signature_over_a_present_pin_refuses_without_writing() {
        use crate::commands::policy_engine::build_v1_policy_engine;
        use stellar_agent_core::policy::{pin::PinState, v1::verified::read_pin_without_creating};
        keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let (secret, public, _) = seed_material([0x63; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &public);
        let var = unique_var("V1_OVER_PIN");
        let _secret = EnvGuard::set(var.clone(), &secret);
        let profile = profile_for(PROFILE_NAME);
        let directory = default_policy_dir().unwrap();
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("{PROFILE_NAME}.toml"));
        let window =
            stellar_agent_core::profile::schema::default_policy_window_state_path_for(PROFILE_NAME);
        std::fs::write(
            &path,
            policy_body(PROFILE_NAME).replace("version = 1", "version = 2\nsequence = 1"),
        )
        .unwrap();
        render::take_rendered_for_test();
        assert_eq!(
            run_with_dependencies(&args(&path, &var), |_| Ok(profile.clone()), || Ok(())).await,
            0
        );
        build_v1_policy_engine("pay", &profile.policy.engine, &profile, PROFILE_NAME).unwrap();
        let pin = read_pin_without_creating(&window, &profile).unwrap();
        assert!(matches!(&pin, PinState::Present(pin) if pin.sequence() == 2));

        let v1 = policy_body(PROFILE_NAME);
        std::fs::write(&path, &v1).unwrap();
        render::take_rendered_for_test();
        let status = {
            let _trap = SecretTrapGuard::arm();
            run_with_dependencies(&args(&path, &var), |_| Ok(profile.clone()), || Ok(())).await
        };
        assert_eq!(status, 1);
        let output = render::take_rendered_for_test().remove(0);
        assert_eq!(
            output["error"]["code"], "policy.sequence_rollback",
            "{output}"
        );
        let message = output["error"]["message"].as_str().unwrap();
        assert!(message.contains("version = 2"), "{message}");
        assert!(message.ends_with("No file was written."), "{message}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), v1);
        assert_eq!(read_pin_without_creating(&window, &profile).unwrap(), pin);
    }

    /// Owner-key absence keeps the outward not-enrolled contract.
    #[test]
    #[serial]
    fn read_owner_pubkey_reports_not_enrolled_on_absence() {
        keyring_mock::install().expect("mock store");
        let coord = KeyringEntryRef::default_owner_key("sign-policy-owner-absent-test");
        let err = read_owner_pubkey(&coord).unwrap_err().message();
        assert!(
            err.contains("no owner key is enrolled"),
            "absence must keep the not-enrolled message, got: {err}"
        );
    }

    /// A non-interactive Windows session is NOT misreported as a missing
    /// enrolment: the classified `auth.keyring_interactive_session_required`
    /// code is surfaced in the refusal message.
    #[test]
    #[serial]
    fn read_owner_pubkey_surfaces_interactive_session_required() {
        keyring_mock::install().expect("mock store");
        let coord = KeyringEntryRef::default_owner_key("sign-policy-owner-no-logon-test");
        keyring_mock::inject_no_logon_session(&coord.service, &coord.account).unwrap();
        let err = read_owner_pubkey(&coord).unwrap_err().message();
        assert!(
            err.contains("auth.keyring_interactive_session_required"),
            "a non-interactive session must surface the classified code, got: {err}"
        );
        assert!(
            !err.contains("no owner key is enrolled"),
            "an environmental failure must not be misreported as not-enrolled, got: {err}"
        );
    }

    /// An unset seed variable, a seed variable without a valid S-strkey, an
    /// unreadable `--file` path and an owner-key service without the owner
    /// prefix refuse by the flag or the field, and no refusal repeats the
    /// refused value.
    #[tokio::test]
    #[serial]
    async fn sign_policy_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };

        keyring_mock::install().expect("mock store");
        let (_s_strkey, pk, _owner_g) = seed_material([0x12u8; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &pk);
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let path = dir.path().join("policy.toml");
        std::fs::write(&path, policy_body(PROFILE_NAME)).unwrap();
        let unset_var = format!("{CREDENTIAL_MARKER}_{}", std::process::id());
        let invalid_var = format!("{CREDENTIAL_MARKER}_INVALID_{}", std::process::id());
        let _invalid = EnvGuard::set(invalid_var.clone(), CREDENTIAL_MARKER);
        let missing = dir.path().join(format!("{CREDENTIAL_MARKER}.toml"));
        let cases = [
            (
                args(&path, &unset_var),
                "sign_policy.invalid_owner_seed",
                "--secret-env or --previous-owner-secret-env names an environment variable \
                 that is not set",
            ),
            (
                args(&path, &invalid_var),
                "sign_policy.invalid_owner_seed",
                "--secret-env or --previous-owner-secret-env names an environment variable \
                 that does not hold a valid S-strkey",
            ),
            (
                args(&missing, &unset_var),
                "sign_policy.policy_file_unreadable",
                "",
            ),
        ];
        for (arguments, code, message) in cases {
            crate::common::render::take_rendered_for_test();
            let profile = profile_for(PROFILE_NAME);
            let status =
                run_with_dependencies(&arguments, move |_n| Ok(profile.clone()), || Ok(())).await;
            assert_eq!(status, 1, "{code}");
            let rendered = crate::common::render::take_rendered_for_test();
            assert_eq!(rendered.len(), 1, "{rendered:?}");
            assert_eq!(rendered[0]["error"]["code"], code, "{rendered:?}");
            let text = rendered[0]["error"]["message"].as_str().unwrap();
            if message.is_empty() {
                assert!(
                    text.starts_with("could not read the policy file --file names: "),
                    "{text}"
                );
            } else {
                assert_eq!(text, message);
            }
            assert_no_marker_in_text(&rendered[0].to_string(), CREDENTIAL_MARKER);
        }

        let mut profile = profile_for(PROFILE_NAME);
        profile.policy_owner_key_id = KeyringEntryRef::new(CREDENTIAL_MARKER, "default");
        let message = engine_profile_name(&profile).unwrap_err();
        assert_eq!(
            message,
            format!(
                "the profile's policy_owner_key_id.service does not start with the expected \
                 prefix '{OWNER_KEY_SERVICE_PREFIX}'; the profile was not constructed with the \
                 standard owner coordinate"
            )
        );
        assert_no_marker_in_text(&message, CREDENTIAL_MARKER);
    }

    /// The acceptance law: real sign-policy → the REAL v1 loader accepts the
    /// signed file under the enrolled owner key; tampering the body is rejected.
    #[tokio::test]
    #[serial]
    async fn sign_produces_a_file_the_real_loader_accepts_and_tamper_is_rejected() {
        keyring_mock::install().expect("mock store");
        let (s_strkey, pk, owner_g) = seed_material([0x11u8; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &pk);

        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let path = dir.path().join("policy.toml");
        std::fs::write(&path, policy_body(PROFILE_NAME)).unwrap();

        let var = unique_var("HAPPY");
        let _guard = EnvGuard::set(var.clone(), &s_strkey);

        let profile = profile_for(PROFILE_NAME);
        let code =
            run_with_dependencies(&args(&path, &var), move |_n| Ok(profile.clone()), || Ok(()))
                .await;
        assert_eq!(
            code, 0,
            "sign-policy must succeed with the enrolled owner seed"
        );

        // (d) The REAL loader accepts the signed file under the enrolled key.
        let doc = load_signed_policy(&path, PROFILE_NAME, &pk, TESTNET_PASSPHRASE)
            .expect("the signed policy must load and verify");
        assert_eq!(doc.version, 1);
        let sig = doc.signature.expect("signature must be populated");
        assert_eq!(sig.owner_id, owner_g, "owner_id must be the owner G-strkey");

        // (e) Tamper one byte of the signed body → the loader rejects it.
        let signed = std::fs::read_to_string(&path).unwrap();
        let tampered = signed.replace("stellar_balances", "stellar_pay");
        assert_ne!(signed, tampered, "tamper must actually change the body");
        let tpath = dir.path().join("tampered.toml");
        std::fs::write(&tpath, tampered).unwrap();
        let err = load_signed_policy(&tpath, PROFILE_NAME, &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::OwnerSignatureInvalid { .. }),
            "a tampered body must fail signature verification, got: {err:?}"
        );
    }

    /// (f) A signed file does not verify under a DIFFERENT owner public key.
    #[tokio::test]
    #[serial]
    async fn signed_file_rejected_under_a_wrong_owner_key() {
        keyring_mock::install().expect("mock store");
        let (s_strkey, pk, _g) = seed_material([0x22u8; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &pk);

        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let path = dir.path().join("policy.toml");
        std::fs::write(&path, policy_body(PROFILE_NAME)).unwrap();

        let var = unique_var("WRONGLOAD");
        let _guard = EnvGuard::set(var.clone(), &s_strkey);
        let profile = profile_for(PROFILE_NAME);
        let code =
            run_with_dependencies(&args(&path, &var), move |_n| Ok(profile.clone()), || Ok(()))
                .await;
        assert_eq!(code, 0);

        let (_other_s, other_pk, _other_g) = seed_material([0x33u8; 32]);
        let err =
            load_signed_policy(&path, PROFILE_NAME, &other_pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::OwnerSignatureInvalid { .. }),
            "verification under a different owner key must fail, got: {err:?}"
        );
    }

    /// A seed that does not match the enrolled owner key is refused before any
    /// write (the cross-check), so the file stays unsigned.
    #[tokio::test]
    #[serial]
    async fn wrong_seed_is_refused_and_file_is_not_written() {
        keyring_mock::install().expect("mock store");
        let (_enrolled_s, enrolled_pk, _enrolled_g) = seed_material([0x44u8; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &enrolled_pk);

        // A DIFFERENT seed than the one enrolled.
        let (wrong_s, _wrong_pk, _wrong_g) = seed_material([0x55u8; 32]);

        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let path = dir.path().join("policy.toml");
        let body = policy_body(PROFILE_NAME);
        std::fs::write(&path, &body).unwrap();

        let var = unique_var("WRONGSEED");
        let _guard = EnvGuard::set(var.clone(), &wrong_s);
        let profile = profile_for(PROFILE_NAME);
        let code =
            run_with_dependencies(&args(&path, &var), move |_n| Ok(profile.clone()), || Ok(()))
                .await;
        assert_eq!(
            code, 1,
            "a seed not matching the enrolled owner key must refuse"
        );

        // The file was left untouched — no [signature] table added.
        let after = std::fs::read_to_string(&path).unwrap();
        assert_eq!(after, body, "no file must be written on owner-key mismatch");
        assert!(!after.contains("[signature]"));
    }

    async fn owner_refusal(stored: &str, previous: bool) -> serde_json::Value {
        keyring_mock::install().unwrap();
        let coord = KeyringEntryRef::default_owner_key(PROFILE_NAME);
        KeyringEntry::new(&coord.service, &coord.account)
            .unwrap()
            .set_password(stored)
            .unwrap();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let path = dir.path().join("policy.toml");
        let body = policy_body(PROFILE_NAME);
        std::fs::write(&path, &body).unwrap();
        let (secret, _, _) = seed_material([0x55; 32]);
        let var = unique_var("OWNER_HYGIENE");
        let _guard = EnvGuard::set(var.clone(), &secret);
        let mut arguments = args(&path, &var);
        if previous {
            arguments.previous_owner_secret_env = Some(var);
        }
        render::take_rendered_for_test();
        let profile = profile_for(PROFILE_NAME);
        assert_eq!(
            run_with_dependencies(&arguments, |_| Ok(profile.clone()), || Ok(())).await,
            1
        );
        assert_eq!(std::fs::read_to_string(path).unwrap(), body);
        let mut output = render::take_rendered_for_test();
        assert_eq!(output.len(), 1);
        output.remove(0)
    }

    #[tokio::test]
    #[serial]
    async fn an_older_form_owner_entry_refuses_sign_policy() {
        use base64::Engine as _;
        let bytes = [0x44; 32];
        let older = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let output = owner_refusal(&older, false).await;
        assert_eq!(output["error"]["code"], "sign_policy.owner_key_older_form");
        let rendered = output.to_string();
        for value in [
            older,
            stellar_agent_core::profile::owner_key::encode_owner_public_key(&bytes),
            seed_material(bytes).0,
        ] {
            assert!(!rendered.contains(&value));
        }
    }

    #[tokio::test]
    #[serial]
    async fn the_mismatch_error_names_fingerprints_and_no_enrolled_key() {
        let bytes = [0x44; 32];
        let stored = stellar_agent_core::profile::owner_key::encode_owner_public_key(&bytes);
        let output = owner_refusal(&stored, false).await;
        assert_eq!(output["error"]["code"], "sign_policy.owner_key_mismatch");
        let rendered = output.to_string();
        let (_, derived, address) = seed_material([0x55; 32]);
        assert!(rendered.contains(&owner_key_fingerprint(&bytes)));
        assert!(rendered.contains(&owner_key_fingerprint(&derived)));
        assert!(rendered.contains(&address));
        assert!(!rendered.contains(&stored));
        assert!(!rendered.contains(&seed_material(bytes).0));
    }

    #[tokio::test]
    #[serial]
    async fn a_previous_owner_mismatch_without_a_pin_names_a_fingerprint() {
        let bytes = [0x44; 32];
        let stored = stellar_agent_core::profile::owner_key::encode_owner_public_key(&bytes);
        let output = owner_refusal(&stored, true).await;
        assert_eq!(output["error"]["code"], "sign_policy.owner_key_mismatch");
        let rendered = output.to_string();
        assert!(rendered.contains(&owner_key_fingerprint(&bytes)));
        assert!(!rendered.contains(&stored));
        assert!(!rendered.contains(&seed_material(bytes).0));
    }

    /// Re-signing an already-signed file succeeds without a force flag,
    /// replaces the `[signature]` table in place (no duplication), and the
    /// result still verifies. The `replaced` / `previous_owner_id` envelope
    /// fields are asserted directly in `render_with_signature_reports_replaced`.
    #[tokio::test]
    #[serial]
    async fn resign_replaces_signature_table_in_place_and_still_verifies() {
        keyring_mock::install().expect("mock store");
        let (s_strkey, pk, owner_g) = seed_material([0x11u8; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &pk);

        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let path = dir.path().join("policy.toml");
        std::fs::write(&path, policy_body(PROFILE_NAME)).unwrap();

        let var = unique_var("RESIGN");
        let _guard = EnvGuard::set(var.clone(), &s_strkey);

        // First signing.
        let profile = profile_for(PROFILE_NAME);
        let code =
            run_with_dependencies(&args(&path, &var), move |_n| Ok(profile.clone()), || Ok(()))
                .await;
        assert_eq!(code, 0);
        let first = std::fs::read_to_string(&path).unwrap();
        assert!(first.contains(&owner_g));

        // Second signing of the same file re-signs in place.
        let profile2 = profile_for(PROFILE_NAME);
        let code = run_with_dependencies(
            &args(&path, &var),
            move |_n| Ok(profile2.clone()),
            || Ok(()),
        )
        .await;
        assert_eq!(code, 0, "re-signing must succeed without a force flag");

        // Still exactly one signature table, and it still verifies.
        let resigned = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            resigned.matches("[signature]").count(),
            1,
            "re-signing must not duplicate the [signature] table"
        );
        load_signed_policy(&path, PROFILE_NAME, &pk, TESTNET_PASSPHRASE)
            .expect("re-signed file must verify");
    }

    /// Runs `sign-policy` with the enrolled owner seed on `policy.toml`
    /// holding `body`. Returns the exit code, the one rendered envelope, the
    /// file contents afterwards, the enrolled owner public key, and the
    /// directory that holds the file.
    async fn sign_file_holding(
        tag: &str,
        body: &str,
    ) -> (
        i32,
        serde_json::Value,
        String,
        [u8; 32],
        stellar_agent_test_support::sandbox::StateSandbox,
    ) {
        keyring_mock::install().expect("mock store");
        let (s_strkey, pk, _g) = seed_material([0x66u8; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &pk);
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let path = dir.path().join("policy.toml");
        std::fs::write(&path, body).unwrap();
        let var = unique_var(tag);
        let _guard = EnvGuard::set(var.clone(), &s_strkey);
        crate::common::render::take_rendered_for_test();
        let profile = profile_for(PROFILE_NAME);
        let code =
            run_with_dependencies(&args(&path, &var), move |_n| Ok(profile.clone()), || Ok(()))
                .await;
        let mut rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "one envelope per run: {rendered:?}");
        let after = std::fs::read_to_string(&path).unwrap();
        (code, rendered.remove(0), after, pk, dir)
    }

    /// A key outside the policy schema is refused before signing with the
    /// canonicalisation code, naming the key's location and the accepted keys,
    /// and the file is left byte-identical. The canonical form drops an unknown
    /// rule key, so this check is what refuses it.
    #[tokio::test]
    #[serial]
    async fn unknown_policy_key_is_refused_and_the_file_is_unchanged() {
        let body = format!(
            "{}decision_override = \"deny\"\n",
            policy_body(PROFILE_NAME)
        );
        let (code, envelope, after, _pk, dir) = sign_file_holding("UNKNOWNKEY", &body).await;
        assert_eq!(code, 1, "an unknown key must refuse: {envelope}");
        assert_eq!(
            envelope["error"]["code"], "sign_policy.canonicalization_failed",
            "{envelope}"
        );
        let path = dir.path().join("policy.toml");
        assert_eq!(
            envelope["error"]["message"],
            format!(
                "policy file {} holds a key outside the V1 policy schema (policy file parse \
                 failed: rule[0]: unknown key; a rule accepts match, criteria, decision, \
                 reason, ttl_secs, allow_opaque_signing); correct the key, then sign again. No \
                 file was written.",
                path.display()
            ),
            "the refusal must name the file, the key's location and the accepted keys, never \
             the key"
        );
        assert_eq!(after, body, "a refused file must be left byte-identical");
    }

    /// A contract transfer fee cap outside the `u32` range is a known key
    /// with a refused value: the refusal states the value rule, never an
    /// unknown key, and the file is left byte-identical.
    #[tokio::test]
    #[serial]
    async fn an_out_of_range_fee_cap_refuses_with_its_value_rule() {
        let body = format!(
            "contract_transfer_max_fee_stroops = 4294967296\n{}",
            policy_body(PROFILE_NAME)
        );
        let (code, envelope, after, _pk, _dir) = sign_file_holding("FEECAP", &body).await;
        assert_eq!(code, 1, "an out-of-range cap must refuse: {envelope}");
        let message = envelope["error"]["message"].as_str().unwrap();
        assert!(
            message
                .contains("contract_transfer_max_fee_stroops must be an integer in the u32 range"),
            "{envelope}"
        );
        assert!(
            !message.contains("outside the V1 policy schema"),
            "{envelope}"
        );
        assert_eq!(after, body, "a refused file must be left byte-identical");
    }

    /// A body the loader refuses, but that canonicalises, is refused with
    /// `sign_policy.policy_body_invalid` carrying the loader's detail, and the
    /// file is left byte-identical: an approval `ttl_secs` out of range, and a
    /// scope for another profile.
    #[tokio::test]
    #[serial]
    async fn body_the_loader_refuses_is_refused_and_the_file_is_unchanged() {
        let out_of_range_ttl = format!(
            "{}\n[[rules]]\nmatch = {{ tool = \"*\", chain = \"*\" }}\ncriteria = []\n\
             decision = \"require_approval\"\nttl_secs = 0\n",
            policy_body(PROFILE_NAME)
        );
        let other_scope = policy_body("another-profile");
        for (body, detail) in [
            (
                out_of_range_ttl.as_str(),
                "rule[1] `ttl_secs` must be between 1 and 604800",
            ),
            (
                other_scope.as_str(),
                "policy scope does not match the selected profile",
            ),
        ] {
            canonical_bytes(body).expect("the body must canonicalise");
            let (code, envelope, after, _pk, dir) = sign_file_holding("BODYINVALID", body).await;
            assert_eq!(code, 1, "{detail}: {envelope}");
            assert_eq!(
                envelope["error"]["code"], "sign_policy.policy_body_invalid",
                "{envelope}"
            );
            assert_eq!(
                envelope["error"]["message"],
                format!(
                    "the V1 policy loader refuses the body of policy file {} (policy file parse \
                     failed: {detail}); correct the policy, then sign again. No file was written.",
                    dir.path().join("policy.toml").display()
                ),
                "the refusal must name the file and carry the loader's detail"
            );
            assert_eq!(after, body, "a refused file must be left byte-identical");
        }
    }

    /// Signing does not require a valid previous signature: a signature made
    /// over an earlier body, and a malformed `[signature]` table with a bad
    /// `sig` and an extra key, are both replaced, and the result loads.
    #[tokio::test]
    #[serial]
    async fn resign_repairs_a_stale_or_malformed_previous_signature() {
        let body = policy_body(PROFILE_NAME);
        let (code, envelope, signed, pk, dir) = sign_file_holding("STALE", &body).await;
        assert_eq!(code, 0, "{envelope}");
        let edited = signed.replace("stellar_balances", "stellar_pay");
        assert_ne!(edited, signed, "the body edit must apply");
        let stale_path = dir.path().join("stale.toml");
        std::fs::write(&stale_path, &edited).unwrap();
        assert!(
            matches!(
                load_signed_policy(&stale_path, PROFILE_NAME, &pk, TESTNET_PASSPHRASE),
                Err(PolicyError::OwnerSignatureInvalid { .. })
            ),
            "the edited body must not verify under the old signature"
        );

        let malformed = format!(
            "{body}\n[signature]\nowner_id = \"GOLD\"\nsig = \"not-hex\"\nnote = \"stale\"\n"
        );
        let mut failures = Vec::new();
        for (case, previous) in [("stale", edited), ("malformed", malformed)] {
            let (code, envelope, resigned, pk, dir) =
                sign_file_holding("RESIGNOLD", &previous).await;
            if code != 0 {
                failures.push(format!("{case}: re-signing must succeed: {envelope}"));
                continue;
            }
            assert_eq!(envelope["data"]["replaced"], true, "{case}: {envelope}");
            assert!(
                !resigned.contains("note"),
                "{case}: the old table must be replaced"
            );
            let path = dir.path().join("policy.toml");
            let loaded = load_signed_policy(&path, PROFILE_NAME, &pk, TESTNET_PASSPHRASE);
            assert!(
                loaded.is_ok(),
                "{case}: the re-signed file must load: {:?}",
                loaded.err()
            );
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[tokio::test]
    #[serial]
    async fn missing_owner_key_points_at_enroll() {
        keyring_mock::install().expect("mock store");
        // No owner key enrolled.
        let (s_strkey, _pk, _g) = seed_material([0x11u8; 32]);
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let path = dir.path().join("policy.toml");
        std::fs::write(&path, policy_body(PROFILE_NAME)).unwrap();
        let var = unique_var("NOOWNER");
        let _guard = EnvGuard::set(var.clone(), &s_strkey);
        let profile = profile_for(PROFILE_NAME);
        let code =
            run_with_dependencies(&args(&path, &var), move |_n| Ok(profile.clone()), || Ok(()))
                .await;
        assert_eq!(code, 1, "missing enrolled owner key must refuse");
        // File not signed.
        assert!(
            !std::fs::read_to_string(&path)
                .unwrap()
                .contains("[signature]")
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial]
    async fn nonexistent_profile_returns_exit_1() {
        let fixture = crate::common::refusal_fixture::RefusalFixture::new();
        let args = SignPolicyArgs {
            profile: Some("__nonexistent_sign_policy__".to_owned()),
            secret_env: "__UNSET_SIGN_POLICY_VAR__".to_owned(),
            previous_owner_secret_env: None,
            file: None,
        };
        let code = run(&args).await;
        assert_eq!(code, 1);
        fixture.assert_refusal(
            Some("validation.profile_not_found"),
            &["the requested profile was not found"],
        );
    }

    // ── render_with_signature (the replaced / previous_owner_id reporting) ─────

    /// A policy body whose malformed line holds a credential is refused by the
    /// position of the failure, before signing and after it; the line is not
    /// repeated.
    #[test]
    #[serial_test::serial]
    fn a_malformed_policy_line_is_reported_by_position_only() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };
        let body = format!(
            "version = 2\nscope = \"profile:operator\"\nsecret = {CREDENTIAL_MARKER} here\n"
        );
        let directory = TempDir::new().unwrap();
        let window = directory.path().join("state.window");
        let policy = directory.path().join("policy.toml");
        let profile = profile_for("operator");
        let (code, message) = prepare_policy(&body, &profile, "operator", &policy, &window)
            .err()
            .unwrap();
        assert_eq!(code, "sign_policy.canonicalization_failed");
        assert!(
            message.contains("(policy file parse failed: not valid TOML: line 3, column "),
            "{message}"
        );
        assert_no_marker_in_text(&message, CREDENTIAL_MARKER);

        let refusal = render_with_signature(&body, "GNEW", "aa").unwrap_err();
        assert!(
            refusal.starts_with("policy file is not valid TOML: line 3, column "),
            "{refusal}"
        );
        assert_no_marker_in_text(&refusal, CREDENTIAL_MARKER);
    }

    /// An unsigned body reports `replaced = false` and no previous owner, and
    /// the emitted TOML carries the new `[signature]` table.
    #[test]
    fn render_with_signature_on_unsigned_body_reports_not_replaced() {
        let body = "version = 1\nscope = \"profile:x\"\n";
        let (rendered, replaced, previous) =
            render_with_signature(body, "GNEW", "aa").expect("render must succeed");
        assert!(!replaced, "an unsigned body must not report replaced");
        assert_eq!(previous, None, "an unsigned body has no previous owner");
        assert!(rendered.contains("[signature]"));
        assert!(rendered.contains("owner_id = \"GNEW\""));
        assert!(rendered.contains("sig = \"aa\""));
    }

    /// Re-rendering an already-signed body reports `replaced = true` and returns
    /// the PRIOR `owner_id` (read from the file's `[signature]` string — never
    /// derived from stored key bytes), and the new signature replaces the old.
    #[test]
    fn render_with_signature_reports_replaced() {
        let signed = "version = 1\nscope = \"profile:x\"\n\n[signature]\nowner_id = \"GOLD\"\nsig = \"dead\"\n";
        let (rendered, replaced, previous) =
            render_with_signature(signed, "GNEW", "beef").expect("render must succeed");
        assert!(replaced, "an already-signed body must report replaced");
        assert_eq!(
            previous.as_deref(),
            Some("GOLD"),
            "must report the prior owner_id"
        );
        assert!(rendered.contains("owner_id = \"GNEW\""));
        assert!(rendered.contains("sig = \"beef\""));
        assert!(
            !rendered.contains("dead"),
            "the old signature must be replaced"
        );
        assert_eq!(
            rendered.matches("[signature]").count(),
            1,
            "re-rendering must not duplicate the [signature] table"
        );
    }

    #[test]
    #[serial]
    fn sequence_assignment_uses_pin_and_body_without_writing_pin() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::policy::{
            pin::{self, Pin, PinScope, PinState},
            state_lock::WindowStoreLock,
        };
        keyring_mock::install().unwrap();
        let directory = TempDir::new().unwrap();
        let window = directory.path().join("state.window");
        let policy = directory.path().join("policy.toml");
        let profile = profile_for("operator");
        let body = "version = 2\nscope = \"profile:operator\"\nsequence = 7\n[[rules]]\n\
            match = {tool = \"stellar_balances\", chain = \"*\"}\ncriteria = []\n\
            decision = \"allow\"\n";
        let prepared = prepare_policy(body, &profile, "operator", &policy, &window).unwrap();
        assert_eq!(prepared.sequence, Some(8));
        assert_eq!(prepared.previous_sequence, Some(7));
        assert!(
            std::fs::read_dir(directory.path())
                .unwrap()
                .next()
                .is_none(),
            "preparing writes no state file"
        );
        let absent = directory.path().join("absent").join("state.window");
        assert_eq!(
            prepare_policy(body, &profile, "operator", &policy, &absent)
                .unwrap()
                .sequence,
            Some(8)
        );
        assert!(
            !directory.path().join("absent").exists(),
            "preparing creates no window-state directory"
        );
        let lock =
            WindowStoreLock::acquire_for(&window, &profile.policy_window_state_key_id).unwrap();
        let scope = PinScope::for_profile(&window, &profile);
        assert_eq!(pin::read(&lock, &scope).unwrap(), PinState::Absent);
        pin::write_for_test(&lock, &scope, &Pin::new(10, [0; 32], [0; 32]).unwrap()).unwrap();
        drop(lock);
        let prepared = prepare_policy(body, &profile, "operator", &policy, &window).unwrap();
        assert_eq!(prepared.sequence, Some(11));
        assert_eq!(prepared.previous_sequence, Some(10));
        let lock =
            WindowStoreLock::acquire_for(&window, &profile.policy_window_state_key_id).unwrap();
        assert!(matches!(
            pin::read(&lock, &scope).unwrap(),
            PinState::Present(pin) if pin.sequence() == 10
        ));
    }

    #[test]
    #[serial]
    fn sequence_missing_and_exhaustion_boundaries() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let directory = TempDir::new().unwrap();
        let window = directory.path().join("state.window");
        let policy = directory.path().join("policy.toml");
        let profile = profile_for("operator");
        let body = "version = 2\nscope = \"profile:operator\"\n[[rules]]\n\
            match = {tool = \"stellar_balances\", chain = \"*\"}\ncriteria = []\n\
            decision = \"allow\"\n";
        let prepared = prepare_policy(body, &profile, "operator", &policy, &window).unwrap();
        assert_eq!(prepared.sequence, Some(1));
        assert_eq!(prepared.previous_sequence, Some(0));
        let body = body.replace("version = 2", "version = 2\nsequence = 9223372036854775806");
        let prepared = prepare_policy(&body, &profile, "operator", &policy, &window).unwrap();
        assert_eq!(prepared.sequence, Some(i64::MAX));
        assert_eq!(prepared.previous_sequence, Some(i64::MAX - 1));
        let error = prepare_policy(&prepared.raw, &profile, "operator", &policy, &window)
            .err()
            .unwrap();
        assert_eq!(
            error,
            (
                "sign_policy.sequence_exhausted",
                format!(
                    "the sequence of policy file {} cannot advance past i64::MAX. No file was \
                     written.",
                    policy.display()
                )
            )
        );
    }

    #[test]
    #[serial]
    fn v1_warning_without_a_pin_and_rollback_refusal_with_a_pin() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::policy::{
            pin::{self, Pin, PinScope},
            state_lock::WindowStoreLock,
        };
        keyring_mock::install().unwrap();
        let directory = TempDir::new().unwrap();
        let window = directory.path().join("state.window");
        let policy = directory.path().join("policy.toml");
        let profile = Profile::builder_mainnet_named(
            "operator",
            "https://rpc.example.invalid",
            "s",
            "a",
            "n",
            "a",
        )
        .build();
        let raw = policy_body("operator");
        let prepared = prepare_policy(&raw, &profile, "operator", &policy, &window).unwrap();
        assert_eq!(prepared.raw, raw);
        assert_eq!(prepared.sequence, None);
        assert!(prepared.warnings.iter().any(|w| w.contains("v2")));
        let lock =
            WindowStoreLock::acquire_for(&window, &profile.policy_window_state_key_id).unwrap();
        pin::write_for_test(
            &lock,
            &PinScope::for_profile(&window, &profile),
            &Pin::new(1, [0; 32], [0; 32]).unwrap(),
        )
        .unwrap();
        drop(lock);
        let (code, message) = prepare_policy(&raw, &profile, "operator", &policy, &window)
            .err()
            .unwrap();
        assert_eq!(code, "policy.sequence_rollback");
        assert!(message.contains("policy pin is at sequence 1"), "{message}");
        assert!(message.ends_with("No file was written."), "{message}");
    }

    /// A mainnet body whose `approval_credentials` list is missing, empty or
    /// malformed is refused with the shared validator's detail inside the
    /// established wrappers, leaving the file byte-identical and no pin; the
    /// valid list signs, and the verified loader accepts the result.
    #[tokio::test]
    #[serial]
    async fn sign_policy_refuses_invalid_credentials_without_writing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::policy::v1::verified::{
            OwnerKeySource, PinMode, PolicyLoad, load_verified_policy,
        };
        let full = include_str!("../../../../stellar-agent-core/tests/fixtures/policy-v2.toml")
            .replace("operator", PROFILE_NAME);
        let entry = full
            .lines()
            .find(|line| line.trim_start().starts_with("{ credential_id_b64url"))
            .unwrap()
            .trim()
            .trim_end_matches(',')
            .to_owned();
        let list = |entries: &str| format!("approval_credentials = [{entries}]");
        let with_list = |replacement: &str| {
            let start = full.find("approval_credentials = [").unwrap();
            let end = start + full[start..].find("\n]\n").unwrap() + 2;
            format!("{}{replacement}{}", &full[..start], &full[end..])
        };
        let invalid_id = entry.replace("WlpaWlpaWlpaWlpaWlpaWg", "WlpaWlpaWlpaWlpaWlpa");
        let invalid_key = entry.replace("BEYt", "BEYu");
        let unknown = entry.replace(" }", ", label = \"phone\" }");
        let cases = [
            (
                with_list(""),
                "policy.mainnet_minimum_unmet",
                "policy.mainnet_minimum_unmet: requirement=approval_credentials, rule=None",
            ),
            (
                with_list(&list("")),
                "sign_policy.canonicalization_failed",
                "policy.mainnet_minimum_unmet: requirement=approval_credentials, rule=None",
            ),
            (
                with_list(&list(&invalid_id)),
                "sign_policy.canonicalization_failed",
                "mainnet.approval_credentials contains an invalid credential id",
            ),
            (
                with_list(&list(&format!("{entry}, {entry}"))),
                "sign_policy.canonicalization_failed",
                "mainnet.approval_credentials contains a duplicate credential id",
            ),
            (
                with_list(&list(&invalid_key)),
                "sign_policy.canonicalization_failed",
                "mainnet.approval_credentials contains an invalid P-256 public key",
            ),
            (
                with_list(&list(&unknown)),
                "sign_policy.canonicalization_failed",
                "mainnet.approval_credentials contains an unknown field",
            ),
        ];
        for (body, code, detail) in cases {
            let (exit, envelope, after, _pk, dir) =
                sign_mainnet_file_holding("CREDENTIALS", &body).await;
            assert_eq!(exit, 1, "{detail}: {envelope}");
            assert_eq!(envelope["error"]["code"], code, "{detail}: {envelope}");
            let message = envelope["error"]["message"].as_str().unwrap();
            assert!(message.contains(detail), "{detail}: {message}");
            assert_eq!(after, body, "{detail}: the file is left byte-identical");
            assert!(
                !stellar_agent_core::profile::schema::default_policy_window_state_path_for(
                    PROFILE_NAME
                )
                .exists(),
                "{detail}: no pin is written"
            );
            drop(dir);
        }
        let (exit, envelope, _after, pk, dir) =
            sign_mainnet_file_holding("CREDENTIALS_OK", &full).await;
        assert_eq!(exit, 0, "{envelope}");
        let profile = mainnet_profile_for(PROFILE_NAME);
        let verified = load_verified_policy(
            &PolicyLoad {
                path: &dir.path().join("policy.toml"),
                profile: &profile,
                profile_name: PROFILE_NAME,
                owner_pubkey: &pk,
                owner_source: OwnerKeySource::Keyring,
                window_path: &dir.path().join("state.window"),
            },
            stellar_agent_core::policy::v1::PolicyStateStore::new(),
            PinMode::CompareOnly,
        )
        .unwrap();
        let credentials = &verified.mainnet().unwrap().approval_credentials;
        assert_eq!(credentials.len(), 1);
        assert_eq!(
            credentials[0].credential_id_b64url(),
            "WlpaWlpaWlpaWlpaWlpaWg"
        );
    }

    /// The mainnet counterpart of [`profile_for`], on the policy fixture's
    /// endpoint host.
    fn mainnet_profile_for(name: &str) -> Profile {
        let mut profile = Profile::builder_mainnet_named(
            name,
            "https://rpc.example.invalid",
            "stellar-agent-signer",
            "default",
            "stellar-agent-nonce",
            "default",
        )
        .build();
        profile.wallet.mlock_required = MlockRequired::Warn;
        profile
    }

    /// [`sign_file_holding`] for the mainnet profile of
    /// [`mainnet_profile_for`].
    async fn sign_mainnet_file_holding(
        tag: &str,
        body: &str,
    ) -> (
        i32,
        serde_json::Value,
        String,
        [u8; 32],
        stellar_agent_test_support::sandbox::StateSandbox,
    ) {
        keyring_mock::install().expect("mock store");
        let (s_strkey, pk, _g) = seed_material([0x66u8; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &pk);
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let path = dir.path().join("policy.toml");
        std::fs::write(&path, body).unwrap();
        let var = unique_var(tag);
        let _guard = EnvGuard::set(var.clone(), &s_strkey);
        crate::common::render::take_rendered_for_test();
        let profile = mainnet_profile_for(PROFILE_NAME);
        let code =
            run_with_dependencies(&args(&path, &var), move |_n| Ok(profile.clone()), || Ok(()))
                .await;
        let mut rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "one envelope per run: {rendered:?}");
        let after = std::fs::read_to_string(&path).unwrap();
        (code, rendered.remove(0), after, pk, dir)
    }

    #[test]
    #[serial]
    fn unsigned_and_minimum_validation_precede_signing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let directory = TempDir::new().unwrap();
        let window = directory.path().join("state.window");
        let policy = directory.path().join("policy.toml");
        let profile = Profile::builder_mainnet_named(
            "operator",
            "https://rpc.example.invalid",
            "s",
            "a",
            "n",
            "a",
        )
        .build();
        let full = include_str!("../../../../stellar-agent-core/tests/fixtures/policy-v2.toml");
        let invalid = full.replace("max_calls = 10", "max_calls = -1");
        let (code, message) = prepare_policy(&invalid, &profile, "operator", &policy, &window)
            .err()
            .unwrap();
        assert_eq!(code, "sign_policy.policy_body_invalid");
        let framing = format!(
            "the V1 policy loader refuses the body of policy file {} (",
            policy.display()
        );
        let ending = "); correct the policy, then sign again. No file was written.";
        assert!(
            message.starts_with(&framing) && message.ends_with(ending),
            "{message}"
        );
        let unmet = full.replace("ttl_secs = 3600", "ttl_secs = 86401");
        let result = prepare_policy(&unmet, &profile, "operator", &policy, &window);
        assert!(result.is_err());
        if let Err(error) = result {
            assert_eq!(
                error,
                (
                    "policy.mainnet_minimum_unmet",
                    format!(
                        "policy file {} does not meet the minimum protected policy \
                         (policy.mainnet_minimum_unmet: requirement=rule_ttl, rule=Some(0)); \
                         correct the policy, then sign again. No file was written.",
                        policy.display()
                    )
                )
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn rendered_sequence_fields_and_mainnet_warning_follow_the_signed_body() {
        use stellar_agent_core::policy::pin::PinState;
        keyring_mock::install().unwrap();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let (secret, pk, _) = seed_material([11; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &pk);
        let var = unique_var("SEQUENCE");
        let _secret = EnvGuard::set(var.clone(), &secret);
        let path = dir.path().join("policy.toml");
        std::fs::write(
            &path,
            policy_body(PROFILE_NAME).replace("version = 1", "version = 2"),
        )
        .unwrap();
        let mut profile = profile_for(PROFILE_NAME);
        for expected in [1, 2] {
            render::take_rendered_for_test();
            assert_eq!(
                run_with_dependencies(&args(&path, &var), |_| Ok(profile.clone()), || Ok(())).await,
                0
            );
            let output = render::take_rendered_for_test();
            assert_eq!(output.len(), 1);
            assert_eq!(output[0]["data"]["sequence"], expected);
            assert_eq!(output[0]["data"]["previous_sequence"], expected - 1);
            assert_eq!(
                load_signed_policy(&path, PROFILE_NAME, &pk, TESTNET_PASSPHRASE)
                    .unwrap()
                    .version,
                2
            );
        }
        let window =
            stellar_agent_core::profile::schema::default_policy_window_state_path_for(PROFILE_NAME);
        assert!(
            !window.parent().unwrap().exists(),
            "signing creates no window-state directory"
        );
        assert_eq!(
            stellar_agent_core::policy::v1::verified::read_pin_without_creating(&window, &profile)
                .unwrap(),
            PinState::Absent
        );
        std::fs::write(&path, policy_body(PROFILE_NAME)).unwrap();
        profile.chain_id = stellar_agent_core::profile::caip2::Caip2::Mainnet;
        profile.network_passphrase = profile.chain_id.network_passphrase().into();
        profile.rpc_url = "https://rpc.example.invalid".into();
        render::take_rendered_for_test();
        assert_eq!(
            run_with_dependencies(&args(&path, &var), |_| Ok(profile.clone()), || Ok(())).await,
            0
        );
        let output = render::take_rendered_for_test();
        assert!(
            output[0]["data"]["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w.as_str().unwrap().contains("v2"))
        );
        assert!(output[0]["data"].get("sequence").is_none());
    }
    /// A pin that cannot be read refuses with its state code and the rendered
    /// error, naming the policy file.
    #[test]
    #[serial]
    fn unreadable_pin_keeps_its_state_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let directory = TempDir::new().unwrap();
        let window = directory.path().join("state.window");
        let policy = directory.path().join("policy.toml");
        let profile = profile_for("operator");
        drop(
            stellar_agent_core::policy::state_lock::WindowStoreLock::acquire_for(
                &window,
                &profile.policy_window_state_key_id,
            )
            .unwrap(),
        );
        let coordinate = stellar_agent_core::profile::schema::policy_pin_entry_ref(
            &profile.policy_window_state_key_id,
        );
        keyring_mock::inject_no_logon_session(&coordinate.service, &coordinate.account).unwrap();
        let (code, message) = prepare_policy(
            &policy_body("operator"),
            &profile,
            "operator",
            &policy,
            &window,
        )
        .err()
        .unwrap();
        assert_eq!(code, "policy.pin_unusable");
        let framing = format!(
            "could not read the installation's policy pin for policy file {} \
             (policy.pin_unusable: the policy pin keyring entry could not be used: ",
            policy.display()
        );
        assert!(
            message.starts_with(&framing) && message.ends_with("). No file was written."),
            "{message}"
        );
    }

    #[tokio::test]
    #[serial]
    async fn previous_owner_seed_signs_a_loadable_rotation_without_secret_output() {
        use stellar_agent_core::policy::{
            pin::{self, Pin, PinScope},
            state_lock::WindowStoreLock,
            v1::{
                PolicyStateStore,
                verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
            },
        };
        keyring_mock::install().unwrap();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let (previous_secret, previous_public, _) = seed_material([41; 32]);
        let (new_secret, new_public, _) = seed_material([42; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &previous_public);
        let previous_var = unique_var("PREVIOUS");
        let new_var = unique_var("NEW");
        let _previous = EnvGuard::set(previous_var.clone(), &previous_secret);
        let _new = EnvGuard::set(new_var.clone(), &new_secret);
        let profile = profile_for(PROFILE_NAME);
        let window =
            stellar_agent_core::profile::schema::default_policy_window_state_path_for(PROFILE_NAME);
        std::fs::create_dir_all(window.parent().unwrap()).unwrap();
        let lock =
            WindowStoreLock::acquire_for(&window, &profile.policy_window_state_key_id).unwrap();
        pin::write_for_test(
            &lock,
            &PinScope::for_profile(&window, &profile),
            &Pin::new(1, [0; 32], previous_public).unwrap(),
        )
        .unwrap();
        drop(lock);
        let path = dir.path().join("policy.toml");
        let body = policy_body(PROFILE_NAME).replace("version = 1", "version = 2\nsequence = 1");
        std::fs::write(&path, &body).unwrap();
        let mut arguments = args(&path, &new_var);
        arguments.previous_owner_secret_env = Some(previous_var);
        render::take_rendered_for_test();
        assert_eq!(
            run_with_dependencies(&arguments, |_| Ok(profile.clone()), || Ok(())).await,
            0
        );
        let output = render::take_rendered_for_test();
        let text = serde_json::to_string(&output).unwrap();
        assert!(!text.contains(&previous_secret));
        assert!(!text.contains(&new_secret));
        let signed = std::fs::read_to_string(&path).unwrap();
        assert!(!signed.contains(&previous_secret));
        assert!(!signed.contains(&new_secret));
        assert!(signed.contains("[owner_rotation]"));
        let verified = load_verified_policy(
            &PolicyLoad {
                path: &path,
                profile: &profile,
                profile_name: PROFILE_NAME,
                owner_pubkey: &new_public,
                owner_source: OwnerKeySource::Keyring,
                window_path: &window,
            },
            PolicyStateStore::new(),
            PinMode::Advance,
        )
        .unwrap();
        assert_eq!(verified.sequence(), 2);
        assert_eq!(verified.owner(), new_public);
        let coord = KeyringEntryRef::default_owner_key(PROFILE_NAME);
        assert_eq!(read_owner_pubkey(&coord).unwrap(), previous_public);

        // A previous seed that is not the pinned owner's leaves the file intact.
        let (other_secret, _, _) = seed_material([40; 32]);
        let other_var = unique_var("OTHER");
        let _other = EnvGuard::set(other_var.clone(), &other_secret);
        arguments.previous_owner_secret_env = Some(other_var);
        render::take_rendered_for_test();
        assert_eq!(
            run_with_dependencies(&arguments, |_| Ok(profile.clone()), || Ok(())).await,
            1
        );
        let output = render::take_rendered_for_test();
        assert_eq!(output[0]["error"]["code"], "sign_policy.owner_key_mismatch");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), signed);
        let text = serde_json::to_string(&output).unwrap();
        assert!(!text.contains(&previous_secret));
        assert!(!text.contains(&new_secret));
        assert!(!text.contains(&other_secret));
    }

    /// The statement must name the pin's owner, so the previous seed is
    /// checked against the pin when one exists, also after the enrolled
    /// owner entry was replaced.
    #[tokio::test]
    #[serial]
    async fn previous_owner_seed_must_match_the_pinned_owner() {
        use stellar_agent_core::policy::{
            pin::{self, Pin, PinScope},
            state_lock::WindowStoreLock,
            v1::{
                PolicyStateStore,
                verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
            },
        };
        keyring_mock::install().unwrap();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let (pinned_secret, pinned_public, _) = seed_material([43; 32]);
        let (enrolled_secret, enrolled_public, _) = seed_material([44; 32]);
        let (new_secret, new_public, _) = seed_material([45; 32]);
        enroll_owner_pubkey(PROFILE_NAME, &enrolled_public);
        let pinned_var = unique_var("PINNED");
        let enrolled_var = unique_var("ENROLLED");
        let new_var = unique_var("NEW_OWNER");
        let _pinned = EnvGuard::set(pinned_var.clone(), &pinned_secret);
        let _enrolled = EnvGuard::set(enrolled_var.clone(), &enrolled_secret);
        let _new = EnvGuard::set(new_var.clone(), &new_secret);
        let profile = profile_for(PROFILE_NAME);
        let window =
            stellar_agent_core::profile::schema::default_policy_window_state_path_for(PROFILE_NAME);
        std::fs::create_dir_all(window.parent().unwrap()).unwrap();
        let lock =
            WindowStoreLock::acquire_for(&window, &profile.policy_window_state_key_id).unwrap();
        pin::write_for_test(
            &lock,
            &PinScope::for_profile(&window, &profile),
            &Pin::new(1, [0; 32], pinned_public).unwrap(),
        )
        .unwrap();
        drop(lock);
        let path = dir.path().join("policy.toml");
        let body = policy_body(PROFILE_NAME).replace("version = 1", "version = 2\nsequence = 1");
        std::fs::write(&path, &body).unwrap();
        let mut arguments = args(&path, &new_var);
        arguments.previous_owner_secret_env = Some(enrolled_var);
        render::take_rendered_for_test();
        assert_eq!(
            run_with_dependencies(&arguments, |_| Ok(profile.clone()), || Ok(())).await,
            1
        );
        let output = render::take_rendered_for_test();
        assert_eq!(output[0]["error"]["code"], "sign_policy.owner_key_mismatch");
        let message = output[0]["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(
                &stellar_strkey::ed25519::PublicKey(pinned_public)
                    .to_string()
                    .to_string()
            ),
            "{message}"
        );
        assert!(message.contains("policy pin"), "{message}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), body);

        arguments.previous_owner_secret_env = Some(pinned_var);
        render::take_rendered_for_test();
        assert_eq!(
            run_with_dependencies(&arguments, |_| Ok(profile.clone()), || Ok(())).await,
            0
        );
        let verified = load_verified_policy(
            &PolicyLoad {
                path: &path,
                profile: &profile,
                profile_name: PROFILE_NAME,
                owner_pubkey: &new_public,
                owner_source: OwnerKeySource::Keyring,
                window_path: &window,
            },
            PolicyStateStore::new(),
            PinMode::Advance,
        )
        .unwrap();
        assert_eq!(verified.owner(), new_public);
        assert_eq!(verified.sequence(), 2);
    }

    #[tokio::test]
    #[serial]
    async fn installation_coordinate_refuses_without_writing() {
        crate::common::installation_key_fixture::assert_installation_profile_refusal(
            |profile| &mut profile.policy_window_state_key_id,
            async |fixture, profile, name| {
                let args = SignPolicyArgs {
                    profile: Some(name.to_owned()),
                    secret_env: "UNUSED_PIN_SEED".to_owned(),
                    previous_owner_secret_env: None,
                    file: None,
                };
                run_with_dependencies(&args, |_| Ok(profile.clone()), || fixture.init()).await
            },
        )
        .await;
    }

    /// The refusal event for an absent profile names the failure class and
    /// never the requested profile name.
    #[test]
    #[serial]
    fn absent_profile_refusal_log_omits_the_requested_name() {
        use crate::common::refusal_log_fixture::{
            ABSENT_PROFILE_MARKER, assert_refusal_omits_requested_profile,
            capture_absent_profile_refusal,
        };
        let args = SignPolicyArgs {
            profile: Some(ABSENT_PROFILE_MARKER.to_owned()),
            secret_env: unique_var("ABSENT"),
            previous_owner_secret_env: None,
            file: None,
        };
        let (code, logs) = capture_absent_profile_refusal(|_| run(&args));
        assert_refusal_omits_requested_profile(code, &logs, "profile access refused");
    }
    thread_local! {
        static SECRET_TRAP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Runs once at the next seed read: after `prepare_policy` read the
        /// pin and before the publication.
        static ON_SEED_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) async fn with_owner_seed<T, E: From<OwnerSeedError>>(
        var_name: &str,
        wallet_label: &str,
        mlock_required: MlockRequired,
        ttl_seconds: u32,
        operation: impl AsyncFnOnce(&ed25519_dalek::SigningKey) -> Result<T, E>,
    ) -> Result<T, E> {
        assert!(
            !SECRET_TRAP.get(),
            "secret reader entered before nonce refusal: {var_name}"
        );
        if let Some(action) = ON_SEED_READ.take() {
            action();
        }
        super::super::owner_seed::with_owner_seed(
            var_name,
            wallet_label,
            mlock_required,
            ttl_seconds,
            operation,
        )
        .await
    }
    pub(in crate::commands::profile) async fn native_sign(
        profile: &Profile,
        path: &std::path::Path,
        previous: bool,
    ) -> (i32, serde_json::Value) {
        sign_with_seed(profile, path, [11; 32], previous).await
    }

    /// Runs `profile sign-policy --file path` for `profile` with the owner
    /// seed `seed`, and with it as the previous owner's seed when `previous`.
    pub(in crate::commands::profile) async fn sign_with_seed(
        profile: &Profile,
        path: &std::path::Path,
        seed: [u8; 32],
        previous: bool,
    ) -> (i32, serde_json::Value) {
        let (secret, _, _) = seed_material(seed);
        let var = unique_var("PROVISIONING");
        let _secret = EnvGuard::set(var.clone(), &secret);
        let previous_var = unique_var("PROVISIONING_PREVIOUS");
        let _previous = EnvGuard::set(previous_var.clone(), &secret);
        let arguments = SignPolicyArgs {
            profile: Some(engine_profile_name(profile).unwrap()),
            file: Some(path.to_path_buf()),
            secret_env: var,
            previous_owner_secret_env: previous.then_some(previous_var),
        };
        render::take_rendered_for_test();
        let status = run_with_dependencies(&arguments, |_| Ok(profile.clone()), || Ok(())).await;
        let mut output = render::take_rendered_for_test();
        assert_eq!(output.len(), 1);
        (status, output.remove(0))
    }

    pub(in crate::commands::profile) fn provisioning_profile() -> Profile {
        let mut profile = Profile::builder_mainnet_named(
            "operator",
            "https://rpc.example.invalid",
            "s",
            "a",
            "n",
            "a",
        )
        .build();
        profile.wallet.mlock_required = MlockRequired::Warn;
        profile
    }

    pub(in crate::commands::profile) fn provisioning_body(bound: bool) -> String {
        let mut doc = include_str!("../../../../stellar-agent-core/tests/fixtures/policy-v2.toml")
            .parse::<toml_edit::DocumentMut>()
            .unwrap();
        if !bound {
            let table = doc["mainnet"].as_table_like_mut().unwrap();
            for field in [
                "profile",
                "endpoint_host",
                "oracle_host",
                "installation_nonce_sha256",
            ] {
                table.remove(field);
            }
        }
        doc.to_string()
    }

    fn provisioning_pin(profile: &Profile, present: bool) -> std::path::PathBuf {
        use stellar_agent_core::policy::{
            pin::{self, Pin, PinScope},
            state_lock::WindowStoreLock,
        };
        let window =
            stellar_agent_core::profile::schema::default_policy_window_state_path_for("operator");
        if present {
            std::fs::create_dir_all(window.parent().unwrap()).unwrap();
            let lock =
                WindowStoreLock::acquire_for(&window, &profile.policy_window_state_key_id).unwrap();
            let (_, owner, _) = seed_material([11; 32]);
            pin::write_for_test(
                &lock,
                &PinScope::for_profile(&window, profile),
                &Pin::new(10, [1; 32], owner).unwrap(),
            )
            .unwrap();
        }
        window
    }

    pub(in crate::commands::profile) fn nonce_state(profile: &Profile, state: &str) {
        let coordinate = stellar_agent_core::profile::schema::mainnet_enablement_entry_ref(
            &profile.policy_window_state_key_id,
        );
        match state {
            "present" => KeyringEntry::new(&coordinate.service, &coordinate.account)
                .unwrap()
                .set_password("fixture-nonce")
                .unwrap(),
            "unreadable" => {
                keyring_mock::inject_no_logon_session(&coordinate.service, &coordinate.account)
                    .unwrap()
            }
            "absent" => (),
            _ => panic!("unexpected nonce state"),
        }
    }

    #[tokio::test]
    #[serial]
    async fn binding_free_signing_matrix() {
        use stellar_agent_core::policy::{pin::PinState, v1::verified::read_pin_without_creating};
        for present_pin in [false, true] {
            for nonce in ["absent", "present", "unreadable"] {
                keyring_mock::install().unwrap();
                let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                assert!(
                    dir.path()
                        .join(stellar_agent_test_support::sandbox::MARKER)
                        .is_file(),
                    "owned wallet root is marked before the home guard"
                );
                let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
                let profile = provisioning_profile();
                let (_, owner, _) = seed_material([11; 32]);
                enroll_owner_pubkey("operator", &owner);
                let window = provisioning_pin(&profile, present_pin);
                let before = read_pin_without_creating(&window, &profile).unwrap();
                let path = dir.path().join("policy.toml");
                let body = provisioning_body(false);
                std::fs::write(&path, &body).unwrap();
                nonce_state(&profile, nonce);
                let (status, output) = native_sign(&profile, &path, false).await;
                let after = std::fs::read_to_string(&path).unwrap();
                if nonce == "absent" {
                    assert_eq!(status, 0, "{output}");
                    let doc = after.parse::<toml_edit::DocumentMut>().unwrap();
                    assert!(doc.contains_key("signature"));
                    assert_eq!(
                        doc["sequence"].as_integer(),
                        Some(if present_pin { 11 } else { 8 })
                    );
                    for field in [
                        "profile",
                        "endpoint_host",
                        "oracle_host",
                        "installation_nonce_sha256",
                    ] {
                        assert!(doc["mainnet"].get(field).is_none(), "{field}");
                    }
                    load_signed_policy(&path, "operator", &owner, &profile.network_passphrase)
                        .unwrap();
                    let after = read_pin_without_creating(&window, &profile).unwrap();
                    if present_pin {
                        let PinState::Present(pin) = after else {
                            panic!("missing pin");
                        };
                        assert_eq!(pin.sequence(), 11);
                        assert_eq!(
                            to_hex(&pin.digest()),
                            output["data"]["digest"].as_str().unwrap()
                        );
                    } else {
                        assert_eq!(after, before);
                    }
                } else {
                    assert_eq!(status, 1);
                    assert_eq!(after, body);
                    if nonce == "present" {
                        assert_eq!(output["error"]["code"], "policy.policy_file_parse_failed");
                        assert!(
                            output["error"]["message"]
                                .as_str()
                                .unwrap()
                                .contains("mainnet.installation_nonce_sha256 must be a string")
                        );
                    } else {
                        assert_eq!(
                            output["error"]["code"],
                            "profile.mainnet_enablement_invalid"
                        );
                        assert_eq!(
                            output["error"]["message"],
                            "profile.mainnet_enablement_invalid: nonce"
                        );
                    }
                    assert_eq!(
                        read_pin_without_creating(&window, &profile).unwrap(),
                        before
                    );
                }
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn unreadable_nonce_precedes_secret() {
        for present_pin in [false, true] {
            for bound in [false, true] {
                for previous in [false, true] {
                    keyring_mock::install().unwrap();
                    let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                    assert!(
                        dir.path()
                            .join(stellar_agent_test_support::sandbox::MARKER)
                            .is_file(),
                        "owned wallet root is marked before the home guard"
                    );
                    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
                    let profile = provisioning_profile();
                    let (_, owner, _) = seed_material([11; 32]);
                    enroll_owner_pubkey("operator", &owner);
                    provisioning_pin(&profile, present_pin);
                    let path = dir.path().join("policy.toml");
                    let body = provisioning_body(bound);
                    std::fs::write(&path, &body).unwrap();
                    nonce_state(&profile, "unreadable");
                    SECRET_TRAP.set(true);
                    let (status, output) = native_sign(&profile, &path, previous).await;
                    SECRET_TRAP.set(false);
                    assert_eq!(status, 1);
                    assert_eq!(
                        output["error"]["code"],
                        "profile.mainnet_enablement_invalid"
                    );
                    assert_eq!(
                        output["error"]["message"],
                        "profile.mainnet_enablement_invalid: nonce"
                    );
                    assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
                }
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn signing_without_a_mainnet_table_is_unchanged() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        for version in [1, 2] {
            for nonce in ["absent", "present", "unreadable"] {
                let profile = provisioning_profile();
                let coordinate = stellar_agent_core::profile::schema::mainnet_enablement_entry_ref(
                    &profile.policy_window_state_key_id,
                );
                let reads = Arc::new(AtomicUsize::new(0));
                let observed = reads.clone();
                keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
                    &coordinate.service,
                    &coordinate.account,
                    Arc::new(move || {
                        observed.fetch_add(1, Ordering::SeqCst);
                    }),
                )])
                .unwrap();
                let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                assert!(
                    dir.path()
                        .join(stellar_agent_test_support::sandbox::MARKER)
                        .is_file(),
                    "owned wallet root is marked before the home guard"
                );
                let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
                let (_, owner, _) = seed_material([11; 32]);
                enroll_owner_pubkey("operator", &owner);
                nonce_state(&profile, nonce);
                let path = dir.path().join("policy.toml");
                let body =
                    policy_body("operator").replace("version = 1", &format!("version = {version}"));
                std::fs::write(&path, &body).unwrap();
                let (status, output) = native_sign(&profile, &path, false).await;
                assert_eq!(status, 0, "{output}");
                assert_eq!(reads.load(Ordering::SeqCst), 0);
                let data = &output["data"];
                assert_eq!(data["profile"], "operator");
                assert_eq!(data["signed"], true);
                assert_eq!(data["replaced"], false);
                if version == 1 {
                    assert_eq!(
                        data["warnings"],
                        serde_json::json!([
                            "Mainnet writes require a v2 policy body with [mainnet]."
                        ])
                    );
                    assert!(data.get("sequence").is_none());
                    assert!(data.get("previous_sequence").is_none());
                } else {
                    assert!(data.get("warnings").is_none());
                    assert_eq!(data["sequence"], 1);
                    assert_eq!(data["previous_sequence"], 0);
                }
                let signed = std::fs::read_to_string(&path).unwrap();
                let expected = if version == 1 {
                    body
                } else {
                    body.replacen("version = 2", "version = 2\nsequence = 1", 1)
                };
                let canonical = canonical_bytes(&expected).unwrap();
                let expected_digest = digest(&canonical);
                assert_eq!(data["digest"], to_hex(&expected_digest));
                assert_eq!(
                    data["signature"],
                    to_hex(&sign(
                        &expected_digest,
                        &ed25519_dalek::SigningKey::from_bytes(&[11; 32])
                    ))
                );
                assert_eq!(canonical_bytes(&signed).unwrap(), canonical);
            }
        }
    }

    struct SecretTrapGuard;

    impl SecretTrapGuard {
        fn arm() -> Self {
            SECRET_TRAP.set(true);
            Self
        }
    }

    impl Drop for SecretTrapGuard {
        fn drop(&mut self) {
            SECRET_TRAP.set(false);
        }
    }

    fn alias_of_table(raw: &str) -> String {
        let mut doc: toml_edit::DocumentMut = raw.parse().unwrap();
        let table = doc.remove("mainnet").expect("fixture must carry [mainnet]");
        doc.insert("protections", table);
        doc.to_string()
    }

    #[tokio::test]
    #[serial]
    async fn protected_minimum_refuses_before_owner_seed() {
        for mainnet in [false, true] {
            for alias in [false, true] {
                keyring_mock::install().unwrap();
                let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
                let profile = if mainnet {
                    provisioning_profile()
                } else {
                    protected_testnet_profile("operator")
                };
                let (_, owner, _) = seed_material([11; 32]);
                enroll_owner_pubkey("operator", &owner);
                let mut body = protected_testnet_unbound_body(Some("stellar:testnet"));
                if mainnet {
                    body = body.replace("stellar:testnet", "stellar:mainnet");
                }
                if !alias {
                    body = body.replace("[protections", "[mainnet");
                }
                let path = home.path().join("policy.toml");
                let invalid = body.replace(
                    "ttl_secs = 3600",
                    &format!(
                        "ttl_secs = {}",
                        stellar_agent_core::policy::v1::mainnet_minimum::MAX_PROTECTED_RULE_TTL_SECONDS
                            + 1
                    ),
                );
                std::fs::write(&path, &invalid).unwrap();
                {
                    let _trap = SecretTrapGuard::arm();
                    let (status, output) = native_sign(&profile, &path, false).await;
                    assert_eq!(status, 1, "{output}");
                    assert_eq!(output["error"]["code"], "policy.mainnet_minimum_unmet");
                    let message = output["error"]["message"].as_str().unwrap();
                    assert_eq!(
                        message,
                        format!(
                            "policy file {} does not meet the minimum protected policy \
                             (policy.mainnet_minimum_unmet: requirement=rule_ttl, rule=Some(0)); \
                             correct the policy, then sign again. No file was written.",
                            path.display()
                        )
                    );
                    assert_eq!(std::fs::read_to_string(&path).unwrap(), invalid);
                }
                std::fs::write(&path, &body).unwrap();
                let (status, output) = native_sign(&profile, &path, false).await;
                assert_eq!(status, 0, "{output}");
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn protections_refusals_describe_the_checked_body() {
        keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let profile = protected_testnet_profile("operator");
        let (_, owner, _) = seed_material([11; 32]);
        enroll_owner_pubkey("operator", &owner);
        for version in [1, 2] {
            let body =
                policy_body("operator").replace("version = 1", &format!("version = {version}"));
            let path = home.path().join("policy.toml");
            std::fs::write(&path, &body).unwrap();
            let _trap = SecretTrapGuard::arm();
            let (status, output) = native_sign(&profile, &path, false).await;
            assert_eq!(status, 1, "{output}");
            assert_eq!(output["error"]["code"], "policy.protections_chain_mismatch");
            let message = output["error"]["message"].as_str().unwrap();
            assert!(
                message.starts_with(&format!(
                    "the protections of policy file {} do not fit this profile (",
                    path.display()
                )),
                "{message}"
            );
            assert!(message.ends_with("No file was written."), "{message}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
        }
        for legacy in [false, true] {
            for installed in [false, true] {
                keyring_mock::install().unwrap();
                enroll_owner_pubkey("operator", &owner);
                let mut body = protected_testnet_unbound_body(Some(if installed {
                    "stellar:testnet"
                } else {
                    "stellar:mainnet"
                }));
                if legacy {
                    body = body.replace("[protections", "[mainnet");
                }
                if installed {
                    nonce_state(&profile, "present");
                }
                let path = home.path().join("policy.toml");
                std::fs::write(&path, &body).unwrap();
                let _trap = SecretTrapGuard::arm();
                let (status, output) = native_sign(&profile, &path, false).await;
                assert_eq!(status, 1, "{output}");
                assert_eq!(
                    output["error"]["code"],
                    if installed {
                        "policy.policy_file_parse_failed"
                    } else {
                        "policy.protections_chain_mismatch"
                    },
                    "{output}"
                );
                let message = output["error"]["message"].as_str().unwrap();
                assert!(
                    message.starts_with(&format!(
                        "the protections of policy file {} do not fit this profile (",
                        path.display()
                    )),
                    "{message}"
                );
                assert!(message.ends_with("No file was written."));
                assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
            }
        }
        for legacy in [false, true] {
            keyring_mock::install().unwrap();
            enroll_owner_pubkey("operator", &owner);
            let body = protected_testnet_unbound_body(Some("stellar:testnet"))
                .replace("ttl_secs = 3600", "ttl_secs = 86401");
            let body = if legacy {
                body.replace("[protections", "[mainnet")
            } else {
                body
            };
            let path = home.path().join("policy.toml");
            std::fs::write(&path, &body).unwrap();
            let _trap = SecretTrapGuard::arm();
            let (status, output) = native_sign(&profile, &path, false).await;
            assert_eq!(status, 1, "{output}");
            assert_eq!(output["error"]["code"], "policy.mainnet_minimum_unmet");
            assert_eq!(
                output["error"]["message"],
                format!(
                    "policy file {} does not meet the minimum protected policy (policy.mainnet_minimum_unmet: requirement=rule_ttl, rule=Some(0)); correct the policy, then sign again. No file was written.",
                    path.display()
                )
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
        }
        keyring_mock::install().unwrap();
        enroll_owner_pubkey("operator", &owner);
        let path = home.path().join("policy.toml");
        std::fs::write(&path, policy_body("operator")).unwrap();
        let mainnet = provisioning_profile();
        let (status, output) = native_sign(&mainnet, &path, false).await;
        assert_eq!(status, 0, "{output}");
        assert_eq!(
            output["data"]["warnings"],
            serde_json::json!(["Mainnet writes require a v2 policy body with [mainnet]."])
        );
        assert_eq!(
            load_signed_policy(&path, "operator", &owner, &mainnet.network_passphrase)
                .unwrap()
                .version,
            1
        );
    }

    fn protected_testnet_profile(name: &str) -> Profile {
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a")
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .build();
        profile.wallet.mlock_required = MlockRequired::Warn;
        profile
    }

    fn protected_testnet_unbound_body(chain: Option<&str>) -> String {
        let mut doc: toml_edit::DocumentMut =
            include_str!("../../../../stellar-agent-core/tests/fixtures/policy-v2.toml")
                .parse()
                .unwrap();
        for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
            rule["match"]["chain"] = toml_edit::value("stellar:testnet");
        }
        doc.remove("sequence");
        let table = doc.remove("mainnet").unwrap();
        doc.insert("protections", table);
        let protections = doc["protections"].as_table_like_mut().unwrap();
        for key in [
            "profile",
            "endpoint_host",
            "oracle_host",
            "installation_nonce_sha256",
        ] {
            protections.remove(key);
        }
        if let Some(chain) = chain {
            protections.insert("chain", toml_edit::value(chain));
        }
        doc.to_string()
    }

    #[test]
    #[serial]
    fn the_table_checks_apply_to_both_names() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let directory = TempDir::new().unwrap();
        let window = directory.path().join("state.window");
        let policy = directory.path().join("policy.toml");
        let profile = provisioning_profile();
        let full = include_str!("../../../../stellar-agent-core/tests/fixtures/policy-v2.toml");
        let alias = alias_of_table(full);

        let prepared_legacy = prepare_policy(full, &profile, "operator", &policy, &window).unwrap();
        let prepared_alias =
            prepare_policy(&alias, &profile, "operator", &policy, &window).unwrap();
        assert_eq!(prepared_alias.sequence, prepared_legacy.sequence);

        let invalid_alias = alias.replace("max_calls = 10", "max_calls = -1");
        let (code, _) = prepare_policy(&invalid_alias, &profile, "operator", &policy, &window)
            .err()
            .unwrap();
        assert_eq!(code, "sign_policy.policy_body_invalid");

        let mut partial_legacy: toml_edit::DocumentMut = full.parse().unwrap();
        partial_legacy["mainnet"]
            .as_table_like_mut()
            .unwrap()
            .remove("installation_nonce_sha256");
        let mut partial_alias: toml_edit::DocumentMut = alias.parse().unwrap();
        partial_alias["protections"]
            .as_table_like_mut()
            .unwrap()
            .remove("installation_nonce_sha256");
        let legacy_err = prepare_policy(
            &partial_legacy.to_string(),
            &profile,
            "operator",
            &policy,
            &window,
        )
        .err()
        .unwrap();
        let alias_err = prepare_policy(
            &partial_alias.to_string(),
            &profile,
            "operator",
            &policy,
            &window,
        )
        .err()
        .unwrap();
        assert_eq!(alias_err, legacy_err);
        assert_ne!(alias_err.0, "sign_policy.canonicalization_failed");
    }

    #[tokio::test]
    #[serial]
    async fn signing_refuses_a_foreign_chain_before_the_seed() {
        keyring_mock::install().unwrap();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let profile = provisioning_profile();
        let (_, owner, _) = seed_material([11; 32]);
        enroll_owner_pubkey("operator", &owner);

        let mut doc: toml_edit::DocumentMut =
            include_str!("../../../../stellar-agent-core/tests/fixtures/policy-v2.toml")
                .parse()
                .unwrap();
        doc["mainnet"]
            .as_table_like_mut()
            .unwrap()
            .insert("chain", toml_edit::value("stellar:testnet"));
        let body = doc.to_string();
        let path = dir.path().join("policy.toml");
        std::fs::write(&path, &body).unwrap();

        let _trap = SecretTrapGuard::arm();
        let (status, output) = native_sign(&profile, &path, false).await;
        assert_eq!(status, 1, "{output}");
        assert_eq!(output["error"]["code"], "policy.protections_chain_mismatch");
        let message = output["error"]["message"].as_str().unwrap();
        assert!(message.ends_with("No file was written."), "{message}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
    }

    #[test]
    #[serial]
    fn signing_a_protected_testnet_policy_needs_the_chain() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let directory = TempDir::new().unwrap();
        let window = directory.path().join("state.window");
        let policy = directory.path().join("policy.toml");
        let protected = protected_testnet_profile("operator");
        let standard = Profile::builder_testnet_named("operator", "s", "a", "n", "a").build();

        let without_chain = protected_testnet_unbound_body(None);
        let (code, _) = prepare_policy(&without_chain, &protected, "operator", &policy, &window)
            .err()
            .unwrap();
        assert_eq!(code, "policy.protections_chain_mismatch");

        let with_chain = protected_testnet_unbound_body(Some("stellar:testnet"));
        let prepared =
            prepare_policy(&with_chain, &protected, "operator", &policy, &window).unwrap();
        assert_eq!(prepared.sequence, Some(1));

        let (std_code, _) = prepare_policy(&with_chain, &standard, "operator", &policy, &window)
            .err()
            .unwrap();
        assert_eq!(std_code, "policy.mainnet_table_on_testnet");
    }

    #[tokio::test]
    #[serial]
    async fn signing_a_protected_testnet_policy_needs_the_table() {
        keyring_mock::install().unwrap();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let protected = protected_testnet_profile("operator");
        let (_, owner, _) = seed_material([11; 32]);
        enroll_owner_pubkey("operator", &owner);

        let body = policy_body("operator").replace("version = 1", "version = 2");
        let window = dir.path().join("state.window");
        let path = dir.path().join("policy.toml");
        std::fs::write(&path, &body).unwrap();

        let (code, _) = prepare_policy(&body, &protected, "operator", &path, &window)
            .err()
            .unwrap();
        assert_eq!(code, "policy.protections_chain_mismatch");

        let _trap = SecretTrapGuard::arm();
        let (status, output) = native_sign(&protected, &path, false).await;
        assert_eq!(status, 1, "{output}");
        assert_eq!(output["error"]["code"], "policy.protections_chain_mismatch");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
    }

    #[tokio::test]
    #[serial]
    async fn protected_testnet_signing_round_trip_and_explicit_selection() {
        keyring_mock::install().unwrap();
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let protected = protected_testnet_profile("operator");
        let (_, owner, _) = seed_material([11; 32]);
        enroll_owner_pubkey("operator", &owner);

        let valid_body = protected_testnet_unbound_body(Some("stellar:testnet"));
        let path = dir.path().join("policy.toml");
        std::fs::write(&path, &valid_body).unwrap();
        let (status, output) = native_sign(&protected, &path, false).await;
        assert_eq!(status, 0, "{output}");
        let signed_text = std::fs::read_to_string(&path).unwrap();
        load_signed_policy(&path, "operator", &owner, &protected.network_passphrase).unwrap();
        let signed_doc: toml_edit::DocumentMut = signed_text.parse().unwrap();
        stellar_agent_core::policy::v1::verified::validate_provisioning_body(
            &signed_doc,
            &protected,
        )
        .unwrap();

        let missing_chain_body = protected_testnet_unbound_body(None);
        let missing_path = dir.path().join("missing-chain.toml");
        std::fs::write(&missing_path, &missing_chain_body).unwrap();
        {
            let _trap = SecretTrapGuard::arm();
            let (status, output) = native_sign(&protected, &missing_path, false).await;
            assert_eq!(status, 1, "{output}");
            assert_eq!(output["error"]["code"], "policy.protections_chain_mismatch");
            assert_eq!(
                std::fs::read_to_string(&missing_path).unwrap(),
                missing_chain_body
            );
        }

        // Implicit selection (`profile: None`) refuses before `prepare_policy` runs.
        let resolved = resolve_profile_name(None);
        let implicit_profile = protected_testnet_profile(&resolved.name);
        let args = SignPolicyArgs {
            profile: None,
            file: Some(missing_path.clone()),
            secret_env: unique_var("PROTECTED_IMPLICIT"),
            previous_owner_secret_env: None,
        };
        let _trap = SecretTrapGuard::arm();
        render::take_rendered_for_test();
        let status =
            run_with_dependencies(&args, move |_| Ok(implicit_profile.clone()), || Ok(())).await;
        let output = render::take_rendered_for_test().remove(0);
        assert_eq!(status, 1, "{output}");
        assert_eq!(
            output["error"]["code"],
            "profile.mainnet_requires_explicit_profile"
        );
    }
}
