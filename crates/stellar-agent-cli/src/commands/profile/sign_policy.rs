//! `stellar-agent profile sign-policy` signs a policy file with the owner key.
//!
//! The policy engine accepts a policy file only when its `[signature]` table
//! verifies against the enrolled owner public key. This command writes that
//! table. The signed bytes are `blake3(canonical_bytes(policy_toml))`, as
//! defined in [`stellar_agent_core::policy::v1::canonical`] and
//! [`stellar_agent_core::policy::v1::signature`].
//!
//! # Order
//!
//! 1. The authoring lock is taken before the policy file is read and is held
//!    until the file is replaced, so no other policy command edits the file in
//!    between. Enablement uses the same preview and signature for the rules
//!    it binds to this installation.
//! 2. [`prepare_policy`] refuses a body that the loader would refuse. This runs
//!    before a seed is read, so a refused body never exposes the owner seed.
//! 3. Check that each owner key variable holds a value, show the prepared rules,
//!    and confirm them before a seed is decoded or used. Recheck the file,
//!    profile, enrolled owner, and pin after the wait.
//! 4. The seed is compared with the enrolled owner. A signature from another
//!    seed would make a file that the engine rejects.
//! 5. [`publish_signed_policy`] advances an existing policy pin and then
//!    replaces the file. With a pin, a restored earlier file no longer loads,
//!    and authorizations minted under the earlier sequence are refused.
//!
//! A signature written with `--file` advances the pin too. Without a pin,
//! nothing is pinned here: the first verified load establishes the pin.
//!
//! # Owner rotation
//!
//! With `--previous-owner-secret-env`, the seed in `--secret-env` belongs to
//! the new owner. The previous owner signs an `[owner_rotation]` statement for
//! the new owner, and the new owner signs the policy with that statement in it.
//! `PreviousOwner::expected` decides which owner counts as the previous one.

use std::io::{self, Write};
use std::path::PathBuf;

use super::policy_authoring::{
    Failure, PolicyPathSource, Recheck, Start, TOTAL_RESTART, has_total_budget, installed_path,
    publication_steps, raw_refusal, render_refusal, replaces_installed, write_note, write_notes,
};
use crate::common::spending_preview::{SpendingPreview, write_preview_text};
use crate::common::tty::{read_line_from_terminal, stdin_and_stderr_are_terminals};
use stellar_agent_core::envelope::OutputFormat;
use stellar_agent_core::policy::pin::PinState;
use stellar_agent_core::policy::v1::presets::{
    AuthorityStatus, signing_details, summarize_for_profile,
};

use clap::Args;
#[cfg(test)]
use keyring_core::Entry as KeyringEntry;
use serde::Serialize;

use super::key_ops::{OwnerKeyReadError, read_enrolled_owner_pubkey};
#[cfg(not(test))]
use super::owner_seed::with_owner_seed;
use super::owner_seed::{OwnerSeedError, check_owner_seed_presence};
use crate::common::seed::{SeedError, with_seed_text};
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::WalletError;
use stellar_agent_core::policy::v1::canonical::canonical_bytes;
use stellar_agent_core::policy::v1::signature::{digest, sign};
use stellar_agent_core::policy::v1::verified::{
    OwnerKeySource, PolicyLoad, PublishError, publish_signed_policy,
};
use stellar_agent_core::policy::v1::{
    refuse_unmeetable_criteria, validate_policy_keys, validate_unsigned_policy,
};
use stellar_agent_core::profile::loader;
use stellar_agent_core::profile::name::{
    ENROLL_OWNER_KEY_HELP_COMMAND, bind_signer_command_with_env, enroll_owner_key_command,
    enroll_owner_key_command_with_env,
};
use stellar_agent_core::profile::owner_key::owner_key_fingerprint;
use stellar_agent_core::profile::schema::{KeyringEntryRef, Profile};
use stellar_agent_core::wallet::MlockRequired;
// Test builds route seed reads through the trap shim to assert nonce refusals precede secret access.
#[cfg(test)]
use tests::with_owner_seed;

use crate::common::help;
use crate::common::profile_access::{
    injected_profile_load, profile_access_envelope, reconcile_loaded_profile,
};
use crate::common::{render, resolve_profile_name};

/// Only an explicit answer consents to this particular preview.
const CONFIRM_PROMPT: &str = "Sign these rules? Type yes: ";
/// A missing terminal and a failed read both require a new confirmation.
const CONFIRMATION_REQUIRED: &str = "sign_policy.confirmation_required";
/// Missing and invalid keys share the same refusal across signing commands.
pub(super) const INVALID_OWNER_SEED: &str = "sign_policy.invalid_owner_seed";
/// Both prompted and environment keys can fail to unlock in memory.
pub(super) const OWNER_SEED_UNLOCK_FAILED: &str = "sign_policy.owner_seed_unlock_failed";
/// Both signing commands accept the same two ways to confirm.
const CONFIRMATION_RETRY: &str =
    "Run the command again in a terminal or pass --yes to sign without a question.";
/// An answer other than yes ends the ceremony without using the seed.
const CANCELED: &str = "sign_policy.canceled";
/// Keep the terminal notice and the JSON refusal identical.
const CANCELED_MESSAGE: &str = "Nothing was signed. The file is unchanged.";

#[derive(Debug, Args)]
#[non_exhaustive]
pub(crate) struct SignPolicyArgs {
    #[arg(long = "profile", value_name = "NAME", help = help::PROFILE)]
    pub(crate) profile: Option<String>,

    #[arg(long, value_name = "VAR", help = help::OWNER_SECRET_ENV)]
    pub(crate) secret_env: String,

    /// Hand the rules to a new owner: name the variable with the previous owner key,
    /// and give the new one in `--secret-env`.
    #[arg(long, value_name = "VAR")]
    pub(crate) previous_owner_secret_env: Option<String>,

    /// Show the rules and sign without asking. Required when stdin or stderr is not a terminal.
    #[arg(long)]
    pub(crate) yes: bool,

    /// Rules file to sign. Default: the one of the profile, which is the only one the wallet
    /// uses. Once the wallet has recorded the `sequence` of signed rules, signing another file
    /// makes the installed rules invalid until that file replaces them.
    #[arg(long, value_name = "PATH")]
    pub(crate) file: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct SignPolicyData {
    profile: String,
    signed: bool,
    owner_address: String,
    /// The `--file` path as given, or the absolute path of the profile's
    /// policy.
    policy_path: String,
    /// Hex BLAKE3 digest of the canonical policy bytes.
    digest: String,
    /// Hex ed25519 signature over the digest.
    signature: String,
    /// Whether the file held a `signature` key before, valid or not.
    replaced: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_owner_id: Option<String>,
    /// The sequence that signing assigned. A version 1 body has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    sequence: Option<i64>,
    /// The larger of the file's earlier sequence and the pinned one.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_sequence: Option<i64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    next_steps: Vec<String>,
}

pub(crate) async fn run(args: &SignPolicyArgs) -> i32 {
    run_with_dependencies(
        args,
        injected_profile_load,
        stellar_agent_network::keyring::init_platform_keyring_store,
        &mut io::stderr(),
        read_line_from_terminal,
    )
    .await
}

async fn run_with_dependencies<LoadProfile, InitKeyring>(
    args: &SignPolicyArgs,
    load_profile: LoadProfile,
    init_keyring: InitKeyring,
    stderr: &mut dyn Write,
    read_line: impl AsyncFnOnce(&'static str) -> io::Result<Option<String>>,
) -> i32
where
    LoadProfile: Fn(&str) -> Result<Profile, loader::ProfileLoadError>,
    InitKeyring: Fn() -> Result<(), WalletError>,
{
    let resolved = resolve_profile_name(args.profile.as_deref());
    let profile_name = resolved.name.clone();

    // The check runs on the result of the injected loader. Several test loaders
    // ignore the name, so a check inside the loader would be skipped there.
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
        stellar_agent_network::policy_state::POLICY_STATE_KEY_FIELD,
    ) {
        render::render_json(&Envelope::<()>::err(&e));
        return 1;
    }
    if let Err(e) = init_keyring() {
        render::render_json(&Envelope::<()>::err(&e));
        return 1;
    }

    let enrolled_pubkey = match read_owner_pubkey(&profile_name) {
        Ok(pk) => pk,
        Err(error) => return render_refusal(error.refusal(), None),
    };

    // The default must be the path from which the policy engines of the CLI and
    // the MCP server load. Another path would sign a file that no engine reads.
    let (policy_path, path_source) = match &args.file {
        Some(path) => (path.clone(), PolicyPathSource::ExplicitFile),
        None => match installed_path(&profile_name) {
            Ok(path) => (path, PolicyPathSource::ProfileDefault),
            Err(error) => return render_refusal(error, None),
        },
    };
    let _authoring = match super::policy_authoring::acquire_for(&policy_path, path_source) {
        Ok(guard) => guard,
        Err((code, detail)) => {
            render::render_json(&Envelope::<()>::err_raw(code, detail));
            return 1;
        }
    };

    let raw = match std::fs::read_to_string(&policy_path) {
        Ok(s) => s,
        Err(e) => {
            let (code, detail) = super::policy_authoring::unreadable_policy_file(path_source, &e);
            render::render_json(&Envelope::<()>::err_raw(code, detail));
            return 1;
        }
    };

    // For --file the installed location only determines the advice. If it
    // cannot be resolved, omit the steps instead of refusing the chosen file.
    let installed = args.file.is_none()
        || installed_path(&profile_name)
            .and_then(|path| replaces_installed(&policy_path, &path))
            .unwrap_or(false);
    let window_path =
        stellar_agent_core::profile::schema::default_policy_window_state_path_for(&profile_name);
    let prepared = match prepare_policy(
        &raw,
        &profile,
        &profile_name,
        &policy_path,
        &window_path,
        None,
        SIGN_AGAIN,
    ) {
        Ok(prepared) => prepared,
        Err((code, detail)) => {
            render::render_json(&Envelope::<()>::err_raw(code, detail));
            return 1;
        }
    };
    let mut preview = SpendingPreview::new(stderr);
    let start = Start {
        advice: None,
        retry: SIGN_AGAIN,
        profile,
        profile_name,
        policy_path,
        window_path,
        raw,
        document: prepared.document,
    };
    let rotating = args.previous_owner_secret_env.is_some();
    let recheck = Recheck {
        start: &start,
        body: &start.raw,
        pin: &prepared.pin,
        enrolled: &enrolled_pubkey,
        previewed: &prepared.raw,
    };
    let signing = Signing {
        secret_env: &args.secret_env,
        previous: args.previous_owner_secret_env.as_deref(),
        yes: args.yes,
        window_state: None,
        additions: Vec::new(),
        warnings: prepared.warnings,
    };
    let signed = match confirm_and_sign(
        &mut preview,
        &recheck,
        signing,
        load_profile,
        read_line,
        || Ok(()),
    )
    .await
    {
        Ok(signed) => signed,
        Err(error) => return render_refusal(error, preview.shown()),
    };
    let SignedRules {
        rendered,
        derived_pubkey,
        owner_address,
        sig_hex,
        digest: d,
        replaced,
        previous_owner_id,
        warnings,
    } = signed;
    let Start {
        profile,
        profile_name,
        policy_path,
        window_path,
        ..
    } = start;
    let load = PolicyLoad {
        path: &policy_path,
        profile: &profile,
        profile_name: &profile_name,
        owner_pubkey: &derived_pubkey,
        owner_source: OwnerKeySource::Keyring,
        window_path: &window_path,
    };
    let pin_advanced = match publish(&load, &rendered, atomic_write_string, None) {
        Ok(advanced) => advanced,
        Err(failure) => return render_refusal(raw_refusal(failure), preview.shown()),
    };
    let protected = profile.protection_requirements().is_protected();

    let approvals_ended = protected && pin_advanced;
    let mut next_steps = Vec::new();
    if installed {
        if rotating && enrolled_pubkey != derived_pubkey {
            next_steps.push(format!(
                "Run `{} --force` to enroll the new owner.",
                enroll_owner_key_command_with_env(&profile_name, &args.secret_env)
            ));
        }
        if rotating && protected {
            next_steps.push(format!(
                "Run `{}` to bind the signer to the new owner.",
                bind_signer_command_with_env(&profile_name, &args.secret_env)
            ));
        }
    }
    next_steps.extend(publication_steps(approvals_ended, installed));
    write_notes(
        stderr,
        rotating.then_some(("New owner", owner_address.as_str())),
        &next_steps,
    );
    tracing::info!("policy file signed for profile '{profile_name}'");
    render::render_json(&Envelope::ok(SignPolicyData {
        profile: profile_name.clone(),
        signed: true,
        owner_address,
        policy_path: policy_path.display().to_string(),
        digest: stellar_agent_core::hex::encode(&d),
        signature: sig_hex,
        replaced,
        previous_owner_id,
        sequence: prepared.sequence,
        previous_sequence: prepared.previous_sequence,
        warnings,
        next_steps,
    }));
    0
}

/// A later edit uses the signing command again. Enablement supplies its own recovery.
pub(super) const SIGN_AGAIN: &str = "sign again";

/// Owner input and the command-specific lines of a signing preview.
pub(super) struct Signing<'a> {
    pub(super) secret_env: &'a str,
    pub(super) previous: Option<&'a str>,
    pub(super) yes: bool,
    pub(super) window_state: Option<&'static str>,
    pub(super) additions: Vec<String>,
    pub(super) warnings: Vec<String>,
}

/// The signed text and the fields reported after publication.
pub(super) struct SignedRules {
    pub(super) rendered: String,
    derived_pubkey: [u8; 32],
    pub(super) owner_address: String,
    sig_hex: String,
    pub(super) digest: [u8; 32],
    replaced: bool,
    previous_owner_id: Option<String>,
    pub(super) warnings: Vec<String>,
}

/// Checks that each owner key variable holds a value, confirms the prepared text,
/// and rechecks all inputs before opening either owner key.
pub(super) async fn confirm_and_sign(
    preview: &mut SpendingPreview<'_>,
    recheck: &Recheck<'_>,
    mut signing: Signing<'_>,
    load_profile: impl Fn(&str) -> Result<Profile, loader::ProfileLoadError>,
    read_line: impl AsyncFnOnce(&'static str) -> io::Result<Option<String>>,
    check_installation: impl FnOnce() -> Result<(), Envelope<()>>,
) -> Result<SignedRules, Envelope<()>> {
    let start = recheck.start;
    let enrolled_pubkey = *recheck.enrolled;
    if !signing.yes && !stdin_and_stderr_are_terminals() {
        return Err(Envelope::err_raw(
            CONFIRMATION_REQUIRED,
            format!("Signing requires a terminal on stdin and stderr. {CONFIRMATION_RETRY}"),
        ));
    }
    let pinned_owner = match recheck.pin {
        PinState::Present(pin) => Some(pin.owner()),
        PinState::Absent => None,
    };
    let refuse = |error: OwnerSignError| error.refusal(&signing, enrolled_pubkey, pinned_owner);
    check_owner_seed_presence(signing.secret_env)
        .map_err(|error| refuse(OwnerSignError::Seed(error)))?;
    if let Some(previous) = signing.previous {
        check_owner_seed_presence(previous)
            .map_err(|error| refuse(OwnerSignError::PreviousSeed(error)))?;
    }
    let mut header = show_rules(preview, recheck, pinned_owner, &mut signing)?;
    if !signing.yes {
        header.push_str(CONFIRM_PROMPT);
        write_preview_text(preview.out, &header).map_err(raw_refusal)?;
        let answer = match read_line("sign-policy-confirmation").await {
            Ok(answer) => answer,
            Err(error) => {
                return Err(Envelope::err_raw(
                    CONFIRMATION_REQUIRED,
                    format!(
                        "Could not read the answer from the terminal ({error}). {CONFIRMATION_RETRY}"
                    ),
                ));
            }
        };
        if answer
            .as_deref()
            .map(|line| line.trim_end_matches(['\r', '\n']))
            != Some("yes")
        {
            write_note(preview.out, format_args!("{CANCELED_MESSAGE}"));
            return Err(Envelope::err_raw(CANCELED, CANCELED_MESSAGE));
        }
    }
    recheck.revalidate(&load_profile, &mut |path| std::fs::read_to_string(path))?;
    check_installation()?;
    let profile = &start.profile;
    let (signed_document, derived_pubkey, sig, d) = sign_policy_with_owner_seeds(
        signing.secret_env,
        profile.wallet.mlock_required,
        profile.wallet.unlock_ttl_seconds,
        &enrolled_pubkey,
        recheck.previewed,
        start.document.clone(),
        signing.previous.map(|var_name| PreviousOwner {
            var_name,
            pinned: pinned_owner,
            enrolled: enrolled_pubkey,
        }),
    )
    .await
    .map_err(|error| error.refusal(&signing, enrolled_pubkey, pinned_owner))?;
    let owner_address = stellar_strkey::ed25519::PublicKey(derived_pubkey)
        .to_string()
        .to_string();
    let sig_hex = stellar_agent_core::hex::encode(&sig);

    let (rendered, replaced, previous_owner_id) =
        render_with_signature(signed_document, &owner_address, &sig_hex);

    Ok(SignedRules {
        rendered,
        derived_pubkey,
        owner_address,
        sig_hex,
        digest: d,
        replaced,
        previous_owner_id,
        warnings: signing.warnings,
    })
}

/// Keep the lines beside the spending table with the preview on later refusals.
fn show_rules(
    preview: &mut SpendingPreview<'_>,
    recheck: &Recheck<'_>,
    pinned: Option<[u8; 32]>,
    signing: &mut Signing<'_>,
) -> Result<String, Envelope<()>> {
    let start = recheck.start;
    let enrolled = recheck.enrolled;
    let summary = summarize_for_profile(
        &start.document,
        &start.profile,
        AuthorityStatus::RequiresSignature,
    );
    let mut lines = vec![
        format!("Profile: {}", start.profile_name),
        format!("Network: {}", start.profile.chain_id.caip2_str()),
        format!("File: {}", start.policy_path.display()),
    ];
    let mut details = signing_details(&start.document)
        .map_err(|e| Envelope::err_raw(e.wire_code(), e.to_string()))?;
    if signing.previous.is_some() {
        details.push("These rules pass to a new owner.".to_owned());
        details.push(format!(
            "enrolled owner: {}",
            owner_key_fingerprint(enrolled)
        ));
        if let Some(owner) = pinned {
            details.push(format!("pinned owner: {}", owner_key_fingerprint(&owner)));
        }
        if pinned.is_none_or(|key| key == *enrolled) {
            details.push("new owner: known only after the key is read".to_owned());
        }
    }
    if let Some(state) = signing.window_state {
        details.push(format!("window_state: {state}"));
    }
    details.append(&mut signing.additions);
    if has_total_budget(&start.document) {
        signing.warnings.push(TOTAL_RESTART.to_owned());
    }
    details.extend_from_slice(&signing.warnings);
    let header = render::preview_lines(&lines, render::escape_for_terminal);
    write_preview_text(preview.out, &header).map_err(raw_refusal)?;
    let tail = render::preview_lines(&details, render::signing_detail_for_terminal);
    lines.extend(details);
    let mut fields = vec![("signing_details", lines.into())];
    if let Some(state) = signing.window_state {
        fields.push(("window_state", state.into()));
    }
    preview
        .show_with(Some(&summary), None, &fields, OutputFormat::Table)
        .map_err(raw_refusal)?;
    write_preview_text(preview.out, &tail).map_err(raw_refusal)?;
    Ok(header)
}

/// Advances the pin to the signed policy and replaces the file, in the order
/// that [`publish_signed_policy`] guarantees. Returns whether the pin advanced.
///
/// # Errors
///
/// The code and a message that names the policy file. A lock, pin or advance
/// refusal keeps its policy code and writes no file. A failed replacement
/// reports `sign_policy.policy_file_write_failed`, and the pin may then already
/// name the new body.
pub(super) fn publish(
    load: &PolicyLoad<'_>,
    rendered: &str,
    replace: impl FnOnce(&std::path::Path, &str) -> io::Result<()>,
    enablement_recovery: Option<&str>,
) -> Result<bool, Failure> {
    publish_signed_policy(load, rendered, replace).map_err(|error| match error {
        PublishError::Policy(e) => (
            e.wire_code(),
            format!(
                "the installation's policy pin cannot advance to the signed policy file {} \
                 ({e}). No file was written.{}",
                load.path.display(),
                enablement_recovery
                    .map(|step| format!(" {step}"))
                    .unwrap_or_default()
            ),
        ),
        PublishError::Write {
            error,
            pin_advanced,
        } => {
            // On first use provisioning already wrote the pin before publication.
            write_failure(
                load.path,
                &error,
                pin_advanced || enablement_recovery.is_some(),
                enablement_recovery.unwrap_or(SIGN_POLICY_RECOVERY),
            )
        }
    })
}

/// The code of a policy body that cannot be signed, and of a signed text that
/// does not match the body its preview showed.
pub(super) const POLICY_BODY_INVALID: &str = "sign_policy.policy_body_invalid";

const SIGN_POLICY_RECOVERY: &str =
    "Once the file can be written, run this command again with all owner keys it took.";

/// The refusal of a signed policy file that could not be written.
///
/// With `pin_advanced`, the pin already names the signed body, so the earlier
/// file no longer loads. The message then ends with `recovery`, the commands
/// that sign the policy again.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SequenceRefusal {
    /// The `sequence` of the body is not an integer in `1..=i64::MAX`.
    Invalid,
    /// The next sequence would exceed `i64::MAX`.
    Exhausted,
}

/// Writes the next signing sequence into a version 2 body.
///
/// The sequence is one more than the larger of the body's own sequence and the
/// pinned sequence `pin`. Once the pin has advanced to the new sequence, neither
/// earlier file can be restored. A missing sequence counts as 0.
///
/// Returns the assigned sequence and the one it advances past. A body of
/// another version stays unchanged and returns `None`.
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

/// A policy body that passed the checks of [`prepare_policy`].
pub(super) struct PreparedPolicy {
    /// The text to sign, with the assigned sequence. An old `[signature]` table
    /// can still be in it, because the canonical bytes leave that table out.
    pub(super) raw: String,
    pub(super) document: toml_edit::DocumentMut,
    pub(super) pin: PinState,
    pub(super) sequence: Option<i64>,
    pub(super) previous_sequence: Option<i64>,
    pub(super) warnings: Vec<String>,
}

/// Checks the policy text and assigns its signing sequence, before any owner
/// seed is read.
///
/// The body checks are those of the loader, so that the next load does not
/// refuse the signed content. A criterion that no call can meet is refused as
/// well, although the loader accepts it. A protected profile is also held to
/// the minimum protected policy and to its protections table.
///
/// Success grants no runtime authority. The load of the signed file still
/// checks the signature against the enrolled owner and the pin, and protected
/// use needs the complete installation binding.
///
/// The `[signature]` table is not checked: signing replaces it, so a stale or
/// malformed signature is repaired by signing again.
///
/// A body with a protections table may lack all four binding fields while the
/// installation holds no enablement nonce, because `enable-protections` fills
/// them later. A body with only some of the fields is refused in any case.
///
/// This function never writes the pin. When the keyring holds a pin but the
/// window-state lock file is missing, the directory and the lock file are
/// created again. A directory that was moved away therefore cannot hide the
/// pin.
///
/// # Errors
///
/// Returns the wire code and a message. No refusal writes the policy file.
///
/// - `sign_policy.canonicalization_failed`: the text is not TOML, has a key
///   outside the schema or both protections tables, or has no canonical form.
/// - `sign_policy.policy_body_invalid`: the loader refuses the body, a criterion
///   can never be met, or the sequence is not in `1..=i64::MAX`.
/// - `sign_policy.sequence_exhausted`: the sequence cannot advance.
/// - `policy.sequence_rollback`: a version 1 body while a pin exists. It
///   carries no sequence, so an earlier signed file could be restored.
/// - `policy.pin_unusable`, `policy.state_lock_busy` or `policy.state_lock_io`:
///   the pin cannot be read.
/// - The policy code of the minimum protected policy or of the protections
///   table, such as `policy.protections_chain_mismatch`.
/// - `profile.protections_enablement_invalid`: the nonce cannot be read.
pub(super) fn prepare_policy(
    raw: &str,
    profile: &Profile,
    name: &str,
    policy_path: &std::path::Path,
    window_path: &std::path::Path,
    advice: Option<&str>,
    retry: &str,
) -> Result<PreparedPolicy, (&'static str, String)> {
    use stellar_agent_core::policy::{
        PolicyError,
        pin::PinState,
        v1::{protected_minimum, verified::read_pin_for_publication},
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
            POLICY_BODY_INVALID,
            format!(
                "the V1 policy loader refuses the body of policy file {path} ({detail}); {}. No file was written.",
                advice.unwrap_or(&format!("correct the policy, then {retry}"))
            ),
        )
    };
    let mut body = raw
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| not_canonical(PolicyError::toml_syntax(raw, &e)))?;

    // Checked before canonicalization so that the refusal names the key. The
    // loader refuses such a key too, whatever the signature is.
    let mut unsigned = body.clone();
    unsigned.remove("signature");
    validate_policy_keys(&unsigned).map_err(|e| {
        (
            "sign_policy.canonicalization_failed",
            format!(
                "policy file {path} holds a key outside the V1 policy schema ({e}); correct the \
                 key, then {retry}. No file was written."
            ),
        )
    })?;

    let state = match read_pin_for_publication(window_path, profile) {
        Ok(state) => state,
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
    let pin = match &state {
        PinState::Present(pin) => Some(pin.sequence()),
        PinState::Absent => None,
    };
    let mut prepared_raw = raw.to_owned();
    let mut sequence = None;
    let mut previous_sequence = None;
    let mut warnings = Vec::new();
    if let (Some(file), Some(pinned)) = (
        body.get("sequence").and_then(toml_edit::Item::as_integer),
        pin,
    ) && file < pinned
    {
        warnings.push(format!(
            "These rules (sequence {file}) are older than the ones signed last (sequence {pinned}). Check the limits and recipients before signing."
        ));
    }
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
    if let Some((assigned_sequence, previous)) = assigned {
        sequence = Some(assigned_sequence);
        previous_sequence = Some(previous);
        prepared_raw = body.to_string();
    } else {
        if profile.chain_id.is_mainnet() {
            warnings.push(
                "Mainnet writes require a v2 policy body with [protections] or [mainnet].".into(),
            );
        }
        if let Some(pinned) = pin {
            return Err((
                PolicyError::SequenceRollback.wire_code(),
                format!(
                    "policy file {path} is a version 1 body, which carries no sequence, and the \
                     installation's policy pin is at sequence {pinned}. Its signature cannot \
                     advance the pin, so an earlier signed file could be restored. Set \
                     `version = 2`, then {retry}. No file was written."
                ),
            ));
        }
    }
    canonical_bytes(&prepared_raw).map_err(not_canonical)?;
    validate_unsigned_policy(&prepared_raw, name, &profile.network_passphrase)
        .map_err(|e| body_invalid(&e))?;
    refuse_unmeetable_criteria(&body).map_err(|error| {
        let detail = match error {
            PolicyError::PolicyFileParseFailed { detail } => detail,
            other => other.to_string(),
        };
        (
            POLICY_BODY_INVALID,
            format!(
                "policy file {path} cannot be signed: {detail}, then {retry}. No file was written."
            ),
        )
    })?;
    if protected_minimum::required(&body, profile) {
        protected_minimum::validate(&body, profile, name).map_err(|e| {
            (
                e.wire_code(),
                format!(
                    "policy file {path} does not meet the minimum protected policy ({e}); correct \
                     the policy, then {retry}. No file was written."
                ),
            )
        })?;
    }
    let field_error = |e: PolicyError| {
        (
            e.wire_code(),
            format!(
                "the protections of policy file {path} do not fit this profile ({e}); \
                 correct the policy, then {retry}. No file was written."
            ),
        )
    };
    if stellar_agent_core::policy::v1::schema::has_protections_table(&body) {
        stellar_agent_core::policy::v1::verified::validate_provisioning_body(&body, profile)
            .map_err(field_error)?;
        let nonce_present =
            stellar_agent_core::protected::enablement::has_enablement_nonce(profile)
                .map_err(|e| (e.code(), e.to_string()))?;
        if nonce_present {
            stellar_agent_core::policy::v1::verified::validate_profile_body(&body, profile)
                .map_err(field_error)?;
        }
    } else {
        stellar_agent_core::policy::v1::verified::validate_profile_body(&body, profile)
            .map_err(field_error)?;
    }
    Ok(PreparedPolicy {
        raw: prepared_raw,
        document: body,
        pin: state,
        sequence,
        previous_sequence,
        warnings,
    })
}

/// Why the enrolled owner key could not be read. It holds no keyring value.
#[derive(Debug)]
pub(super) enum OwnerReadError {
    OlderForm(String),
    Unavailable(String),
}

impl OwnerReadError {
    pub(super) fn refusal(self) -> Envelope<()> {
        let code = match self {
            Self::OlderForm(_) => "sign_policy.owner_key_older_form",
            Self::Unavailable(_) => "sign_policy.owner_key_unavailable",
        };
        Envelope::err_raw(code, self.message())
    }

    pub(super) fn message(self) -> String {
        match self {
            Self::OlderForm(message) | Self::Unavailable(message) => message,
        }
    }
}

/// Reads the enrolled owner public key of `profile_name`.
///
/// # Errors
///
/// Refuses an absent, unreadable or malformed entry. An entry in the older
/// base64 form is refused too and requires a new enrollment.
pub(super) fn read_owner_pubkey(profile_name: &str) -> Result<[u8; 32], OwnerReadError> {
    let coord = KeyringEntryRef::default_owner_key(profile_name);
    read_enrolled_owner_pubkey(&coord).map_err(|error| match error {
        OwnerKeyReadError::Construct(classified) => OwnerReadError::Unavailable(format!(
            "owner keyring entry '{}:{}' could not be opened ({classified})",
            coord.service, coord.account
        )),
        OwnerKeyReadError::NotEnrolled => OwnerReadError::Unavailable(format!(
            "no owner key is enrolled at keyring service '{}' account '{}'; run \
             `{}` first",
            coord.service,
            coord.account,
            enroll_owner_key_command(profile_name)
        )),
        OwnerKeyReadError::Read(classified) => OwnerReadError::Unavailable(format!(
            "the owner key at keyring service '{}' account '{}' could not be read ({}): {}",
            coord.service,
            coord.account,
            classified.code(),
            classified.message()
        )),
        OwnerKeyReadError::OlderForm => OwnerReadError::OlderForm(format!(
            "the owner key entry is in the older base64 form; \
             enroll the owner public key again with `{} --force`",
            enroll_owner_key_command(profile_name)
        )),
        OwnerKeyReadError::InvalidFormat => OwnerReadError::Unavailable(format!(
            "the enrolled owner key is neither a G-strkey nor the older form; \
             enroll the owner public key again with `{} --force`",
            enroll_owner_key_command(profile_name)
        )),
    })
}

/// Where the owner reads how to change the owner key, for the refusal of a
/// seed that is not the enrolled owner's.
///
/// The refusal does not offer an enrollment: the seed can be an old one that
/// was taken by mistake.
pub(super) fn change_owner_hint() -> String {
    format!("To change the owner, see \"{ENROLL_OWNER_KEY_HELP_COMMAND}\".")
}

/// Why the owner signing failed.
pub(super) enum OwnerSignError {
    Policy(stellar_agent_core::policy::PolicyError),
    Seed(OwnerSeedError),
    PreviousSeed(OwnerSeedError),
    /// The seed belongs to an owner other than the enrolled one.
    Mismatch {
        derived: [u8; 32],
    },
    /// The previous seed belongs to an owner other than the one the rotation
    /// statement must name.
    PreviousMismatch {
        derived: [u8; 32],
        expected: [u8; 32],
    },
}

impl OwnerSignError {
    fn refusal(
        self,
        signing: &Signing<'_>,
        enrolled_pubkey: [u8; 32],
        pinned_owner: Option<[u8; 32]>,
    ) -> Envelope<()> {
        let seed_refusal = |error: OwnerSeedError, flag: &str| {
            let code = match error {
                OwnerSeedError::NotSet | OwnerSeedError::Invalid => INVALID_OWNER_SEED,
                OwnerSeedError::Unlock(_) => OWNER_SEED_UNLOCK_FAILED,
            };
            Envelope::err_raw(code, error.message(flag))
        };
        match self {
            Self::Policy(error) => Envelope::err_raw(error.wire_code(), error.to_string()),
            Self::Seed(error) => seed_refusal(error, "--secret-env"),
            Self::PreviousSeed(error) => seed_refusal(error, "--previous-owner-secret-env"),
            Self::Mismatch { derived } => {
                let derived_address = stellar_strkey::ed25519::PublicKey(derived)
                    .to_string()
                    .to_string();
                let enrolled_fingerprint = owner_key_fingerprint(&enrolled_pubkey);
                let derived_fingerprint = owner_key_fingerprint(&derived);
                Envelope::err_raw(
                    "sign_policy.owner_key_mismatch",
                    format!(
                        "the key in '{}' belongs to owner {derived_address} (fingerprint {derived_fingerprint}), \
                         but the enrolled owner has fingerprint {enrolled_fingerprint}; \
                         a policy signed with this key would be rejected by the engine. Supply the \
                         key of the enrolled owner. No file was written. {}",
                        signing.secret_env,
                        change_owner_hint()
                    ),
                )
            }
            Self::PreviousMismatch { derived, expected } => {
                let derived_address = stellar_strkey::ed25519::PublicKey(derived)
                    .to_string()
                    .to_string();
                let from_pin = pinned_owner == Some(expected);
                let expected_identity = if from_pin {
                    stellar_strkey::ed25519::PublicKey(expected)
                        .to_string()
                        .to_string()
                } else {
                    format!("fingerprint {}", owner_key_fingerprint(&expected))
                };
                let source = if from_pin {
                    "the owner the installation's policy pin names"
                } else if pinned_owner.is_some() {
                    "the enrolled owner, as the policy pin already names the new owner"
                } else {
                    "the enrolled owner, as no policy pin exists"
                };
                Envelope::err_raw(
                    "sign_policy.owner_key_mismatch",
                    format!(
                        "the key in '{}' belongs to owner {derived_address}, but the previous \
                         owner of this rotation is {expected_identity}, {source}. Supply the \
                         key of that owner. No file was written.",
                        signing.previous.unwrap_or_default()
                    ),
                )
            }
        }
    }
}

impl From<OwnerSeedError> for OwnerSignError {
    fn from(error: OwnerSeedError) -> Self {
        Self::Seed(error)
    }
}

/// The previous owner of a rotation: the variable with the seed, and the two
/// owners that [`PreviousOwner::expected`] chooses from.
#[derive(Clone, Copy)]
struct PreviousOwner<'a> {
    var_name: &'a str,
    pinned: Option<[u8; 32]>,
    enrolled: [u8; 32],
}

impl PreviousOwner<'_> {
    /// The owner that signs the rotation statement to `new_owner`.
    ///
    /// A verified load checks the statement against the pin, so this is the
    /// pinned owner, or the enrolled owner when no pin exists.
    ///
    /// The exception completes an interrupted rotation. There the pin already
    /// names `new_owner`, but the file was not replaced and the earlier owner
    /// is still enrolled. The enrolled owner then signs, so the same command
    /// can run again. This adds no authority: the pinned owner signs the
    /// policy, and a load under the pinned owner does not check the statement.
    fn expected(&self, new_owner: &[u8; 32]) -> [u8; 32] {
        match self.pinned {
            Some(pinned) if pinned == *new_owner && pinned != self.enrolled => self.enrolled,
            Some(pinned) => pinned,
            None => self.enrolled,
        }
    }
}

/// Signs the policy with the seed in `var_name`.
///
/// Without `previous`, the seed must belong to the enrolled owner. With it, the
/// new owner is not compared with the enrolled one. The rotation statement of
/// the previous owner takes the place of that check. The statement is added
/// before the policy is signed, so the policy signature covers it.
///
/// The signature is a raw ed25519 signature over the BLAKE3 digest of the
/// canonical body. Never sign it through a method of the `Signer` trait: those
/// sign Stellar transaction and authorization payloads, a different class of
/// message.
///
/// The seeds are never printed, logged, returned or written to disk.
///
/// Returns the document, the public key, the signature and the digest.
async fn sign_policy_with_owner_seeds(
    var_name: &str,
    mlock_required: MlockRequired,
    ttl_seconds: u32,
    enrolled_pubkey: &[u8; 32],
    raw: &str,
    mut doc: toml_edit::DocumentMut,
    previous: Option<PreviousOwner<'_>>,
) -> Result<(toml_edit::DocumentMut, [u8; 32], [u8; 64], [u8; 32]), OwnerSignError> {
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
                    .await
                    .map_err(|error| match error {
                        OwnerSignError::Seed(seed) => OwnerSignError::PreviousSeed(seed),
                        other => other,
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
            Ok((doc, derived, sign(&digest, key), digest))
        },
    )
    .await
}

/// Why signing with a prompted seed failed.
pub(super) enum PromptSignError {
    Policy(stellar_agent_core::policy::PolicyError),
    /// The entered text is not a valid `S...` seed.
    Env(String),
    /// The seed could not be unlocked in memory.
    Unlock(String),
    /// The seed belongs to an owner other than the enrolled one.
    Mismatch {
        derived: [u8; 32],
    },
}

impl From<SeedError> for PromptSignError {
    fn from(error: SeedError) -> Self {
        match error {
            SeedError::Invalid => {
                Self::Env("the entered text is not a valid secret key (S...)".to_owned())
            }
            SeedError::Unlock(message) => Self::Unlock(message.to_string()),
        }
    }
}

/// Signs `raw` with the seed that the operator entered at a prompt.
///
/// The seed must belong to the enrolled owner: this path never rotates an
/// owner. Returns the body unchanged, the public key, the signature and the
/// digest.
pub(super) async fn sign_with_seed_text(
    seed: zeroize::Zeroizing<String>,
    wallet_label: &str,
    mlock_required: MlockRequired,
    ttl_seconds: u32,
    enrolled_pubkey: &[u8; 32],
    raw: &str,
) -> Result<(String, [u8; 32], [u8; 64], [u8; 32]), PromptSignError> {
    with_seed_text(
        seed,
        wallet_label,
        mlock_required,
        ttl_seconds,
        async |key| {
            let derived = key.verifying_key().to_bytes();
            if derived != *enrolled_pubkey {
                return Err(PromptSignError::Mismatch { derived });
            }
            let canonical = canonical_bytes(raw).map_err(PromptSignError::Policy)?;
            let digest = digest(&canonical);
            Ok((raw.to_owned(), derived, sign(&digest, key), digest))
        },
    )
    .await?
}

/// Replaces the file at `path` atomically, through a synced temporary file in
/// the same directory.
///
/// A crash must not leave a truncated policy file, because the engine would
/// then refuse every action of the profile.
pub(super) fn atomic_write_string(path: &std::path::Path, contents: &str) -> std::io::Result<()> {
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

/// Writes the `[signature]` table into `doc` and leaves the body unchanged.
///
/// The canonical bytes leave this table out, so the write does not invalidate
/// the signature. Returns the text, whether a table was replaced, and the
/// `owner_id` of the replaced table.
pub(super) fn render_with_signature(
    mut doc: toml_edit::DocumentMut,
    owner_id: &str,
    sig_hex: &str,
) -> (String, bool, Option<String>) {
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

    (doc.to_string(), replaced, previous_owner_id)
}

#[cfg(test)]
pub(super) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only assertions"
    )]

    use super::super::policy_authoring::{APPROVALS_ENDED, RESTART};
    use serial_test::serial;
    use stellar_agent_core::hex::encode as to_hex;
    use stellar_agent_core::policy::PolicyError;
    use stellar_agent_core::policy::v1::loader::load_signed_policy;
    use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
    use stellar_agent_core::profile::schema::default_policy_dir;
    use stellar_agent_test_support::keyring_mock;
    use tempfile::TempDir;

    use super::*;

    use super::super::policy_authoring::tests::{
        Fixture, TestStderr, allowlist, body_of, owner_public, owner_seed, rule,
    };
    use crate::common::tty::tests::test_tty;
    use stellar_agent_core::policy::v1::verified::read_pin_without_creating;

    const PROFILE_NAME: &str = "sign-policy-test";

    // The header, summary, details, and question each take one write.
    const PREVIEW_WRITES: usize = 4;

    /// Both commands show the same answer immediately after the question.
    pub(in crate::commands::profile) const CANCELED_END: &str =
        "Sign these rules? Type yes: Nothing was signed. The file is unchanged.\n";

    /// The recovery step applies to both first signatures and replacements.
    pub(in crate::commands::profile) fn assert_confirmation_retry(message: &str, terminal: bool) {
        let cause = if terminal {
            "Could not read the answer from the terminal (terminal closed)."
        } else {
            "Signing requires a terminal on stdin and stderr."
        };
        assert_eq!(
            message,
            format!(
                "{cause} Run the command again in a terminal or pass --yes to sign without a question."
            )
        );
    }

    thread_local! {
        static WATCH_REPLACE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static REPLACE_SEEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        pub(in crate::commands::profile) static FAIL_REPLACE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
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
        let parent = dir.path().join("missing");
        assert!(!parent.exists());
        std::fs::write(&parent, "").unwrap();
        let (status, output) = native_sign(&profile, &parent.join("x/y.toml"), false).await;
        assert_eq!(status, 1);
        assert_eq!(output["error"]["code"], "sign_policy.authoring_lock_io");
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
            yes: true,
            profile: Some("operator".into()),
            secret_env: "UNUSED_VAR".into(),
            previous_owner_secret_env: None,
            file: None,
        };
        crate::common::render::take_rendered_for_test();
        let p = profile.clone();
        let status = run_unattended(&default_args, &p).await;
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
        let status = run_unattended(&default_args, &p).await;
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
                yes: true,
                profile: Some("operator".into()),
                secret_env: "UNUSED_VAR".into(),
                previous_owner_secret_env: None,
                file: Some(explicit_path),
            };
            crate::common::render::take_rendered_for_test();
            let p = profile.clone();
            let status = run_unattended(&explicit_args, &p).await;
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
        // absence, keeping the crypto assertions deterministic, matching the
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

    // Reach the preview with a value that would fail decoding after confirmation.
    const PREVIEW_VAR: &str = "SIGN_POLICY_PREVIEW_TEST";
    const DUMMY_SEED: &str = "not a seed";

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
            yes: true,
            profile: Some(PROFILE_NAME.to_owned()),
            secret_env: var.to_owned(),
            previous_owner_secret_env: None,
            file: Some(file.to_path_buf()),
        }
    }

    /// The mock keyring is already installed. No test with `--yes` may read stdin.
    async fn run_unattended(args: &SignPolicyArgs, profile: &Profile) -> i32 {
        run_unattended_to(args, profile, &mut io::sink()).await
    }

    async fn run_unattended_to(
        args: &SignPolicyArgs,
        profile: &Profile,
        stderr: &mut dyn Write,
    ) -> i32 {
        run_with_dependencies(
            args,
            |_| Ok(profile.clone()),
            || Ok(()),
            stderr,
            async |_| panic!("unexpected question"),
        )
        .await
    }

    fn expected_header(network: &str, path: &std::path::Path) -> String {
        format!(
            "Profile: {PROFILE_NAME}\nNetwork: {network}\nFile: {}\n",
            render::escape_for_terminal(&path.display().to_string())
        )
    }

    #[tokio::test]
    #[serial]
    async fn preview_and_question_precede_both_owner_seeds() {
        let _tty = test_tty(true, true);
        for (rotate, yes) in [(false, false), (true, false), (false, true)] {
            let fixture = Fixture::with(
                || profile_for(PROFILE_NAME),
                &policy_body(PROFILE_NAME),
                true,
            );
            let var = unique_var("CONFIRM");
            let _key = EnvGuard::set(var.clone(), &owner_seed());
            let mut arguments = args(&fixture.path, &var);
            arguments.yes = yes;
            let header = expected_header("stellar:testnet", &fixture.path);
            let new_var = unique_var("NEXT\x1b");
            let _new = EnvGuard::set(new_var.clone(), &seed_material([42; 32]).0);
            if rotate {
                arguments.previous_owner_secret_env = Some(var);
                arguments.secret_env = new_var;
            }
            let mut stderr = TestStderr::default();
            let buffer = stderr.buffer.clone();
            let trap = (!yes).then(SecretTrapGuard::arm);
            render::take_rendered_for_test();
            let status = run_with_dependencies(
                &arguments,
                |_| Ok(fixture.profile.clone()),
                || Ok(()),
                &mut stderr,
                async |_| {
                    assert!(!yes);
                    let preview = buffer.text();
                    assert!(preview.contains("Spending summary"));
                    for expected in [
                        r#"scope = "profile:sign-policy-test""#,
                        r#"tool "stellar_balances", chain "*", decision allow"#,
                    ] {
                        assert!(preview.lines().any(|line| line == expected), "{preview}");
                    }
                    assert_eq!(
                        preview.contains("new owner: known only after the key is read"),
                        rotate
                    );
                    assert!(preview.ends_with(&format!("{header}{CONFIRM_PROMPT}")));
                    drop(trap);
                    Ok(Some("yes\r\n".into()))
                },
            )
            .await;
            let output = render::take_rendered_for_test().remove(0);
            assert_eq!(status, 0, "{output}");
            let text = buffer.text();
            assert!(text.starts_with(&header));
            if yes {
                assert_eq!(text.matches(&header).count(), 1);
            }
            let steps = &output["data"]["next_steps"];
            if rotate {
                let address = seed_material([42; 32]).2;
                assert!(
                    buffer
                        .text()
                        .contains(&format!("New owner: {address}\nNext: "))
                );
                assert_eq!(
                    steps,
                    &serde_json::json!([
                        format!(
                            "Run `{} --force` to enroll the new owner.",
                            enroll_owner_key_command_with_env(PROFILE_NAME, &arguments.secret_env)
                        ),
                        RESTART
                    ])
                );
                assert!(buffer.text().contains(r"NEXT\u{1b}") && !buffer.text().contains('\x1b'));
            } else {
                assert_eq!(steps, &serde_json::json!([RESTART]));
            }
            assert!(buffer.text().ends_with(&format!("Next: {RESTART}\n")));
        }
    }

    #[tokio::test]
    #[serial]
    async fn only_exact_yes_confirms_the_preview() {
        let _key = EnvGuard::set(PREVIEW_VAR.into(), DUMMY_SEED);
        let _trap = SecretTrapGuard::arm();
        let _tty = test_tty(true, true);
        let fixture = Fixture::with(provisioning_profile, &provisioning_body(false), true);
        fixture.pin(7, fixture.digest(), owner_public());
        let before = fixture.contents();
        let pin = || read_pin_without_creating(&fixture.window, &fixture.profile).unwrap();
        let pinned = pin();
        let mut arguments = args(&fixture.path, PREVIEW_VAR);
        arguments.profile = Some("operator".into());
        arguments.yes = false;
        // The cancellation notice follows the question.
        const NOTICE_WRITE: usize = PREVIEW_WRITES + 1;
        for (answer, fail_from) in [
            (Ok(Some("no")), None),
            (Ok(Some("no")), Some(NOTICE_WRITE)),
            (Ok(Some("YES")), None),
            (Ok(Some("yes ")), None),
            (Ok(Some(" yes")), None),
            (Ok(Some("\n")), None),
            (Ok(None), None),
            (Err(io::Error::other("terminal closed")), None),
        ] {
            let mut stderr = TestStderr::default();
            stderr.fail_from = fail_from;
            let read_failed = answer.is_err();
            render::take_rendered_for_test();
            let status = run_with_dependencies(
                &arguments,
                |_| Ok(fixture.profile.clone()),
                || Ok(()),
                &mut stderr,
                async |_| answer.map(|line| line.map(str::to_owned)),
            )
            .await;
            let error = &render::take_rendered_for_test()[0]["error"];
            assert_eq!(status, 1, "{error}");
            if read_failed {
                assert_eq!(error["code"], "sign_policy.confirmation_required");
                assert_confirmation_retry(error["message"].as_str().unwrap(), true);
            } else {
                assert_eq!(error["code"], "sign_policy.canceled");
                if stderr.fail_from.is_some() {
                    assert_eq!(stderr.writes, NOTICE_WRITE);
                    assert!(stderr.buffer.text().ends_with(CONFIRM_PROMPT));
                } else {
                    assert!(stderr.buffer.text().ends_with(CANCELED_END));
                }
                assert_eq!(
                    error["message"],
                    "Nothing was signed. The file is unchanged."
                );
            }
            assert!(error["details"].get("preview").is_none(), "{error}");
            assert_eq!(fixture.contents(), before);
            assert_eq!(pin(), pinned);
        }
    }

    #[tokio::test]
    #[serial]
    async fn nonterminal_requires_yes_and_still_shows_the_rules() {
        let fixture = Fixture::with(
            || profile_for(PROFILE_NAME),
            &policy_body(PROFILE_NAME),
            true,
        );
        let var = unique_var("AUTOMATED");
        let _key = EnvGuard::set(var.clone(), &owner_seed());
        let unset = unique_var("UNSET");
        for (stdin, stderr, yes, name) in [
            (true, false, false, &var),
            (false, true, false, &var),
            (false, true, false, &unset),
            (false, false, true, &var),
        ] {
            let mut arguments = args(&fixture.path, name);
            let _tty = test_tty(stdin, stderr);
            arguments.yes = yes;
            let _trap = (!yes).then(SecretTrapGuard::arm);
            let mut out = Vec::new();
            render::take_rendered_for_test();
            let status = run_unattended_to(&arguments, &fixture.profile, &mut out).await;
            let envelope = &render::take_rendered_for_test()[0];
            if yes {
                assert_eq!(status, 0, "{envelope}");
                assert_eq!(envelope["data"]["signed"], true);
                let text = String::from_utf8(out).unwrap();
                assert!(text.contains("Spending summary") && !text.contains("Type yes"));
            } else {
                assert_eq!(status, 1);
                assert_eq!(
                    envelope["error"]["code"],
                    "sign_policy.confirmation_required"
                );
                assert_confirmation_retry(envelope["error"]["message"].as_str().unwrap(), false);
                assert!(out.is_empty());
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn changes_during_confirmation_refuse_before_the_seed() {
        let _tty = test_tty(true, true);
        let _key = EnvGuard::set(PREVIEW_VAR.into(), DUMMY_SEED);
        let _trap = SecretTrapGuard::arm();
        for change in ["file", "profile", "deleted profile", "owner", "pin"] {
            let fixture = Fixture::with(provisioning_profile, &provisioning_body(false), true);
            fixture.pin(7, fixture.digest(), owner_public());
            let mut arguments = args(&fixture.path, PREVIEW_VAR);
            arguments.profile = Some("operator".into());
            arguments.yes = false;
            let profiles = stellar_agent_core::profile::schema::default_profile_dir().unwrap();
            let path = loader::save_to_dir("operator", &fixture.profile, &profiles).unwrap();
            let replacement = format!("{}\n# changed", fixture.contents());
            let pin = || read_pin_without_creating(&fixture.window, &fixture.profile).unwrap();
            let mut expected = pin();
            render::take_rendered_for_test();
            let status = run_with_dependencies(
                &arguments,
                |name| loader::load_from_dir(name, &profiles, None),
                || Ok(()),
                &mut Vec::new(),
                async |_| {
                    match change {
                        "file" => std::fs::write(&fixture.path, &replacement).unwrap(),
                        "profile" => {
                            let mut profile = fixture.profile.clone();
                            profile.wallet.unlock_ttl_seconds += 1;
                            loader::save_to_dir("operator", &profile, &profiles).unwrap();
                        }
                        "deleted profile" => std::fs::remove_file(&path).unwrap(),
                        "owner" => enroll_owner_pubkey("operator", &seed_material([42; 32]).1),
                        "pin" => {
                            fixture.pin(7, [9; 32], owner_public());
                            expected = pin();
                        }
                        _ => unreachable!(),
                    }
                    Ok(Some("yes\n".into()))
                },
            )
            .await;
            let error = &render::take_rendered_for_test()[0]["error"];
            assert_eq!(status, 1, "{change}");
            assert_eq!(
                error["code"],
                if change == "deleted profile" {
                    "validation.profile_not_found"
                } else {
                    "profile.policy_changed_during_edit"
                },
                "{change}: {error}"
            );
            assert!(error["details"].get("preview").is_none());
            assert_eq!(
                fixture.contents(),
                if change == "file" {
                    replacement
                } else {
                    provisioning_body(false)
                }
            );
            assert_eq!(pin(), expected);
        }
    }

    #[tokio::test]
    #[serial]
    async fn unwritable_signing_preview_stops_before_the_seed() {
        let _key = EnvGuard::set(PREVIEW_VAR.into(), DUMMY_SEED);
        let _trap = SecretTrapGuard::arm();
        let _tty = test_tty(true, true);
        let body = policy_body(PROFILE_NAME);
        let fixture = Fixture::with(|| profile_for(PROFILE_NAME), &body, true);
        let mut arguments = args(&fixture.path, PREVIEW_VAR);
        arguments.yes = false;
        for fail_from in 1..=PREVIEW_WRITES {
            let mut stderr = TestStderr::default();
            stderr.fail_from = Some(fail_from);
            render::take_rendered_for_test();
            let status = run_with_dependencies(
                &arguments,
                |_| Ok(fixture.profile.clone()),
                || Ok(()),
                &mut stderr,
                async |_| panic!("unexpected question after write {fail_from} failed"),
            )
            .await;
            assert_eq!(status, 1);
            assert_eq!(
                render::take_rendered_for_test()[0]["error"]["code"],
                "profile.spending_preview_unwritable"
            );
            assert_eq!(fixture.contents(), body);
        }
    }

    #[tokio::test]
    #[serial]
    async fn signing_preview_shows_protections_and_full_payment_details() {
        use stellar_agent_core::policy::v1::{
            parse_approval_credentials, schema::protections_item,
        };
        // One day at the fixture's daily limit, or two maximum payments.
        const TOTAL_BUDGET: &str =
            r#"{ kind = "total_budget", asset = "native", max_stroops = "200" }"#;
        for network in ["mainnet", "protected testnet", "standard testnet"] {
            let main = network == "mainnet";
            let protected = network != "standard testnet";
            let raw = if main {
                provisioning_body(false)
            } else {
                protected_testnet_unbound_body(Some("stellar:testnet"))
            };
            let mut doc: toml_edit::DocumentMut = raw.parse().unwrap();
            let table = protections_item(&doc)
                .unwrap()
                .unwrap()
                .as_table_like()
                .unwrap();
            let fingerprint = parse_approval_credentials(table.get("approval_credentials"))
                .unwrap()[0]
                .fingerprint();
            if !protected {
                doc.remove("protections");
            } else {
                let table = &mut doc[if main { "mainnet" } else { "protections" }];
                table["approval_origin"] = toml_edit::value("https://approve.example.org");
                table["approval_cert_spki_sha256"] = toml_edit::value("ab".repeat(32));
            }
            let payment = doc["rules"]
                .as_array_of_tables_mut()
                .unwrap()
                .get_mut(0)
                .unwrap();
            payment["decision"] = toml_edit::value("allow");
            payment.remove("ttl_secs");
            payment.remove("reason");
            payment["criteria"]
                .as_array_mut()
                .unwrap()
                .push(TOTAL_BUDGET.parse::<toml_edit::Value>().unwrap());
            let body = doc.to_string();
            let fixture = Fixture::with(
                || {
                    if main {
                        provisioning_profile()
                    } else if protected {
                        protected_testnet_profile("operator")
                    } else {
                        profile_for("operator")
                    }
                },
                &body,
                true,
            );
            let var = unique_var("PREVIEW");
            let _key = EnvGuard::set(var.clone(), &owner_seed());
            let mut arguments = args(&fixture.path, &var);
            arguments.profile = Some("operator".into());
            let mut out = Vec::new();
            render::take_rendered_for_test();
            let status = run_unattended_to(&arguments, &fixture.profile, &mut out).await;
            let envelope = &render::take_rendered_for_test()[0];
            assert_eq!(status, 0, "{network}: {envelope}");
            let text = String::from_utf8(out).unwrap();
            for expected in [
                "Profile: operator",
                if main {
                    "Network: stellar:mainnet"
                } else {
                    "Network: stellar:testnet"
                },
                "authority_status: requires_signature",
                ".approval_above: none",
                "The total budget of these rules starts again at zero.",
            ] {
                assert!(
                    text.contains(expected),
                    "{network}: missing {expected} in {text}"
                );
            }
            assert!(text.lines().any(|line| line == r#"  { kind = "counterparty_allowlist", kinds = ["G_ACCOUNT"], allowlist = ["GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"] }"#), "{text}");
            assert!(
                !text.lines().any(|line| line.starts_with("Recipient: ")),
                "{text}"
            );
            assert_eq!(
                envelope["data"]["warnings"],
                serde_json::json!([TOTAL_RESTART])
            );
            if protected {
                for expected in [
                    "Approval passkeys: 1",
                    &fingerprint,
                    "https://approve.example.org",
                    &"ab".repeat(32),
                    "protections.authorization_ttl_seconds = 60",
                    "protections.cross_check_thresholds",
                    "USD:GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
                ] {
                    assert!(
                        text.contains(expected),
                        "{network}: missing {expected} in {text}"
                    );
                }
            } else {
                assert!(text.contains("Approval passkeys: 0"));
            }
        }
    }

    async fn canceled_preview(
        fixture: &Fixture,
        mut arguments: SignPolicyArgs,
    ) -> (String, Vec<String>) {
        let _tty = test_tty(true, true);
        let _key = EnvGuard::set(PREVIEW_VAR.into(), DUMMY_SEED);
        let _old = arguments
            .previous_owner_secret_env
            .clone()
            .map(|name| EnvGuard::set(name, DUMMY_SEED));
        let _trap = SecretTrapGuard::arm();
        arguments.yes = false;
        let mut out = Vec::new();
        render::take_rendered_for_test();
        let status = run_with_dependencies(
            &arguments,
            |_| Ok(fixture.profile.clone()),
            || Ok(()),
            &mut out,
            async |_| Ok(None),
        )
        .await;
        assert_eq!(status, 1);
        let envelope = &render::take_rendered_for_test()[0];
        assert_eq!(
            envelope["error"]["code"], "sign_policy.canceled",
            "{envelope}"
        );
        let text = String::from_utf8(out).unwrap();
        assert!(envelope["error"]["details"].get("preview").is_none());
        let raw = std::fs::read_to_string(arguments.file.as_ref().unwrap()).unwrap();
        let details = signing_details(&raw.parse().unwrap()).unwrap();
        let expected = render::preview_lines(&details, render::signing_detail_for_terminal);
        let shown = text.strip_suffix(CANCELED_END).unwrap();
        assert!(shown.contains(&expected), "{shown}");
        (text, details)
    }

    async fn preview_of(body: &str) -> (String, Vec<String>) {
        let fixture = Fixture::with(|| profile_for(PROFILE_NAME), body, true);
        canceled_preview(&fixture, args(&fixture.path, PREVIEW_VAR)).await
    }

    #[tokio::test]
    #[serial]
    async fn signing_preview_escapes_non_ascii_only_on_the_terminal() {
        let cap = r#"{ kind = "per_tx_cap", asset = "coin", max_stroops = "100" }"#;
        for (original, line, ascii, changed, visible) in [
            (
                rule("stellar_defindex_vault_deposit", "deny", ""),
                r#"tool "stellar_defindex_vault_deposit", chain "*", decision deny"#.to_owned(),
                "deposit",
                "dep\u{43e}sit",
                r"dep\u{43e}sit",
            ),
            (
                rule("stellar_pay", "allow", cap),
                format!("  {cap}"),
                "coin",
                "c\u{43e}in",
                r"c\u{43e}in",
            ),
            (
                rule("stellar_pay", "require_approval", cap) + "reason = \"Prufen\"\n",
                r#"  reason = "Prufen""#.to_owned(),
                "Prufen",
                "Prüfen",
                r"Pr\u{fc}fen",
            ),
        ] {
            let body = body_of(PROFILE_NAME, &[original]);
            let (before, _) = preview_of(&body).await;
            assert!(before.lines().any(|shown| shown == line), "{before}");

            let (after, details) = preview_of(&body.replace(ascii, changed)).await;
            let expected = line.replace(ascii, visible);
            assert!(after.lines().any(|shown| shown == expected), "{after}");
            assert!(
                details.contains(&line.replace(ascii, changed)),
                "{details:?}"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn signing_preview_marks_issuer_only_lists_as_any_recipient() {
        let entries = [seed_material([7; 32]).2];
        let issuer = allowlist(r#""KNOWN_ISSUER""#, &entries);
        let account = allowlist(r#""G_ACCOUNT""#, &entries);
        for (criteria, unrestricted) in [
            (allowlist(r#""KNOWN_ISSUER", "G_ACCOUNT""#, &entries), false),
            (format!("{issuer}, {account}"), false),
            (issuer, true),
        ] {
            let body = body_of(PROFILE_NAME, &[rule("stellar_pay", "allow", &criteria)]);
            let (text, _) = preview_of(&body).await;
            assert_eq!(
                text.lines().any(|line| line == "  any recipient"),
                unrestricted,
                "{text}"
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn signing_preview_names_each_change() {
        use super::super::policy_authoring::tests::{BOTH_KINDS, contract};
        use stellar_agent_stablecoin::pins::USDC_TESTNET_ISSUER;

        let assets = r#"{ kind = "asset_allowlist", assets = ["native"] }"#;
        let cap = r#"{ kind = "per_tx_cap", asset = "native", max_stroops = "100" }"#;
        let recipients = [seed_material([7; 32]).2, seed_material([8; 32]).2];
        let listed = allowlist(r#""G_ACCOUNT""#, &recipients[..1]);
        let limited = format!("{assets}, {cap}, {listed}");
        let payment = rule("stellar_pay", "require_approval", &limited);
        let body = body_of(PROFILE_NAME, &[payment]);
        let addresses = [recipients[0].clone(), contract(9)];
        let both_kinds = allowlist(BOTH_KINDS, &addresses);
        let mut pairs = vec![
            (
                format!("{body}ttl_secs = 60\n"),
                format!("{body}ttl_secs = 604800\n"),
                "  ttl_secs = 604800".to_owned(),
            ),
            (
                format!("{body}reason = 'check amount'\n"),
                format!(r#"{body}reason = "check\n\u001B[31m""#),
                r#"  reason = """\ncheck\n\\u001B[31m""""#.to_owned(),
            ),
            (
                body.replace(&listed, &allowlist(r#""G_ACCOUNT""#, &addresses)),
                body.replace(&listed, &both_kinds),
                format!("  {both_kinds}"),
            ),
            (
                body.clone(),
                body.replace(&format!(", {listed}"), ""),
                "  any recipient".to_owned(),
            ),
            (
                body.clone(),
                format!("engine = \"noop\"\n{body}"),
                r#"engine = "noop": no rule of this file applies"#.to_owned(),
            ),
            (
                body.clone(),
                body.replace("require_approval", "allow"),
                r#"tool "stellar_pay", chain "*", decision allow"#.to_owned(),
            ),
            (
                body.clone(),
                body.replace(PROFILE_NAME, "*"),
                r#"scope = "profile:*""#.to_owned(),
            ),
            (
                body.clone(),
                format!("{body}allow_opaque_signing = true\n"),
                "  allow_opaque_signing = true".to_owned(),
            ),
        ];
        for tool in ["stellar_pay", "*", "stellar_toolset_invoke", "custom_tool"] {
            let restricted = body_of(PROFILE_NAME, &[rule(tool, "allow", &limited)]);
            pairs.push((
                restricted.clone(),
                restricted.replace(&format!("{assets}, "), ""),
                "  any asset".to_owned(),
            ));
        }
        for tool in ["stellar_trustline", "stellar_claim", "stellar_pay"] {
            pairs.push((
                body_of(PROFILE_NAME, &[rule(tool, "deny", "")]),
                body_of(PROFILE_NAME, &[rule(tool, "allow", "")]),
                "  no criteria".to_owned(),
            ));
        }
        let usdc = format!("USDC:{USDC_TESTNET_ISSUER}");
        let both_recipients = allowlist(r#""G_ACCOUNT""#, &recipients);
        for (pay, original, expanded) in [
            (
                allowlist(r#""G_ACCOUNT""#, &recipients[1..]),
                listed.clone(),
                both_recipients.clone(),
            ),
            (
                assets.replace("native", &usdc),
                assets.to_owned(),
                assets.replace(r#""native""#, &format!(r#""native", "{usdc}""#)),
            ),
        ] {
            let tools = |x402: &str| {
                body_of(
                    PROFILE_NAME,
                    &[
                        rule("stellar_pay", "allow", &pay),
                        rule("stellar_x402_create_payment", "allow", x402),
                    ],
                )
            };
            pairs.push((tools(&original), tools(&expanded), format!("  {expanded}")));
        }
        for (original, edited, expected) in pairs {
            let (before, _) = preview_of(&original).await;
            let (after, _) = preview_of(&edited).await;
            assert!(
                !after.lines().any(|line| line.ends_with(": any recipient")),
                "{after}"
            );
            if expected == "  no criteria" {
                assert!(
                    !after.lines().any(|line| line == "  any recipient"),
                    "{after}"
                );
            }
            assert!(
                !before.lines().any(|line| line == expected),
                "{expected} in {before}"
            );
            assert!(
                after.lines().any(|line| line == expected),
                "missing {expected} in {after}"
            );
        }

        for (kept, removed, remaining) in [
            (both_recipients, listed, 0),
            (cap.to_owned(), cap.to_owned(), 1),
        ] {
            let payment =
                |criteria: &str| body_of(PROFILE_NAME, &[rule("stellar_pay", "allow", criteria)]);
            let (before, _) = preview_of(&payment(&format!("{kept}, {removed}"))).await;
            let (after, _) = preview_of(&payment(&kept)).await;
            let expected = format!("  {removed}");
            let count = |text: &str| text.lines().filter(|line| *line == expected).count();
            assert_eq!(count(&before), remaining + 1, "{before}");
            assert_eq!(count(&after), remaining, "{after}");
        }
    }

    #[tokio::test]
    #[serial]
    async fn signing_preview_groups_only_neighboring_rules() {
        let read = rule("stellar_balances", "allow", "");
        let testnet = read.replace(r#"chain = "*""#, r#"chain = "stellar:testnet""#);
        let body = body_of(
            PROFILE_NAME,
            &[read.clone(), rule("*", "deny", ""), read, testnet],
        );
        let (text, _) = preview_of(&body).await;
        let rules: Vec<_> = text
            .lines()
            .filter(|line| line.starts_with("tool ") || line.starts_with("tools "))
            .collect();
        assert_eq!(
            rules,
            [
                r#"tool "stellar_balances", chain "*", decision allow"#,
                r#"tool "*", chain "*", decision deny"#,
                r#"tool "stellar_balances", chain "*", decision allow"#,
                r#"tool "stellar_balances", chain "stellar:testnet", decision allow"#,
            ]
        );
        assert!(
            !text
                .lines()
                .any(|line| matches!(line, "  no criteria" | "  any asset" | "  any recipient")),
            "{text}"
        );
    }

    #[tokio::test]
    #[serial]
    async fn signing_preview_groups_the_preset_payments() {
        use super::super::init::tests::usdc_body;
        use stellar_agent_core::profile::caip2::Caip2;

        let body = usdc_body(Caip2::Testnet, PROFILE_NAME, "api-day", false, true);
        let (text, _) = preview_of(&body).await;
        let doc = body.parse::<toml_edit::DocumentMut>().unwrap();
        let mut expected = Vec::new();
        for (index, heading, floor) in [
            (
                0,
                r#"tools "stellar_pay", "stellar_pay_commit", chain "stellar:testnet", decision allow"#,
                true,
            ),
            (
                2,
                r#"tools "stellar_x402_create_payment", "stellar_x402_authenticated_payment", chain "stellar:testnet", decision allow"#,
                false,
            ),
        ] {
            let criteria = doc["rules"][index]["criteria"].as_array().unwrap();
            assert_eq!(
                criteria
                    .iter()
                    .any(|c| c.to_string().contains("balance_floor")),
                floor
            );
            expected.push(heading.to_owned());
            expected.extend(
                criteria
                    .iter()
                    .map(|c| format!("  {}", c.to_string().trim())),
            );
        }
        let payments: Vec<_> = text
            .lines()
            .skip_while(|line| !line.starts_with("tools "))
            .take_while(|line| !line.starts_with("tools \"stellar_trustline\""))
            .collect();
        assert_eq!(payments, expected);
        assert!(!text.contains("allow_opaque_signing"), "{text}");
        assert!(
            !text
                .lines()
                .any(|line| matches!(line, "  any asset" | "  any recipient")),
            "{text}"
        );
    }

    #[tokio::test]
    #[serial]
    async fn signing_preview_shows_extra_rules_rotation_and_escaped_path() {
        let body = body_of(
            PROFILE_NAME,
            &[
                rule(
                    "stellar_pay",
                    "allow",
                    r#"{ kind = "memo_binding", bindings = [{ destination = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN", kind = "id", value = "123456" }] }"#,
                ),
                rule("stellar_balances", "allow", "") + "allow_opaque_signing = true\n",
                rule("custom_tool", "allow", ""),
                rule("*", "deny", ""),
            ],
        );
        let fixture = Fixture::with(|| profile_for(PROFILE_NAME), &body, true);
        let other = seed_material([42; 32]).1;
        fixture.pin(1, fixture.digest(), other);
        let path = fixture.path.with_file_name("file\u{202e}.toml");
        std::fs::rename(&fixture.path, &path).unwrap();
        let mut arguments = args(&path, PREVIEW_VAR);
        arguments.previous_owner_secret_env = Some("OLD".into());
        let (text, _) = canceled_preview(&fixture, arguments).await;
        for expected in [
            r#"tool "custom_tool", chain "*", decision allow"#,
            r#"tool "*", chain "*", decision deny"#,
            "stellar_balances",
            "allow_opaque_signing = true",
            "stellar_pay",
            "memo_binding",
            "123456",
            &format!("enrolled owner: {}", owner_key_fingerprint(&owner_public())),
            &format!("pinned owner: {}", owner_key_fingerprint(&other)),
        ] {
            assert!(text.contains(expected), "missing {expected} in {text}");
        }
        let header = expected_header("stellar:testnet", &path);
        assert!(text.ends_with(&format!("{header}{CANCELED_END}")));
        assert!(header.contains(r"file\u{202e}.toml"));
        assert!(!text.contains('\u{202e}'));
        assert!(!text.contains("known only after"));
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
        assert_eq!(run_unattended(&args(&path, &var), &profile).await, 0);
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
                assert_eq!(run_unattended(&args(&path, &var), &profile).await, 1);
                assert_eq!(std::fs::read(&path).unwrap(), unsigned);
            }
            let _secret = EnvGuard::set(var.clone(), &secret);
            render::take_rendered_for_test();
            assert_eq!(run_unattended(&args(&path, &var), &profile).await, 0);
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
            assert_eq!(run_unattended(&args(&path, &var), &profile).await, 0);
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
        let restored = sign().await;
        assert_eq!(restored["sequence"], 4);
        assert!(
            restored["warnings"][0]
                .as_str()
                .unwrap()
                .contains("older than the ones signed last")
        );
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
            let status = run_unattended(&args(&path, &var), &profile).await;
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
            let status = run_unattended(&args(&path, &var), &profile).await;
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
                let status = run_unattended(&args(&path, &var), &profile).await;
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
            let status = run_unattended(&args(&path, &var), &profile).await;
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
            let status = run_unattended(&args(&path, &var), &profile).await;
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
            let status = run_unattended(&args(&path, &var), &profile).await;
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
            let status = run_unattended(&args(path, &var), &profile).await;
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

        #[cfg(unix)]
        {
            std::fs::rename(&directory, home.path().join("saved-policies")).unwrap();
            std::os::unix::fs::symlink(&directory, &directory).unwrap();
            let signed = sign(&elsewhere).await;
            assert!(signed.get("next_steps").is_none());
        }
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
            run_unattended(&args(&path, &previous_var), &profile).await,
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
        let status = run_unattended(&rotation, &profile).await;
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
        let status = run_unattended(&rotation, &profile).await;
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
        assert_eq!(run_unattended(&args(&path, &var), &profile).await, 0);
        build_v1_policy_engine("pay", &profile.policy.engine, &profile, PROFILE_NAME).unwrap();
        let pin = read_pin_without_creating(&window, &profile).unwrap();
        assert!(matches!(&pin, PinState::Present(pin) if pin.sequence() == 2));

        let v1 = policy_body(PROFILE_NAME);
        std::fs::write(&path, &v1).unwrap();
        render::take_rendered_for_test();
        let status = {
            let _trap = SecretTrapGuard::arm();
            run_unattended(&args(&path, &var), &profile).await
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
        let err = read_owner_pubkey("sign-policy-owner-absent-test")
            .unwrap_err()
            .message();
        assert!(
            err.contains("no owner key is enrolled")
                && err.ends_with(
                    "run `stellar-agent profile enroll-owner-key --profile \
                     sign-policy-owner-absent-test --secret-env OWNER_KEY` first"
                ),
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
        let name = "sign-policy-owner-no-logon-test";
        let coord = KeyringEntryRef::default_owner_key(name);
        keyring_mock::inject_no_logon_session(&coord.service, &coord.account).unwrap();
        let err = read_owner_pubkey(name).unwrap_err().message();
        assert!(
            err.contains("auth.keyring_interactive_session_required"),
            "a non-interactive session must surface the classified code, got: {err}"
        );
        assert!(
            !err.contains("no owner key is enrolled"),
            "an environmental failure must not be misreported as not-enrolled, got: {err}"
        );
    }

    #[test]
    fn owner_seed_unlock_preserves_code_and_detail_for_both_owners() {
        let detail = "could not unlock owner key";
        let unlock = || OwnerSeedError::Unlock(detail.into());
        assert_eq!(unlock().message("--secret-env"), detail);
        let signing = Signing {
            secret_env: "CURRENT",
            previous: Some("PREVIOUS"),
            yes: true,
            window_state: None,
            additions: Vec::new(),
            warnings: Vec::new(),
        };
        for error in [
            OwnerSignError::Seed(unlock()),
            OwnerSignError::PreviousSeed(unlock()),
        ] {
            let refusal = error.refusal(&signing, [0; 32], None).error.unwrap();
            assert_eq!(refusal.code, "sign_policy.owner_seed_unlock_failed");
            assert_eq!(refusal.message, detail);
        }
    }

    /// Refusals identify the failing flag without repeating a rejected name or value.
    #[tokio::test]
    #[serial]
    async fn sign_policy_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };

        keyring_mock::install().expect("mock store");
        let (secret, pk, _owner_g) = seed_material([0x12u8; 32]);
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
        let current_var = unique_var("CURRENT");
        let _current = EnvGuard::set(current_var.clone(), &secret);
        let _invalid = EnvGuard::set(invalid_var.clone(), CREDENTIAL_MARKER);
        let missing = dir.path().join(format!("{CREDENTIAL_MARKER}.toml"));
        let _tty = test_tty(true, true);
        let empty_var = format!("{unset_var}_EMPTY");
        let _empty = EnvGuard::set(empty_var.clone(), "");
        let refusal = async |arguments: SignPolicyArgs, code: &str, before_preview: bool| {
            crate::common::render::take_rendered_for_test();
            let profile = profile_for(PROFILE_NAME);
            let mut notes = Vec::new();
            let status = run_unattended_to(&arguments, &profile, &mut notes).await;
            assert_eq!(
                notes.is_empty(),
                before_preview,
                "unexpected preview timing"
            );
            assert_eq!(status, 1, "{code}");
            let rendered = crate::common::render::take_rendered_for_test();
            assert_eq!(rendered.len(), 1, "{rendered:?}");
            assert_eq!(rendered[0]["error"]["code"], code, "{rendered:?}");
            let text = rendered[0]["error"]["message"].as_str().unwrap();
            assert_no_marker_in_text(&String::from_utf8(notes).unwrap(), CREDENTIAL_MARKER);
            assert_no_marker_in_text(&rendered[0].to_string(), CREDENTIAL_MARKER);
            text.to_owned()
        };
        let unreadable = refusal(
            args(&missing, &unset_var),
            "sign_policy.policy_file_unreadable",
            true,
        )
        .await;
        assert!(
            unreadable.starts_with("could not read the policy file --file names: "),
            "{unreadable}"
        );

        let invalid = "names an environment variable that does not hold a valid secret key (S...)";
        let unset = "names an environment variable that is not set";
        for (name, message, before_preview) in [
            (&unset_var, unset, true),
            (&empty_var, invalid, true),
            (&invalid_var, invalid, false),
        ] {
            for &yes in if before_preview {
                &[false, true][..]
            } else {
                &[true][..]
            } {
                let mut current = args(&path, name);
                current.yes = yes;
                assert_eq!(
                    refusal(current, INVALID_OWNER_SEED, before_preview).await,
                    format!("--secret-env {message}")
                );

                let mut previous = args(&path, &current_var);
                previous.previous_owner_secret_env = Some(name.clone());
                previous.yes = yes;
                assert_eq!(
                    refusal(previous, INVALID_OWNER_SEED, before_preview).await,
                    format!("--previous-owner-secret-env {message}")
                );
            }
        }

        let previous_var = format!("{unset_var}_PREVIOUS");
        let mut both = args(&path, &unset_var);
        both.previous_owner_secret_env = Some(previous_var.clone());
        assert_eq!(
            refusal(both, INVALID_OWNER_SEED, true).await,
            format!("--secret-env {unset}")
        );

        let previous = EnvGuard::set(previous_var.clone(), &secret);
        ON_SEED_READ.set(Some(Box::new(move || drop(previous))));
        let mut vanished = args(&path, &current_var);
        vanished.previous_owner_secret_env = Some(previous_var);
        assert_eq!(
            refusal(vanished, INVALID_OWNER_SEED, false).await,
            format!("--previous-owner-secret-env {unset}")
        );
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
        let code = run_unattended(&args(&path, &var), &profile).await;
        assert_eq!(
            code, 0,
            "sign-policy must succeed with the enrolled owner seed"
        );

        // The REAL loader accepts the signed file under the enrolled key.
        let doc = load_signed_policy(&path, PROFILE_NAME, &pk, TESTNET_PASSPHRASE)
            .expect("the signed policy must load and verify");
        assert_eq!(doc.version, 1);
        let sig = doc.signature.expect("signature must be populated");
        assert_eq!(sig.owner_id, owner_g, "owner_id must be the owner G-strkey");

        // Tamper one byte of the signed body → the loader rejects it.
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

    /// A signed file does not verify under a DIFFERENT owner public key.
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
        let code = run_unattended(&args(&path, &var), &profile).await;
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
        for stderr in [true, false] {
            let _tty = test_tty(false, stderr);
            render::take_rendered_for_test();
            let code = run_unattended(&args(&path, &var), &profile).await;
            let error = &render::take_rendered_for_test()[0]["error"];
            assert_eq!(code, 1, "{error}");
            assert_eq!(error["code"], "sign_policy.owner_key_mismatch");
            if stderr {
                assert!(error["details"].get("preview").is_none());
            } else {
                assert!(error["details"]["preview"]["spending_summary"].is_object());
            }
        }

        // The file was left untouched; no [signature] table was added.
        let after = std::fs::read_to_string(&path).unwrap();
        assert_eq!(after, body, "no file must be written on owner-key mismatch");
        assert!(!after.contains("[signature]"));
    }

    /// The command that replaces the owner key of [`PROFILE_NAME`].
    const ENROLL_AGAIN: &str = "stellar-agent profile enroll-owner-key --profile \
                                sign-policy-test --secret-env OWNER_KEY --force";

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
        assert_eq!(run_unattended(&arguments, &profile).await, 1);
        assert_eq!(std::fs::read_to_string(path).unwrap(), body);
        let mut output = render::take_rendered_for_test();
        assert_eq!(output.len(), 1);
        output.remove(0)
    }

    #[tokio::test]
    #[serial]
    async fn an_unusable_owner_entry_refuses_sign_policy() {
        use base64::Engine as _;
        let bytes = [0x44; 32];
        let older = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let output = owner_refusal(&older, false).await;
        assert_eq!(output["error"]["code"], "sign_policy.owner_key_older_form");
        let malformed = owner_refusal("no key", false).await;
        assert_eq!(
            malformed["error"]["code"],
            "sign_policy.owner_key_unavailable"
        );
        for refusal in [&output, &malformed] {
            let message = refusal["error"]["message"].as_str().unwrap();
            assert!(
                message.ends_with(&format!("again with `{ENROLL_AGAIN}`")),
                "{message}"
            );
        }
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
        let message = output["error"]["message"].as_str().unwrap();
        assert!(
            message.ends_with(
                "Supply the key of the enrolled owner. No file was written. To change the owner, see \
                 \"stellar-agent profile enroll-owner-key --help\"."
            ),
            "{message}"
        );
        assert!(!message.contains("--force"), "{message}");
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
        let code = run_unattended(&args(&path, &var), &profile).await;
        assert_eq!(code, 0);
        let first = std::fs::read_to_string(&path).unwrap();
        assert!(first.contains(&owner_g));

        // Second signing of the same file re-signs in place.
        let profile2 = profile_for(PROFILE_NAME);
        let code = run_unattended(&args(&path, &var), &profile2).await;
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
        let code = run_unattended(&args(&path, &var), &profile).await;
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

    /// A body that canonicalises but cannot be signed is refused with
    /// `sign_policy.policy_body_invalid`, and the file is left byte-identical.
    /// An approval `ttl_secs` out of range and a scope for another profile
    /// carry the loader's detail. A criterion that no call can meet, which the
    /// loader accepts, has its own text.
    #[tokio::test]
    #[serial]
    async fn a_body_that_cannot_be_signed_is_refused_and_the_file_is_unchanged() {
        let out_of_range_ttl = format!(
            "{}\n[[rules]]\nmatch = {{ tool = \"*\", chain = \"*\" }}\ncriteria = []\n\
             decision = \"require_approval\"\nttl_secs = 0\n",
            policy_body(PROFILE_NAME)
        );
        let other_scope = policy_body("another-profile");
        let session = policy_body(PROFILE_NAME).replace(
            "criteria = []",
            "criteria = [{ kind = \"sep10_session_active\" }]",
        );
        let loader_refusal = |detail: &str| {
            format!(
                "the V1 policy loader refuses the body of policy file <path> (policy file parse \
                 failed: {detail}); correct the policy, then sign again. No file was written."
            )
        };
        for (body, message) in [
            (
                out_of_range_ttl.as_str(),
                loader_refusal("rule[1] `ttl_secs` must be between 1 and 604800"),
            ),
            (
                other_scope.as_str(),
                loader_refusal("policy scope does not match the selected profile"),
            ),
            (
                session.as_str(),
                "policy file <path> cannot be signed: rule[0].criteria[0]: sep10_session_active \
                 can never be met, because this wallet keeps no login session; remove the \
                 criterion, then sign again. No file was written."
                    .to_owned(),
            ),
        ] {
            canonical_bytes(body).expect("the body must canonicalise");
            let (code, envelope, after, _pk, dir) = sign_file_holding("BODYINVALID", body).await;
            assert_eq!(code, 1, "{envelope}");
            assert_eq!(
                envelope["error"]["code"], "sign_policy.policy_body_invalid",
                "{envelope}"
            );
            let path = dir.path().join("policy.toml");
            assert_eq!(
                envelope["error"]["message"],
                message.replace("<path>", &path.display().to_string()),
                "the refusal must name the file and the cause"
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
        let code = run_unattended(&args(&path, &var), &profile).await;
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
            yes: true,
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
        let (code, message) = prepare_policy(
            &body, &profile, "operator", &policy, &window, None, SIGN_AGAIN,
        )
        .err()
        .unwrap();
        assert_eq!(code, "sign_policy.canonicalization_failed");
        assert!(
            message.contains("(policy file parse failed: not valid TOML: line 3, column "),
            "{message}"
        );
        assert_no_marker_in_text(&message, CREDENTIAL_MARKER);
    }

    /// An unsigned body reports `replaced = false` and no previous owner, and
    /// the emitted TOML carries the new `[signature]` table.
    #[test]
    fn render_with_signature_on_unsigned_body_reports_not_replaced() {
        let body: toml_edit::DocumentMut = "version = 1\nscope = \"profile:x\"\n".parse().unwrap();
        let (rendered, replaced, previous) = render_with_signature(body, "GNEW", "aa");
        assert!(!replaced, "an unsigned body must not report replaced");
        assert_eq!(previous, None, "an unsigned body has no previous owner");
        assert!(rendered.contains("[signature]"));
        assert!(rendered.contains("owner_id = \"GNEW\""));
        assert!(rendered.contains("sig = \"aa\""));
    }

    /// Re-rendering an already-signed body reports `replaced = true` and returns
    /// the PRIOR `owner_id` (read from the file's `[signature]` string, never
    /// derived from stored key bytes), and the new signature replaces the old.
    #[test]
    fn render_with_signature_reports_replaced() {
        let signed: toml_edit::DocumentMut =
            "version = 1\nscope = \"profile:x\"\n\n[signature]\nowner_id = \"GOLD\"\nsig = \"dead\"\n"
                .parse()
                .unwrap();
        let (rendered, replaced, previous) = render_with_signature(signed, "GNEW", "beef");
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
        let prepared = prepare_policy(
            body, &profile, "operator", &policy, &window, None, SIGN_AGAIN,
        )
        .unwrap();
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
            prepare_policy(
                body, &profile, "operator", &policy, &absent, None, SIGN_AGAIN
            )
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
        let prepared = prepare_policy(
            body, &profile, "operator", &policy, &window, None, SIGN_AGAIN,
        )
        .unwrap();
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
        let prepared = prepare_policy(
            body, &profile, "operator", &policy, &window, None, SIGN_AGAIN,
        )
        .unwrap();
        assert_eq!(prepared.sequence, Some(1));
        assert_eq!(prepared.previous_sequence, Some(0));
        let body = body.replace("version = 2", "version = 2\nsequence = 9223372036854775806");
        let prepared = prepare_policy(
            &body, &profile, "operator", &policy, &window, None, SIGN_AGAIN,
        )
        .unwrap();
        assert_eq!(prepared.sequence, Some(i64::MAX));
        assert_eq!(prepared.previous_sequence, Some(i64::MAX - 1));
        let error = prepare_policy(
            &prepared.raw,
            &profile,
            "operator",
            &policy,
            &window,
            None,
            SIGN_AGAIN,
        )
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
        let prepared = prepare_policy(
            &raw, &profile, "operator", &policy, &window, None, SIGN_AGAIN,
        )
        .unwrap();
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
        let (code, message) = prepare_policy(
            &raw, &profile, "operator", &policy, &window, None, SIGN_AGAIN,
        )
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
                "policy.protected_minimum_unmet",
                "policy.protected_minimum_unmet: requirement=approval_credentials, rule=None",
            ),
            (
                with_list(&list("")),
                "sign_policy.canonicalization_failed",
                "policy.protected_minimum_unmet: requirement=approval_credentials, rule=None",
            ),
            (
                with_list(&list(&invalid_id)),
                "sign_policy.canonicalization_failed",
                "approval_credentials contains an invalid credential id",
            ),
            (
                with_list(&list(&format!("{entry}, {entry}"))),
                "sign_policy.canonicalization_failed",
                "approval_credentials contains a duplicate credential id",
            ),
            (
                with_list(&list(&invalid_key)),
                "sign_policy.canonicalization_failed",
                "approval_credentials contains an invalid P-256 public key",
            ),
            (
                with_list(&list(&unknown)),
                "sign_policy.canonicalization_failed",
                "approval_credentials contains an unknown field",
            ),
        ];
        for (body, code, detail) in cases {
            let (exit, envelope, after, _pk, dir) =
                sign_mainnet_file_holding("CREDENTIALS", &body).await;
            assert_eq!(exit, 1, "{detail}: {envelope}");
            assert_eq!(envelope["error"]["code"], code, "{detail}: {envelope}");
            let message = envelope["error"]["message"].as_str().unwrap();
            assert!(message.contains(detail), "{detail}: {message}");
            assert!(
                !message.contains("mainnet.approval_credentials"),
                "{detail}: {message}"
            );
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
        let credentials = &verified.protections().unwrap().approval_credentials;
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
        let code = run_unattended(&args(&path, &var), &profile).await;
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
        let (code, message) = prepare_policy(
            &invalid, &profile, "operator", &policy, &window, None, SIGN_AGAIN,
        )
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
        let result = prepare_policy(
            &unmet, &profile, "operator", &policy, &window, None, SIGN_AGAIN,
        );
        assert!(result.is_err());
        if let Err(error) = result {
            assert_eq!(
                error,
                (
                    "policy.protected_minimum_unmet",
                    format!(
                        "policy file {} does not meet the minimum protected policy \
                         (policy.protected_minimum_unmet: requirement=rule_ttl, rule=Some(0)); \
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
        let profile = profile_for(PROFILE_NAME);
        for expected in [1, 2] {
            render::take_rendered_for_test();
            assert_eq!(run_unattended(&args(&path, &var), &profile).await, 0);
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
        let _tty = test_tty(true, true);
        let mut arguments = args(&path, &var);
        arguments.yes = false;
        let mut stderr = Vec::new();
        render::take_rendered_for_test();
        let status = run_with_dependencies(
            &arguments,
            |_| Ok(mainnet_profile_for(PROFILE_NAME)),
            || Ok(()),
            &mut stderr,
            async |_| Ok(Some("yes".into())),
        )
        .await;
        let output = render::take_rendered_for_test();
        assert_eq!(status, 0, "{output:?}");
        let warnings = output[0]["data"]["warnings"].as_array().unwrap();
        assert_eq!(warnings.len(), 1);
        let warning = warnings[0].as_str().unwrap();
        assert!(warning.contains("v2"));
        let text = String::from_utf8(stderr).unwrap();
        assert_eq!(text.matches(warning).count(), 1);
        let header = expected_header("stellar:mainnet", &path);
        assert!(text.ends_with(&format!("{warning}\n{header}{CONFIRM_PROMPT}")));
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
            None,
            SIGN_AGAIN,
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
    async fn protected_rotation_names_only_remaining_steps() {
        let name = "operator";
        for (already_enrolled, explicit_file, separate) in [
            (false, false, false),
            (true, false, false),
            (true, true, false),
            (true, true, true),
        ] {
            let fixture = Fixture::with(
                || protected_testnet_profile(name),
                &protected_testnet_unbound_body(Some("stellar:testnet")),
                true,
            );
            let (new_key, new_public, _) = seed_material([42; 32]);
            if already_enrolled {
                fixture.pin(1, [0; 32], owner_public());
                enroll_owner_pubkey(name, &new_public);
            }
            let old = unique_var("OLD");
            let new = unique_var("NEW");
            let _previous = EnvGuard::set(old.clone(), &owner_seed());
            let _new = EnvGuard::set(new.clone(), &new_key);
            let mut arguments = args(&fixture.path, &new);
            arguments.profile = Some(name.into());
            if separate {
                let copy = fixture.path.with_file_name("review-copy.toml");
                std::fs::copy(&fixture.path, &copy).unwrap();
                arguments.file = Some(copy);
            } else if !explicit_file {
                arguments.file = None;
            }
            arguments.previous_owner_secret_env = Some(old);
            render::take_rendered_for_test();
            let mut stderr = Vec::new();
            let status = run_unattended_to(&arguments, &fixture.profile, &mut stderr).await;
            let output = render::take_rendered_for_test().remove(0);
            assert_eq!(status, 0, "{output}");
            let steps = output["data"]["next_steps"].as_array().unwrap();
            let mut expected = Vec::new();
            if !already_enrolled {
                expected.push(format!(
                    "Run `{} --force` to enroll the new owner.",
                    enroll_owner_key_command_with_env(name, &new)
                ));
            }
            if !separate {
                expected.push(format!(
                    "Run `{}` to bind the signer to the new owner.",
                    bind_signer_command_with_env(name, &new)
                ));
            }
            if already_enrolled {
                expected.push(APPROVALS_ENDED.to_owned());
            }
            if !separate {
                expected.push(RESTART.to_owned());
            }
            assert_eq!(steps, &expected);
            let stderr = String::from_utf8(stderr).unwrap();
            let notes: Vec<_> = stderr
                .lines()
                .filter_map(|line| line.strip_prefix("Next: "))
                .collect();
            assert_eq!(notes, expected);
        }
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
        let (new_secret, new_public, new_address) = seed_material([42; 32]);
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
        let mut stderr = Vec::new();
        assert_eq!(
            run_unattended_to(&arguments, &profile, &mut stderr).await,
            0
        );
        let stderr = String::from_utf8(stderr).unwrap();
        assert!(
            stderr
                .lines()
                .any(|line| line == format!("New owner: {new_address}"))
        );
        assert!(!stderr.contains("Next:"));
        assert!(!stderr.contains(&previous_secret));
        assert!(!stderr.contains(&new_secret));
        let output = render::take_rendered_for_test();
        assert!(output[0]["data"].get("next_steps").is_none());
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
        assert_eq!(read_owner_pubkey(PROFILE_NAME).unwrap(), previous_public);

        // A previous seed that is not the pinned owner's leaves the file intact.
        let (other_secret, _, _) = seed_material([40; 32]);
        let other_var = unique_var("OTHER");
        let _other = EnvGuard::set(other_var.clone(), &other_secret);
        arguments.previous_owner_secret_env = Some(other_var);
        render::take_rendered_for_test();
        assert_eq!(run_unattended(&arguments, &profile).await, 1);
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
        assert_eq!(run_unattended(&arguments, &profile).await, 1);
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
        assert_eq!(run_unattended(&arguments, &profile).await, 0);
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
                    yes: true,
                    profile: Some(name.to_owned()),
                    secret_env: "UNUSED_PIN_SEED".to_owned(),
                    previous_owner_secret_env: None,
                    file: None,
                };
                run_with_dependencies(
                    &args,
                    |_| Ok(profile.clone()),
                    || fixture.init(),
                    &mut io::sink(),
                    read_line_from_terminal,
                )
                .await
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
            yes: true,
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
        assert!(!SECRET_TRAP.get(), "unexpected secret read: {var_name}");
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
            yes: true,
            profile: Some(
                stellar_agent_core::profile::name::derive_profile_name_from_owner_key(profile)
                    .unwrap()
                    .to_owned(),
            ),
            file: Some(path.to_path_buf()),
            secret_env: var,
            previous_owner_secret_env: previous.then_some(previous_var),
        };
        render::take_rendered_for_test();
        let status = run_unattended(&arguments, profile).await;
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
            stellar_agent_core::approval::protected_fixtures::remove_installation_binding(table);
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
        let coordinate = stellar_agent_core::profile::schema::protections_enablement_entry_ref(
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
                        assert_eq!(output["error"]["code"], "policy.protections_unbound");
                        assert!(output["error"]["message"].as_str().unwrap().contains(
                            stellar_agent_test_support::rejected_value::PROTECTIONS_UNBOUND
                        ));
                    } else {
                        assert_eq!(
                            output["error"]["code"],
                            "profile.protections_enablement_invalid"
                        );
                        assert_eq!(
                            output["error"]["message"],
                            "profile.protections_enablement_invalid: nonce"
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
                        "profile.protections_enablement_invalid"
                    );
                    assert_eq!(
                        output["error"]["message"],
                        "profile.protections_enablement_invalid: nonce"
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
                let coordinate =
                    stellar_agent_core::profile::schema::protections_enablement_entry_ref(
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
                            "Mainnet writes require a v2 policy body with [protections] or [mainnet]."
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

    pub(in crate::commands::profile) struct SecretTrapGuard;

    impl SecretTrapGuard {
        pub(in crate::commands::profile) fn arm() -> Self {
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
                        stellar_agent_core::policy::v1::protected_minimum::MAX_PROTECTED_RULE_TTL_SECONDS
                            + 1
                    ),
                );
                std::fs::write(&path, &invalid).unwrap();
                {
                    let _trap = SecretTrapGuard::arm();
                    let (status, output) = native_sign(&profile, &path, false).await;
                    assert_eq!(status, 1, "{output}");
                    assert_eq!(output["error"]["code"], "policy.protected_minimum_unmet");
                    let message = output["error"]["message"].as_str().unwrap();
                    assert_eq!(
                        message,
                        format!(
                            "policy file {} does not meet the minimum protected policy \
                             (policy.protected_minimum_unmet: requirement=rule_ttl, rule=Some(0)); \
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
                        "policy.protections_unbound"
                    } else {
                        "policy.protections_chain_mismatch"
                    },
                    "{output}"
                );
                let message = output["error"]["message"].as_str().unwrap();
                if installed {
                    assert!(
                        message.contains(
                            stellar_agent_test_support::rejected_value::PROTECTIONS_UNBOUND
                        )
                    );
                    assert_eq!(message.matches("policy.protections_unbound").count(), 1);
                }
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
            assert_eq!(output["error"]["code"], "policy.protected_minimum_unmet");
            assert_eq!(
                output["error"]["message"],
                format!(
                    "policy file {} does not meet the minimum protected policy (policy.protected_minimum_unmet: requirement=rule_ttl, rule=Some(0)); correct the policy, then sign again. No file was written.",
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
            serde_json::json!([
                "Mainnet writes require a v2 policy body with [protections] or [mainnet]."
            ])
        );
        assert_eq!(
            load_signed_policy(&path, "operator", &owner, &mainnet.network_passphrase)
                .unwrap()
                .version,
            1
        );
    }

    pub(in crate::commands::profile) fn protected_testnet_profile(name: &str) -> Profile {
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
        stellar_agent_core::approval::protected_fixtures::remove_installation_binding(protections);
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

        let prepared_legacy = prepare_policy(
            full, &profile, "operator", &policy, &window, None, SIGN_AGAIN,
        )
        .unwrap();
        let prepared_alias = prepare_policy(
            &alias, &profile, "operator", &policy, &window, None, SIGN_AGAIN,
        )
        .unwrap();
        assert_eq!(prepared_alias.sequence, prepared_legacy.sequence);

        let invalid_alias = alias.replace("max_calls = 10", "max_calls = -1");
        let (code, _) = prepare_policy(
            &invalid_alias,
            &profile,
            "operator",
            &policy,
            &window,
            None,
            SIGN_AGAIN,
        )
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
            None,
            SIGN_AGAIN,
        )
        .err()
        .unwrap();
        let alias_err = prepare_policy(
            &partial_alias.to_string(),
            &profile,
            "operator",
            &policy,
            &window,
            None,
            SIGN_AGAIN,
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
        let (code, _) = prepare_policy(
            &without_chain,
            &protected,
            "operator",
            &policy,
            &window,
            None,
            SIGN_AGAIN,
        )
        .err()
        .unwrap();
        assert_eq!(code, "policy.protections_chain_mismatch");

        let with_chain = protected_testnet_unbound_body(Some("stellar:testnet"));
        let prepared = prepare_policy(
            &with_chain,
            &protected,
            "operator",
            &policy,
            &window,
            None,
            SIGN_AGAIN,
        )
        .unwrap();
        assert_eq!(prepared.sequence, Some(1));

        let (std_code, _) = prepare_policy(
            &with_chain,
            &standard,
            "operator",
            &policy,
            &window,
            None,
            SIGN_AGAIN,
        )
        .err()
        .unwrap();
        assert_eq!(std_code, "policy.protections_table_on_standard");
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

        let (code, _) = prepare_policy(
            &body, &protected, "operator", &path, &window, None, SIGN_AGAIN,
        )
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
            yes: true,
            profile: None,
            file: Some(missing_path.clone()),
            secret_env: unique_var("PROTECTED_IMPLICIT"),
            previous_owner_secret_env: None,
        };
        let _trap = SecretTrapGuard::arm();
        render::take_rendered_for_test();
        let status = run_unattended(&args, &implicit_profile).await;
        let output = render::take_rendered_for_test().remove(0);
        assert_eq!(status, 1, "{output}");
        assert_eq!(
            output["error"]["code"],
            "profile.protected_requires_explicit_profile"
        );
    }
}
